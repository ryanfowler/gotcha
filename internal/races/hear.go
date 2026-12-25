package races

import (
	"go/token"
	"go/types"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// hearing decides whether a wait in the function of a summary can be a
// wait for one of its goroutines, speaker. A wait on a channel that the
// goroutine does not use orders nothing:
//
//	go func() { n = 1; close(first) }()
//	go func() { close(second) }()
//	<-second
//	use(n)
//
// Another goroutine can pass a signal on. The wait is deaf to the speaker
// only if this is not possible either. The check covers the channels and
// wait groups that the function creates and whose uses are all known. Any
// other wait can be for the speaker.
type hearing struct {
	c       *checker
	s       *summary
	speaker spawn
	// recvOnly limits deaf checks to channel receives (used inside a
	// goroutine body to test whether a receive can hear speaker).
	recvOnly bool
	// afterInstr, when non-nil, checks whether a channel wait/send inside
	// speaker.body cannot hear any operation in s.fn that may run after
	// afterInstr (nor any other goroutine or escaped caller), and has positive
	// evidence that it can complete before afterInstr.
	afterInstr ssa.Instruction
	// targetAt is x.bodyAt inside speaker.body when afterInstr != nil.
	targetAt ssa.Instruction
	// xRelease is relevant(x.release, y) when afterInstr != nil, used to check
	// that a starter partner reaches afterInstr without passing through a join.
	xRelease channel
	// deafTo holds the objects that have an answer. An object in progress
	// counts as deaf: a signal must come from the speaker, and not from a
	// cycle of goroutines.
	deafTo      map[ssa.Value]bool
	deafFieldTo map[engine.FieldKey]bool
	// deafJournal records completed deaf=true answers so they can be
	// rolled back if an outer in-progress object turns out not to be deaf.
	deafJournal []deafEntry
}

type deafEntry struct {
	object  ssa.Value
	field   engine.FieldKey
	isField bool
}

func (h *hearing) rollbackDeaf(mark int) {
	for _, e := range h.deafJournal[mark:] {
		if e.isField {
			delete(h.deafFieldTo, e.field)
		} else {
			delete(h.deafTo, e.object)
		}
	}
	h.deafJournal = h.deafJournal[:mark]
}

func (c *checker) hearing(s *summary, g spawn) *hearing {
	return &hearing{c: c, s: s, speaker: g, deafTo: make(map[ssa.Value]bool), deafFieldTo: make(map[engine.FieldKey]bool)}
}

func (c *checker) recvHearing(s *summary, g spawn) *hearing {
	return &hearing{c: c, s: s, speaker: g, recvOnly: true, deafTo: make(map[ssa.Value]bool), deafFieldTo: make(map[engine.FieldKey]bool)}
}

func (c *checker) starterAfterHearing(s *summary, g spawn, after, targetAt ssa.Instruction, xRelease channel) *hearing {
	return &hearing{c: c, s: s, speaker: g, afterInstr: after, targetAt: targetAt, xRelease: xRelease}
}

// deaf reports whether an instruction that waits cannot wait for the
// speaker.
func (h *hearing) deaf(instr ssa.Instruction) bool {
	if h == nil {
		return false
	}
	if h.afterInstr != nil {
		return h.deafAfterStarter(instr)
	}
	if h.recvOnly {
		return h.deafRecv(instr)
	}
	if h.unheard(instr) {
		return true
	}
	objects, ok := waitsOn(instr)
	if !ok {
		return false
	}
	for _, object := range objects {
		if !h.deafObject(object) {
			if fk, ok := waitFieldKey(instr, object); ok && h.deafFieldChan(fk, true) {
				continue
			}
			return false
		}
	}
	if len(objects) == 0 {
		return false
	}
	return true
}

// deafCase is deaf for one case of a select statement.
func (h *hearing) deafCase(st *ssa.SelectState) bool {
	if h == nil {
		return false
	}
	if h.afterInstr != nil {
		return h.deafCaseAfterStarter(st)
	}
	if h.recvOnly {
		return st.Dir == types.RecvOnly && (h.deafRecvObject(channelObject(st.Chan)) || h.deafFieldChan(channelFieldKey(st.Chan)))
	}
	if h.unheardCase(st) {
		return true
	}
	if obj := channelObject(st.Chan); obj != nil {
		return h.deafObject(obj)
	}
	if root := cancelSelectObject(st); root != nil {
		return h.deafObject(root)
	}
	return st.Dir == types.RecvOnly && h.deafFieldChan(channelFieldKey(st.Chan))
}

// deafAfterStarter reports whether instr inside speaker.body is a channel send,
// receive, or select that cannot synchronize with any operation in s.fn after
// h.afterInstr (nor with any other goroutine or escaped caller) and can
// complete before h.afterInstr.
func (h *hearing) deafAfterStarter(instr ssa.Instruction) bool {
	switch x := instr.(type) {
	case *ssa.Send:
		return h.deafChanOpAfterStarter(x.Chan, true)
	case *ssa.UnOp:
		return x.Op == token.ARROW && h.deafChanOpAfterStarter(x.X, false)
	case *ssa.Select:
		for _, st := range x.States {
			if !engine.IsTimerChannel(st.Chan) && !h.deafCaseAfterStarter(st) {
				return false
			}
		}
		return true
	}
	return false
}

func (h *hearing) deafCaseAfterStarter(st *ssa.SelectState) bool {
	if engine.IsTimerChannel(st.Chan) {
		return true
	}
	switch st.Dir {
	case types.SendOnly:
		return h.deafChanOpAfterStarter(st.Chan, true)
	case types.RecvOnly:
		return h.deafChanOpAfterStarter(st.Chan, false)
	}
	return false
}

func (h *hearing) chanInStarter(v ssa.Value) ssa.Value {
	if obj := channelObject(v); obj != nil && obj.Parent() == h.s.fn {
		return obj
	}
	for range engine.MaxSteps {
		switch x := v.(type) {
		case *ssa.Parameter:
			if h.speaker.body != nil && x.Parent() == h.speaker.body {
				if goInstr, ok := h.speaker.at.(*ssa.Go); ok {
					common := goInstr.Common()
					if common.StaticCallee() == h.speaker.body {
						for i, param := range h.speaker.body.Params {
							if param == x && i < len(common.Args) {
								if argObj := channelObject(common.Args[i]); argObj != nil && argObj.Parent() == h.s.fn {
									return argObj
								}
							}
						}
					}
				}
			}
			return nil
		case *ssa.ChangeType:
			v = x.X
		case *ssa.UnOp:
			if value, ok := engine.SoleValue(x.X); ok && isLoad(x) {
				v = value
			} else {
				return nil
			}
		case *ssa.FreeVar:
			if val, ok := engine.CapturedValue(x); ok {
				v = val
			} else {
				return nil
			}
		default:
			return nil
		}
	}
	return nil
}

// deafChanOpAfterStarter reports whether a send (isSend=true) or receive
// (isSend=false) on ch cannot be unblocked by any operation after h.afterInstr
// AND has positive evidence that it can complete before h.afterInstr.
func (h *hearing) deafChanOpAfterStarter(ch ssa.Value, isSend bool) bool {
	object := h.chanInStarter(ch)
	if object == nil {
		return false
	}
	partners, ok := h.c.chanOps(object, isSend)
	if !ok {
		return false
	}
	for _, op := range partners {
		if _, isDefer := op.(*ssa.Defer); isDefer {
			return false
		}
		if op.Parent() != h.s.fn {
			return false
		}
		if engine.MayPrecede(h.afterInstr, op, nil) {
			return false
		}
	}
	bufCap := chanBufferCap(object)
	multiWait := h.multipleWaitsBeforeTarget(object, isSend)
	if isSend && bufCap > 0 && !multiWait {
		return true
	}
	needsValue := !isSend && h.guardedByRecvOK(object)
	for _, op := range partners {
		if !h.partnerCompletesBeforeAfter(op, object, isSend, bufCap, multiWait, needsValue) {
			continue
		}
		return true
	}
	return false
}

func (h *hearing) guardedByRecvOK(object ssa.Value) bool {
	if h.targetAt == nil {
		return false
	}
	guarded := false
	engine.Conditions(h.targetAt, func(branch *ssa.If, holds bool) {
		if !holds {
			return
		}
		ext, ok := branch.Cond.(*ssa.Extract)
		if !ok || ext.Index != 1 {
			return
		}
		if recv, ok := ext.Tuple.(*ssa.UnOp); ok && recv.Op == token.ARROW && h.chanInStarter(recv.X) == object {
			guarded = true
		}
	})
	return guarded
}

func chanBufferCap(object ssa.Value) int64 {
	mc, ok := object.(*ssa.MakeChan)
	if !ok {
		return 0
	}
	k, ok := mc.Size.(*ssa.Const)
	if !ok || k.Value == nil {
		return 0
	}
	if n := k.Int64(); n > 0 {
		return n
	}
	return 0
}

func isCloseCall(instr ssa.Instruction) bool {
	call, ok := instr.(ssa.CallInstruction)
	if !ok {
		return false
	}
	b, ok := call.Common().Value.(*ssa.Builtin)
	return ok && b.Name() == "close"
}

func (h *hearing) multipleWaitsBeforeTarget(object ssa.Value, isSend bool) bool {
	if h.speaker.body == nil || h.targetAt == nil {
		return true
	}
	count := 0
	for _, b := range h.speaker.body.Blocks {
		for _, instr := range b.Instrs {
			if !h.isSameChanWait(instr, object, isSend) {
				continue
			}
			if !engine.MayPrecede(instr, h.targetAt, nil) {
				continue
			}
			if engine.MayPrecede(instr, instr, nil) {
				return true
			}
			count++
			if count > 1 {
				return true
			}
		}
	}
	return false
}

func (h *hearing) isSameChanWait(instr ssa.Instruction, object ssa.Value, isSend bool) bool {
	switch x := instr.(type) {
	case *ssa.Send:
		return isSend && h.chanInStarter(x.Chan) == object
	case *ssa.UnOp:
		return !isSend && x.Op == token.ARROW && h.chanInStarter(x.X) == object
	case *ssa.Select:
		for _, st := range x.States {
			if (isSend && st.Dir == types.SendOnly || !isSend && st.Dir == types.RecvOnly) && h.chanInStarter(st.Chan) == object {
				return true
			}
		}
	}
	return false
}

func (h *hearing) partnerCompletesBeforeAfter(op ssa.Instruction, object ssa.Value, isSend bool, bufCap int64, multiWait, needsValue bool) bool {
	isClose := !isSend && isCloseCall(op)
	if isClose && needsValue {
		return false
	}
	if multiWait && !isClose {
		return false
	}
	if bufCap == 0 && !isClose && !engine.MayPrecede(h.speaker.at, op, nil) {
		return false
	}
	if sel, ok := op.(*ssa.Select); ok {
		return h.selectPartnerPrecedesAfter(sel, object, isSend)
	}
	return h.c.flow(h.s.fn).reaches(op, h.afterInstr, h.xRelease, nil, h.c.hearing(h.s, h.speaker))
}

func (h *hearing) selectPartnerPrecedesAfter(sel *ssa.Select, object ssa.Value, wantRecv bool) bool {
	wantDir := types.SendOnly
	if wantRecv {
		wantDir = types.RecvOnly
	}
	f := h.c.flow(h.s.fn)
	joinH := h.c.hearing(h.s, h.speaker)
	for _, b := range h.s.fn.Blocks {
		for _, succ := range b.Succs {
			st := engine.SelectedCase(b, succ)
			if st == nil || st.Dir != wantDir || channelObject(st.Chan) != object {
				continue
			}
			found := false
			for _, s := range sel.States {
				if s == st {
					found = true
					break
				}
			}
			if !found || len(succ.Instrs) == 0 {
				continue
			}
			first := succ.Instrs[0]
			if first == h.afterInstr {
				return true
			}
			if h.c.orders.of(first).acquire&h.xRelease != 0 && !joinH.deaf(first) {
				continue
			}
			if f.reaches(first, h.afterInstr, h.xRelease, nil, joinH) {
				return true
			}
		}
	}
	return false
}

// deafRecv reports whether a receive instruction cannot be unblocked by
// speaker (directly or through a relay).
func (h *hearing) deafRecv(instr ssa.Instruction) bool {
	switch x := instr.(type) {
	case *ssa.UnOp:
		return x.Op == token.ARROW && h.deafRecvObject(channelObject(x.X))
	case *ssa.Select:
		for _, st := range x.States {
			if st.Dir == types.SendOnly {
				return false
			}
			if !engine.IsTimerChannel(st.Chan) && !h.deafRecvObject(channelObject(st.Chan)) {
				return false
			}
		}
		return true
	}
	return false
}

func (h *hearing) deafRecvObject(object ssa.Value) bool {
	if object == nil || object.Parent() != h.s.fn || h.s.spawnsTruncated() {
		return false
	}
	if deaf, ok := h.deafTo[object]; ok {
		return deaf
	}
	h.deafTo[object] = true
	deaf := h.allSendersDeaf(object)
	h.deafTo[object] = deaf
	return deaf
}

// allSendersDeaf reports whether no send or close on the channel object
// can come from speaker or from code that can hear speaker.
func (h *hearing) allSendersDeaf(object ssa.Value) bool {
	sends, ok := h.c.senders(object)
	if !ok {
		return false
	}
	starterHearing := h.c.hearing(h.s, h.speaker)
	for _, sendInstr := range sends {
		user := sendInstr.Parent()
		if user == h.s.fn {
			if engine.MayPrecede(h.speaker.at, sendInstr, nil) && h.starterRelays(object, sendInstr, starterHearing) {
				return false
			}
			continue
		}
		if h.c.runs(h.speaker)[user] {
			return false
		}
		known := false
		for _, g := range h.s.spawns {
			fns := h.c.runs(g)
			if !fns[user] {
				continue
			}
			known = true
			for fn := range fns {
				for _, b := range fn.Blocks {
					for _, instr := range b.Instrs {
						if h.c.calleeIn(instr, fns) {
							continue
						}
						if h.c.orders.of(instr).acquire != 0 && !starterHearing.deaf(instr) {
							return false
						}
					}
				}
			}
		}
		if !known {
			return false
		}
	}
	return true
}

// starterRelays reports whether s.fn can wait on something that hears
// speaker between speaker.at and target.
func (h *hearing) starterRelays(object ssa.Value, target ssa.Instruction, starterHearing *hearing) bool {
	for _, b := range h.s.fn.Blocks {
		for _, instr := range b.Instrs {
			if h.c.orders.of(instr).acquire == 0 || starterHearing.deaf(instr) {
				continue
			}
			if send, ok := instr.(*ssa.Send); ok && channelObject(send.Chan) == object {
				continue
			}
			if engine.MayPrecede(h.speaker.at, instr, nil) && engine.MayPrecede(instr, target, nil) {
				return true
			}
		}
	}
	return false
}

func (h *hearing) deafObject(object ssa.Value) bool {
	if object == nil || object.Parent() != h.s.fn || h.s.spawnsTruncated() {
		return false
	}
	if deaf, ok := h.deafTo[object]; ok {
		return deaf
	}
	mark := len(h.deafJournal)
	h.deafTo[object] = true
	deaf := h.allDeaf(object)
	if !deaf {
		h.rollbackDeaf(mark)
		h.deafTo[object] = false
		return false
	}
	h.deafTo[object] = true
	h.deafJournal = append(h.deafJournal, deafEntry{object: object})
	return true
}

// allDeaf reports whether no goroutine that signals on the object can be,
// or can hear, the speaker.
func (h *hearing) allDeaf(object ssa.Value) bool {
	users, ok := h.c.signalers(object)
	if !ok {
		return false
	}
	for user := range users {
		if user == h.s.fn {
			continue
		}
		if h.c.runs(h.speaker)[user] {
			return false
		}
		known := false
		for _, g := range h.s.spawns {
			fns := h.c.runs(g)
			if !fns[user] {
				continue
			}
			known = true
			for fn := range fns {
				for _, b := range fn.Blocks {
					for _, instr := range b.Instrs {
						if h.c.calleeIn(instr, fns) {
							continue // its instructions have their own check
						}
						if h.c.orders.of(instr).acquire != 0 && !h.deaf(instr) {
							return false
						}
					}
				}
			}
		}
		if !known {
			return false
		}
	}
	return true
}

// calleeIn reports whether an instruction is a call of one of the
// functions.
func (c *checker) calleeIn(instr ssa.Instruction, fns map[*ssa.Function]bool) bool {
	call, ok := instr.(*ssa.Call)
	if !ok {
		return false
	}
	callee := c.callee(call)
	return callee != nil && fns[callee]
}

// runs returns the functions that can run in a goroutine, or in a
// goroutine that it starts, as far as the package is known.
func (c *checker) runs(g spawn) map[*ssa.Function]bool {
	key := summaryKey{g.body, g.ctx.key()}
	if out, ok := c.reached[key]; ok {
		return out
	}
	out := make(map[*ssa.Function]bool)
	var visit func(fn *ssa.Function)
	visit = func(fn *ssa.Function) {
		if fn == nil || out[fn] || !c.isLocal(fn) {
			return
		}
		out[fn] = true
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				for _, op := range instr.Operands(nil) {
					if cb, ok := c.resolve(*op, nil); ok {
						visit(cb.fn)
					}
				}
				if call, ok := instr.(ssa.CallInstruction); ok {
					for _, callee := range c.prog.Callees(call) {
						visit(callee)
					}
				}
			}
		}
	}
	visit(g.body)
	for _, cb := range g.ctx {
		visit(cb.fn)
	}
	c.reached[key] = out
	return out
}

// waitsOn returns the objects on which an instruction waits. An object is
// nil if it is not known. ok is false if the instruction is not a direct
// wait.
func waitsOn(instr ssa.Instruction) (objects []ssa.Value, ok bool) {
	switch x := instr.(type) {
	case *ssa.UnOp:
		if x.Op == token.ARROW {
			if obj := channelObject(x.X); obj != nil {
				return []ssa.Value{obj}, true
			}
			if root := cancelDoneObject(x.X); root != nil {
				return []ssa.Value{root}, true
			}
			return []ssa.Value{nil}, true
		}
	case *ssa.Send:
		return []ssa.Value{channelObject(x.Chan)}, true
	case *ssa.Select:
		for _, st := range x.States {
			if !engine.IsTimerChannel(st.Chan) {
				if obj := channelObject(st.Chan); obj != nil {
					objects = append(objects, obj)
				} else if root := cancelSelectObject(st); root != nil {
					objects = append(objects, root)
				} else {
					objects = append(objects, nil)
				}
			}
		}
		return objects, true
	case *ssa.Call:
		if root := isCancelErrCall(x); root != nil {
			return []ssa.Value{root}, true
		}
		if callee := x.Call.StaticCallee(); callee != nil {
			if m, ok := callee.Object().(*types.Func); ok {
				switch {
				case len(x.Call.Args) == 1 && isWaitGroupMethod(m) && m.Name() == "Wait":
					return []ssa.Value{groupObject(x.Call.Args[0])}, true
				case len(x.Call.Args) == 1 && isGroupMethod(m) && m.Name() == "Wait":
					return []ssa.Value{errgroupObject(x.Call.Args[0])}, true
				case len(x.Call.Args) >= 1 && isSemaphoreMethod(m) && (m.Name() == "TryAcquire" || (m.Name() == "Acquire" && len(x.Call.Args) == 3 && isUncancelableContext(x.Call.Args[1]))):
					return []ssa.Value{semObject(x.Call.Args[0])}, true
				case m.Pkg() != nil && m.Pkg().Path() == "sync/atomic":
					if ord, ok := syncOrder(callee); ok && ord.acquire&bySignal != 0 {
						if target := atomicTarget(&x.Call, callee); target != nil {
							return []ssa.Value{groupObject(target)}, true
						}
					}
				}
			}
		}
	}
	return nil, false
}

func isWaitGroupMethod(m *types.Func) bool {
	return m.Pkg() != nil && m.Pkg().Path() == "sync" && engine.RecvName(m) == "WaitGroup"
}

func isSemaphoreMethod(m *types.Func) bool {
	return m.Pkg() != nil && m.Pkg().Path() == "golang.org/x/sync/semaphore" && engine.RecvName(m) == "Weighted"
}

func isUncancelableContext(v ssa.Value) bool {
	call, ok := v.(*ssa.Call)
	if !ok {
		return false
	}
	callee := call.Call.StaticCallee()
	if callee == nil || callee.Object() == nil || callee.Object().Pkg() == nil {
		return false
	}
	if callee.Object().Pkg().Path() != "context" {
		return false
	}
	name := callee.Object().Name()
	return name == "Background" || name == "TODO"
}

func semObject(v ssa.Value) ssa.Value {
	for range engine.MaxSteps {
		var ok bool
		switch x := v.(type) {
		case *ssa.Call:
			if callee := x.Call.StaticCallee(); callee != nil {
				if m, isFunc := callee.Object().(*types.Func); isFunc &&
					m.Pkg() != nil && m.Pkg().Path() == "golang.org/x/sync/semaphore" && m.Name() == "NewWeighted" {
					return x
				}
			}
		case *ssa.ChangeType:
			v, ok = x.X, true
		case *ssa.FreeVar:
			v, ok = engine.CapturedValue(x)
		case *ssa.UnOp:
			if isLoad(x) {
				v, ok = engine.SoleValue(x.X)
			}
		}
		if !ok {
			break
		}
	}
	return nil
}

// channelObject returns the instruction that makes a channel, or nil.
func channelObject(v ssa.Value) ssa.Value {
	for range engine.MaxSteps {
		switch x := v.(type) {
		case *ssa.MakeChan:
			return x
		case *ssa.FreeVar:
			if val, ok := engine.CapturedValue(x); ok {
				v = val
				continue
			}
		case *ssa.ChangeType:
			v = x.X
			continue
		case *ssa.UnOp:
			if value, ok := engine.SoleValue(x.X); ok && isLoad(x) {
				v = value
				continue
			}
		}
		break
	}
	return nil
}

// groupObject returns the variable that holds a wait group, or nil.
func groupObject(v ssa.Value) ssa.Value {
	for range engine.MaxSteps {
		var ok bool
		switch x := v.(type) {
		case *ssa.Alloc:
			return x
		case *ssa.FreeVar:
			v, ok = engine.CapturedValue(x)
		case *ssa.UnOp:
			v, ok = engine.SoleValue(x.X)
		}
		if !ok {
			break
		}
	}
	return nil
}

// errgroupObject returns the local allocation or errgroup.WithContext result
// that holds an errgroup.Group, or nil.
func errgroupObject(v ssa.Value) ssa.Value {
	for range engine.MaxSteps {
		var ok bool
		switch x := v.(type) {
		case *ssa.Alloc:
			return x
		case *ssa.Extract:
			if x.Index == 0 {
				if call, isCall := x.Tuple.(*ssa.Call); isCall {
					if callee := call.Call.StaticCallee(); callee != nil {
						if m, isFunc := callee.Object().(*types.Func); isFunc &&
							m.Pkg() != nil && m.Pkg().Path() == "golang.org/x/sync/errgroup" && m.Name() == "WithContext" {
							return x
						}
					}
				}
			}
		case *ssa.ChangeType:
			v, ok = x.X, true
		case *ssa.FreeVar:
			v, ok = engine.CapturedValue(x)
		case *ssa.UnOp:
			if isLoad(x) {
				v, ok = engine.SoleValue(x.X)
			}
		}
		if !ok {
			break
		}
	}
	return nil
}

// fieldChanInfo records the uses of an unexported struct-field channel,
// sync.WaitGroup, or sync/atomic field whose values never escape the package.
type fieldChanInfo struct {
	closedWorld bool
	senders     map[*ssa.Function]bool // functions that send on or close the field channel
	receivers   map[*ssa.Function]bool // functions that receive from the field channel
}

func isUnexportedField(name string) bool {
	r, _ := utf8.DecodeRuneInString(name)
	return r != utf8.RuneError && unicode.IsLower(r)
}

func channelFieldKey(v ssa.Value) (engine.FieldKey, bool) {
	for range engine.MaxSteps {
		switch x := v.(type) {
		case *ssa.ChangeType:
			v = x.X
			continue
		case *ssa.UnOp:
			if isLoad(x) {
				if fa, ok := x.X.(*ssa.FieldAddr); ok {
					return engine.ResolveFieldKey(fa)
				}
			}
		}
		break
	}
	return engine.FieldKey{}, false
}

func waitFieldKey(instr ssa.Instruction, _ ssa.Value) (engine.FieldKey, bool) {
	switch x := instr.(type) {
	case *ssa.UnOp:
		if x.Op == token.ARROW {
			return channelFieldKey(x.X)
		}
	case *ssa.Select:
		if len(x.States) == 1 && x.States[0].Dir == types.RecvOnly {
			return channelFieldKey(x.States[0].Chan)
		}
	case *ssa.Call:
		if callee := x.Call.StaticCallee(); callee != nil {
			if m, ok := callee.Object().(*types.Func); ok {
				switch {
				case len(x.Call.Args) == 1 && isWaitGroupMethod(m) && m.Name() == "Wait":
					if fa, ok := x.Call.Args[0].(*ssa.FieldAddr); ok {
						return engine.ResolveFieldKey(fa)
					}
				case m.Pkg() != nil && m.Pkg().Path() == "sync/atomic":
					if ord, ok := syncOrder(callee); ok && ord.acquire&bySignal != 0 {
						if fa, ok := atomicTarget(&x.Call, callee).(*ssa.FieldAddr); ok {
							return engine.ResolveFieldKey(fa)
						}
					}
				}
			}
		}
	}
	return engine.FieldKey{}, false
}

// resolveValueFieldKey resolves the canonical FieldKey of a struct-value field
// access (*ssa.Field), matching engine.ResolveFieldKey for *ssa.FieldAddr.
func resolveValueFieldKey(f *ssa.Field) (engine.FieldKey, bool) {
	st, ok := f.X.Type().Underlying().(*types.Struct)
	if !ok || f.Field < 0 || f.Field >= st.NumFields() {
		return engine.FieldKey{}, false
	}
	name := st.Field(f.Field).Name()
	if named, ok := types.Unalias(f.X.Type()).(*types.Named); ok {
		obj := named.Origin().Obj()
		if obj.Pkg() == nil || obj.Parent() != obj.Pkg().Scope() {
			return engine.FieldKey{}, false
		}
		return engine.FieldKey{PkgPath: obj.Pkg().Path(), TypeName: obj.Name(), FieldName: name}, true
	}
	switch outer := f.X.(type) {
	case *ssa.Field:
		key, ok := resolveValueFieldKey(outer)
		if !ok {
			return engine.FieldKey{}, false
		}
		key.FieldName += "." + name
		return key, true
	case *ssa.UnOp:
		if outer.Op == token.MUL {
			if fa, ok := outer.X.(*ssa.FieldAddr); ok {
				key, ok := engine.ResolveFieldKey(fa)
				if !ok {
					return engine.FieldKey{}, false
				}
				key.FieldName += "." + name
				return key, true
			}
		}
	}
	return engine.FieldKey{}, false
}

// buildFieldChans scans the package once to find unexported struct-field
// channels that are only assigned fresh channels and never escape.
func (c *checker) buildFieldChans() map[engine.FieldKey]*fieldChanInfo {
	if c.fieldChans != nil {
		return c.fieldChans
	}
	infos := make(map[engine.FieldKey]*fieldChanInfo)
	get := func(k engine.FieldKey) *fieldChanInfo {
		info := infos[k]
		if info == nil {
			info = &fieldChanInfo{
				closedWorld: k.PkgPath == c.pass.Pkg.Path() && isUnexportedField(k.FieldName),
				senders:     make(map[*ssa.Function]bool),
				receivers:   make(map[*ssa.Function]bool),
			}
			infos[k] = info
		}
		return info
	}
	for _, fn := range c.prog.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if f, ok := instr.(*ssa.Field); ok {
					elem := f.Type()
					_, isChan := elem.Underlying().(*types.Chan)
					isWG := isNamed(elem, "sync", "WaitGroup")
					isAtomic := isTypedAtomic(elem) != ""
					if isChan || isWG || isAtomic {
						if key, ok := resolveValueFieldKey(f); ok {
							get(key).closedWorld = false
						}
					}
					continue
				}
				fa, ok := instr.(*ssa.FieldAddr)
				if !ok {
					continue
				}
				ptr, ok := fa.Type().Underlying().(*types.Pointer)
				if !ok {
					continue
				}
				elem := ptr.Elem()
				_, isChan := elem.Underlying().(*types.Chan)
				isWG := isNamed(elem, "sync", "WaitGroup")
				isAtomic := isTypedAtomic(elem) != ""
				if !isChan && !isWG && !isAtomic {
					continue
				}
				key, ok := engine.ResolveFieldKey(fa)
				if !ok {
					continue
				}
				info := get(key)
				if !info.closedWorld || fa.Referrers() == nil {
					info.closedWorld = false
					continue
				}
				if isWG {
					for _, ref := range *fa.Referrers() {
						switch r := ref.(type) {
						case *ssa.DebugRef:
						case ssa.CallInstruction:
							common := r.Common()
							callee := common.StaticCallee()
							if callee == nil || common.IsInvoke() || len(common.Args) == 0 || common.Args[0] != fa {
								info.closedWorld = false
								continue
							}
							m, ok := callee.Object().(*types.Func)
							if !ok || !isWaitGroupMethod(m) {
								info.closedWorld = false
								continue
							}
							switch m.Name() {
							case "Wait":
								info.receivers[fn] = true
							case "Go":
								if len(common.Args) != 2 {
									info.closedWorld = false
									continue
								}
								cb, known := c.resolve(common.Args[1], nil)
								if !known {
									info.closedWorld = false
									continue
								}
								info.senders[cb.fn] = true
							default:
								info.senders[fn] = true
							}
						default:
							info.closedWorld = false
						}
					}
					continue
				}
				if isAtomic {
					for _, ref := range *fa.Referrers() {
						switch r := ref.(type) {
						case *ssa.DebugRef:
						case ssa.CallInstruction:
							common := r.Common()
							callee := common.StaticCallee()
							if callee == nil || common.IsInvoke() || len(common.Args) == 0 || common.Args[0] != fa {
								info.closedWorld = false
								continue
							}
							m, ok := callee.Object().(*types.Func)
							if !ok || m.Pkg() == nil || m.Pkg().Path() != "sync/atomic" {
								info.closedWorld = false
								continue
							}
							if strings.HasPrefix(m.Name(), "Load") {
								info.receivers[fn] = true
							} else {
								info.senders[fn] = true
							}
						default:
							info.closedWorld = false
						}
					}
					continue
				}
				for _, ref := range *fa.Referrers() {
					switch r := ref.(type) {
					case *ssa.DebugRef:
					case *ssa.Store:
						if r.Addr != fa {
							info.closedWorld = false
						} else if mc, isMake := r.Val.(*ssa.MakeChan); !isMake || mc.Referrers() == nil {
							info.closedWorld = false
						} else {
							for _, mref := range *mc.Referrers() {
								if mref == r {
									continue
								}
								if _, ok := mref.(*ssa.DebugRef); ok {
									continue
								}
								info.closedWorld = false
								break
							}
						}
					case *ssa.UnOp:
						if !isLoad(r) || r.Referrers() == nil {
							info.closedWorld = false
							continue
						}
						for _, uref := range *r.Referrers() {
							switch u := uref.(type) {
							case *ssa.DebugRef, *ssa.BinOp:
							case *ssa.Send:
								if u.X == r {
									info.closedWorld = false
								} else {
									info.senders[fn] = true
								}
							case *ssa.UnOp:
								if u.Op == token.ARROW {
									info.receivers[fn] = true
								} else {
									info.closedWorld = false
								}
							case *ssa.Select:
								for _, st := range u.States {
									if st.Send == r {
										info.closedWorld = false
									}
									if st.Chan == r {
										if st.Dir == types.SendOnly {
											info.senders[fn] = true
										} else {
											info.receivers[fn] = true
										}
									}
								}
							case ssa.CallInstruction:
								if b, isBuiltin := u.Common().Value.(*ssa.Builtin); isBuiltin {
									switch b.Name() {
									case "close":
										info.senders[fn] = true
									case "len", "cap":
									default:
										info.closedWorld = false
									}
								} else {
									info.closedWorld = false
								}
							default:
								info.closedWorld = false
							}
						}
					default:
						info.closedWorld = false
					}
				}
			}
		}
	}
	c.fieldChans = infos
	return infos
}

func (h *hearing) deafFieldChan(key engine.FieldKey, ok bool) bool {
	if !ok || h.s.spawnsTruncated() {
		return false
	}
	if deaf, seen := h.deafFieldTo[key]; seen {
		return deaf
	}
	mark := len(h.deafJournal)
	h.deafFieldTo[key] = true
	deaf := h.allFieldSendersDeaf(key)
	if !deaf {
		h.rollbackDeaf(mark)
		h.deafFieldTo[key] = false
		return false
	}
	h.deafFieldTo[key] = true
	h.deafJournal = append(h.deafJournal, deafEntry{field: key, isField: true})
	return true
}

func (h *hearing) allFieldSendersDeaf(key engine.FieldKey) bool {
	infos := h.c.buildFieldChans()
	info := infos[key]
	if info == nil || !info.closedWorld {
		return false
	}
	speakerFns := h.c.runs(h.speaker)
	externalSilent := -1 // -1 unknown, 0 false, 1 true
	for user := range info.senders {
		if speakerFns[user] {
			return false
		}
		if user == h.s.fn {
			continue
		}
		known := false
		for _, g := range h.s.spawns {
			fns := h.c.runs(g)
			if !fns[user] {
				continue
			}
			known = true
			for fn := range fns {
				for _, b := range fn.Blocks {
					for _, instr := range b.Instrs {
						if h.c.calleeIn(instr, fns) {
							continue
						}
						if h.c.orders.of(instr).acquire != 0 && !h.deaf(instr) {
							return false
						}
					}
				}
			}
		}
		if !known {
			if isNestedIn(user, h.s.fn) {
				return false
			}
			if externalSilent == -1 {
				if h.speakerSilentExternally(infos, speakerFns) {
					externalSilent = 1
				} else {
					externalSilent = 0
				}
			}
			if externalSilent == 0 {
				return false
			}
		}
	}
	return true
}

func isNestedIn(fn, outer *ssa.Function) bool {
	for p := fn.Parent(); p != nil; p = p.Parent() {
		if p == outer {
			return true
		}
	}
	return false
}

// speakerSilentExternally reports whether every release operation in speaker
// only touches closed-world channels whose listeners are all inside s.fn or
// speaker itself. When true, no external caller can observe speaker's progress.
func (h *hearing) speakerSilentExternally(infos map[engine.FieldKey]*fieldChanInfo, speakerFns map[*ssa.Function]bool) bool {
	allowed := func(fn *ssa.Function) bool {
		return fn == h.s.fn || isNestedIn(fn, h.s.fn) || speakerFns[fn]
	}
	checkField := func(v ssa.Value) bool {
		fk, ok := channelFieldKey(v)
		if !ok {
			return false
		}
		info := infos[fk]
		if info == nil || !info.closedWorld {
			return false
		}
		for u := range info.receivers {
			if !allowed(u) {
				return false
			}
		}
		for u := range info.senders {
			if !allowed(u) {
				return false
			}
		}
		return true
	}
	for fn := range speakerFns {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if h.c.calleeIn(instr, speakerFns) {
					continue
				}
				if d, ok := instr.(*ssa.Defer); ok {
					if callee := h.c.callee(d); callee != nil && speakerFns[callee] {
						continue
					}
				}
				if _, ok := instr.(*ssa.RunDefers); ok {
					continue
				}
				if h.c.orders.of(instr).release == 0 {
					continue
				}
				switch x := instr.(type) {
				case *ssa.Send:
					if !checkField(x.Chan) {
						return false
					}
				case *ssa.UnOp:
					if x.Op != token.ARROW || !checkField(x.X) {
						return false
					}
				case *ssa.Select:
					for _, st := range x.States {
						if !engine.IsTimerChannel(st.Chan) && !checkField(st.Chan) {
							return false
						}
					}
				case ssa.CallInstruction:
					if b, ok := x.Common().Value.(*ssa.Builtin); ok && b.Name() == "close" && len(x.Common().Args) == 1 {
						if !checkField(x.Common().Args[0]) {
							return false
						}
						continue
					}
					return false
				default:
					return false
				}
			}
		}
	}
	return true
}

// senders returns the send and close instructions that can unblock a
// receive on the channel object. ok is false if unknown code can use it.
func (c *checker) senders(object ssa.Value) (sends []ssa.Instruction, ok bool) {
	return c.chanOps(object, false)
}

// chanOps returns the send/close (wantRecv=false) or receive (wantRecv=true)
// instructions on the channel object. ok is false if unknown code can use it.
func (c *checker) chanOps(object ssa.Value, wantRecv bool) (ops []ssa.Instruction, ok bool) {
	seen := make(map[ssa.Value]bool)
	var visit func(v ssa.Value) bool
	visit = func(v ssa.Value) bool {
		if seen[v] {
			return true
		}
		seen[v] = true
		if v.Referrers() == nil {
			return false
		}
		for _, ref := range *v.Referrers() {
			ok := false
			switch x := ref.(type) {
			case *ssa.DebugRef, *ssa.BinOp:
				ok = true
			case *ssa.Send:
				if !wantRecv {
					ops = append(ops, x)
				}
				ok = x.X != v
			case *ssa.Select:
				ok = true
				for _, st := range x.States {
					if st.Send == v {
						ok = false
					}
					if st.Chan == v && ((wantRecv && st.Dir == types.RecvOnly) || (!wantRecv && st.Dir == types.SendOnly)) {
						ops = append(ops, x)
					}
				}
			case *ssa.UnOp:
				if x.Op == token.ARROW {
					if wantRecv {
						ops = append(ops, x)
					}
					ok = true
				} else {
					ok = visit(x)
				}
			case *ssa.ChangeType:
				ok = visit(x)
			case *ssa.Store:
				if ok = x.Addr == v; !ok {
					if value, sole := engine.SoleValue(x.Addr); sole && value == v {
						ok = visit(x.Addr)
					}
				}
			case *ssa.MakeClosure:
				fn := x.Fn.(*ssa.Function)
				ok = true
				for i, b := range x.Bindings {
					if b == v {
						ok = ok && c.isLocal(fn) && visit(fn.FreeVars[i])
					}
				}
			case ssa.CallInstruction:
				common := x.Common()
				if b, isBuiltin := common.Value.(*ssa.Builtin); isBuiltin {
					if !wantRecv && b.Name() == "close" {
						ops = append(ops, x)
					}
					ok = !wantRecv || b.Name() == "close" || b.Name() == "len" || b.Name() == "cap"
					break
				}
				callee := common.StaticCallee()
				if callee == nil || common.IsInvoke() || !c.isLocal(callee) || len(common.Args) != len(callee.Params) {
					break
				}
				ok = true
				for i, arg := range common.Args {
					if arg == v && !visit(callee.Params[i]) {
						ok = false
						break
					}
				}
			}
			if !ok {
				return false
			}
		}
		return true
	}
	return ops, visit(object)
}

// signalers returns the functions that can signal on a channel or a wait
// group. ok is false if code that is not known can use the object.
func (c *checker) signalers(object ssa.Value) (users map[*ssa.Function]bool, ok bool) {
	if call, isCall := object.(*ssa.Call); isCall {
		if _, isCancel := isCancelConstructor(call); isCancel {
			return c.cancelSignalers(call)
		}
	}
	users = make(map[*ssa.Function]bool)
	seen := make(map[ssa.Value]bool)
	var visit func(v ssa.Value) bool
	visit = func(v ssa.Value) bool {
		if seen[v] {
			return true
		}
		seen[v] = true
		if v.Referrers() == nil {
			return false
		}
		for _, ref := range *v.Referrers() {
			ok := false
			switch x := ref.(type) {
			case *ssa.DebugRef, *ssa.BinOp:
				ok = true
			case *ssa.Send:
				users[x.Parent()] = true
				ok = x.X != v
			case *ssa.Select:
				users[x.Parent()] = true
				ok = true
				for _, st := range x.States {
					ok = ok && st.Send != v
				}
			case *ssa.UnOp:
				if ok = true; x.Op == token.ARROW {
					users[x.Parent()] = true
				} else {
					ok = visit(x)
				}
			case *ssa.ChangeType:
				ok = visit(x)
			case *ssa.Store:
				if ok = x.Addr == v; !ok {
					// The object is the value of a variable.
					if value, sole := engine.SoleValue(x.Addr); sole && value == v {
						ok = visit(x.Addr)
					}
				}
			case *ssa.MakeClosure:
				fn := x.Fn.(*ssa.Function)
				ok = true
				for i, b := range x.Bindings {
					if b == v {
						ok = ok && c.isLocal(fn) && visit(fn.FreeVars[i])
					}
				}
			case ssa.CallInstruction:
				ok = c.signalsInCall(x, v, users, visit)
			}
			if !ok {
				return false
			}
		}
		return true
	}
	return users, visit(object)
}

// signalsInCall handles a call that gets the object v; see signalers.
func (c *checker) signalsInCall(call ssa.CallInstruction, v ssa.Value, users map[*ssa.Function]bool, visit func(ssa.Value) bool) bool {
	common := call.Common()
	if b, ok := common.Value.(*ssa.Builtin); ok {
		if b.Name() == "close" {
			users[call.Parent()] = true
		}
		return true
	}
	callee := common.StaticCallee()
	if callee == nil || common.IsInvoke() {
		return false
	}
	if m, ok := callee.Object().(*types.Func); ok {
		switch {
		case isWaitGroupMethod(m):
			if len(common.Args) == 0 || common.Args[0] != v {
				return false
			}
			switch m.Name() {
			case "Wait":
			case "Go":
				if len(common.Args) != 2 {
					return false
				}
				cb, known := c.resolve(common.Args[1], nil)
				if !known {
					return false
				}
				users[cb.fn] = true
			default:
				users[call.Parent()] = true
			}
			return true
		case isGroupMethod(m):
			if len(common.Args) == 0 || common.Args[0] != v {
				return false
			}
			switch m.Name() {
			case "Wait", "SetLimit":
			case "Go", "TryGo":
				if len(common.Args) != 2 {
					return false
				}
				cb, known := c.resolve(common.Args[1], nil)
				if !known {
					return false
				}
				users[cb.fn] = true
			default:
				users[call.Parent()] = true
			}
			return true
		case isSemaphoreMethod(m):
			if len(common.Args) == 0 || common.Args[0] != v {
				return false
			}
			switch m.Name() {
			case "Acquire", "TryAcquire":
			default:
				users[call.Parent()] = true
			}
			return true
		case m.Pkg() != nil && m.Pkg().Path() == "sync/atomic":
			if len(common.Args) == 0 || common.Args[0] != v {
				return false
			}
			for _, extra := range common.Args[1:] {
				if extra == v {
					return false
				}
			}
			if !strings.HasPrefix(m.Name(), "Load") {
				users[call.Parent()] = true
			}
			return true
		}
	}
	if !c.isLocal(callee) || len(common.Args) != len(callee.Params) {
		return false
	}
	for i, arg := range common.Args {
		if arg == v && !visit(callee.Params[i]) {
			return false
		}
	}
	return true
}
