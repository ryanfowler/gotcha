package races

import (
	"go/token"
	"go/types"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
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
	// named is not nil if only the names of the objects decide; see unrelated.go.
	named *namedWaits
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
	if h.named != nil {
		return h.named.unrelated(h.named.ops.At(instr), instr, instr.Pos())
	}
	if send, ok := instr.(*ssa.Send); ok && h.c.neverWaits(send.Chan) {
		return true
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
	if h.named != nil {
		return h.named.unrelated(h.named.ops.Case(st), nil, st.Pos)
	}
	if st.Dir == types.SendOnly && h.c.neverWaits(st.Chan) {
		return true
	}
	if h.afterInstr != nil {
		return h.deafCaseAfterStarter(st)
	}
	if h.recvOnly {
		return st.Dir == types.RecvOnly && (h.deafObject(channelObject(st.Chan)) || h.deafFieldChan(channelFieldKey(st.Chan)))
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
	case *ssa.Call:
		return h.seesNoCancel(x)
	}
	return false
}

// seesNoCancel reports whether call is a call ctx.Err() that gives nil each time the goroutine gets to h.targetAt. Then the goroutine did not
// see the end of the context, and a cancel after h.afterInstr orders nothing:
//
//	if ctx.Err() != nil {
//		return
//	}
//	n++
func (h *hearing) seesNoCancel(call *ssa.Call) bool {
	if !isContextErr(call) {
		return false
	}
	isNil := false
	engine.Conditions(h.targetAt, func(branch *ssa.If, holds bool) {
		v, nilHere, ok := engine.NilTest(branch.Cond, holds)
		isNil = isNil || ok && nilHere && v == call
	})
	ctx, _ := argumentFrom(call.Call.Value, wayOf(h.speaker.steps(engine.Location{})))
	return isNil && h.startsBeforeEnd(ctx)
}

// startsBeforeEnd reports whether some run starts the goroutine before the end of ctx, a parameter of the starter or a context that the
// starter makes. It is not known if other code gets the function that cancels ctx before the goroutine starts.
func (h *hearing) startsBeforeEnd(ctx ssa.Value) bool {
	start := h.speaker.at
	var contexts []ssa.Value // ctx, and the contexts that contain it
	var cancels []ssa.Instruction
	for known := false; !known; {
		if len(contexts) == engine.MaxSteps {
			return false
		}
		ctx = engine.Origin(ctx)
		contexts = append(contexts, ctx)
		if p, ok := ctx.(*ssa.Parameter); ok && p.Parent() == h.s.fn || isUncancelableContext(ctx) {
			known = true
			continue
		}
		made, ok := ctx.(*ssa.Extract)
		if !ok || made.Parent() != h.s.fn {
			return false
		}
		if ctx, ok = contextParent(made, 0); !ok || !hasTime(made.Tuple.(*ssa.Call)) {
			return false
		}
		for _, ref := range *made.Tuple.Referrers() {
			cancel, ok := ref.(*ssa.Extract)
			if !ok || cancel.Index != 1 {
				continue
			}
			for _, use := range *cancel.Referrers() {
				switch use.(type) {
				case *ssa.Call:
					cancels = append(cancels, use)
				case *ssa.Defer, *ssa.DebugRef:
				default:
					if use == start || engine.MayPrecede(use, start, nil) {
						return false
					}
				}
			}
		}
	}
	isEnd := func(ch ssa.Value) bool {
		return isContextDone(ch) && slices.Contains(contexts, engine.Origin(ch.(*ssa.Call).Call.Value))
	}
	ended := false // a condition around the start needs the end
	visitGuards(start, func(g guard) bool {
		v, isNil, ok := engine.NilTest(g.cond, g.holds)
		if test, isTest := g.cond.(*ssa.BinOp); !ok && isTest && g.holds == (test.Op == token.EQL) {
			v, ok = test.X, true // ctx.Err() == context.Canceled
		}
		call, isCall := v.(*ssa.Call)
		ended = ok && !isNil && isCall && isContextErr(call) && slices.Contains(contexts, engine.Origin(call.Call.Value))
		return !ended
	})
	for b := start.Block(); b != nil && !ended; b = b.Idom() {
		if len(b.Preds) == 1 {
			st := engine.SelectedCase(b.Preds[0], b)
			ended = st != nil && isEnd(st.Chan)
		}
	}
	if ended {
		return false
	}
	ends := func(instr ssa.Instruction) bool {
		receive, ok := instr.(*ssa.UnOp)
		return ok && receive.Op == token.ARROW && isEnd(receive.X) || slices.Contains(cancels, instr)
	}
	if !engine.AnyInstr(h.s.fn, ends) {
		return true
	}
	open, _, found := h.c.outcomes.WayInto(nil, start, ends, nil)
	if found && open != nil { // the finding names only the conditions of the start itself
		usual, _, _ := h.c.outcomes.WayInto(nil, start, nil, nil)
		return usual != nil
	}
	return found
}

// hasTime reports whether the context that made makes does not end at once. A duration that is not a constant is usually positive, but a
// deadline is not known without time.Now().
func hasTime(made *ssa.Call) bool {
	positive := func(d ssa.Value, otherwise bool) bool {
		if k, ok := engine.Origin(d).(*ssa.Const); ok {
			return k.Int64() > 0
		}
		return otherwise
	}
	switch made.Call.StaticCallee().Name() {
	case "WithTimeout", "WithTimeoutCause":
		return positive(made.Call.Args[1], true)
	case "WithDeadline", "WithDeadlineCause":
		add, ok := engine.Origin(made.Call.Args[1]).(*ssa.Call)
		if !ok || !engine.FuncIs(engine.CalleeOf(&add.Call), "(time.Time).Add") {
			return false
		}
		now, ok := engine.Origin(add.Call.Args[0]).(*ssa.Call)
		return ok && engine.FuncIs(engine.CalleeOf(&now.Call), "time.Now") && positive(add.Call.Args[1], false)
	}
	return true
}

// isContextErr reports whether call is a call ctx.Err().
func isContextErr(call *ssa.Call) bool {
	return call.Call.IsInvoke() && call.Call.Method.Name() == "Err" && isContext(call.Call.Value.Type())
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

// deafLibrary reports whether the waits of a function of a different package before a callback are all deaf. See deafAfterStarter and
// deafRecv.
func (h *hearing) deafLibrary(l *libraryOrder) bool {
	return len(l.waits) > 0 && !slices.ContainsFunc(l.waits, func(v ssa.Value) bool {
		_, isChan := v.Type().Underlying().(*types.Chan)
		_, isFunc := v.Type().Underlying().(*types.Signature)
		switch {
		case isFunc:
			return !h.c.neverStops(v)
		case engine.IsNamed(engine.Deref(v.Type()), "sync", "Once"):
			once, ok := v.(*ssa.Alloc) // no other code of the starter can run Do
			return !ok || once.Parent() != h.s.fn || !onlyUsedBy(once, h.speaker.at)
		case h.recvOnly:
			return !isChan || !h.deafObject(channelObject(v))
		case isChan:
			return !h.deafChanOpAfterStarter(v, false)
		case engine.IsNamed(v.Type(), "context", "Context"):
			return !h.canceledBefore(v)
		}
		return !h.doneBefore(v)
	})
}

// doneBefore reports whether the starter itself makes the counter of a wait group zero before h.afterInstr, and does not change it later.
func (h *hearing) doneBefore(group ssa.Value) bool {
	object := groupObject(group)
	if object == nil || object.Parent() != h.s.fn {
		return false
	}
	users, known := h.c.signalers(object)
	delete(users, h.s.fn)
	if !known || len(users) > 0 {
		return false // a different function can change the counter at any time
	}
	sum := int64(0)
	return !engine.AnyInstr(h.s.fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(ssa.CallInstruction)
		if !ok || len(call.Common().Args) == 0 || groupObject(call.Common().Args[0]) != object {
			return false
		}
		change := int64(-1)
		switch m := engine.CalleeOf(call.Common()); {
		case engine.FuncIs(m, "(*sync.WaitGroup).Done"):
		case engine.FuncIs(m, "(*sync.WaitGroup).Add"):
			n, isConst := call.Common().Args[1].(*ssa.Const)
			if !isConst {
				return true
			}
			change = n.Int64()
		default:
			return false
		}
		sum += change
		_, direct := instr.(*ssa.Call)
		return !direct || repeats(instr) || !engine.Dominates(instr, h.afterInstr) || engine.MayPrecede(h.afterInstr, instr, nil)
	}) && sum == 0
}

// canceledBefore reports whether the starter itself cancels ctx, or a context that contains it, before h.afterInstr. If this is not sure, no
// code can cancel one of them later. Only context.WithCancel and context.WithCancelCause make these contexts.
func (h *hearing) canceledBefore(ctx ssa.Value) bool {
	before, later := false, false
	for range engine.MaxSteps {
		if isUncancelableContext(engine.Origin(ctx)) {
			return before && !later
		}
		made, ok := engine.Origin(ctx).(*ssa.Extract)
		if !ok || made.Index != 0 || made.Parent() != h.s.fn {
			return false
		}
		call, ok := made.Tuple.(*ssa.Call)
		if !ok {
			return false
		}
		if ctx, ok = isCancelConstructor(call); !ok {
			return false
		}
		for _, ref := range *call.Referrers() {
			cancel, ok := ref.(*ssa.Extract)
			if !ok || cancel.Index != 1 {
				continue
			}
			for _, use := range *cancel.Referrers() {
				if _, ok := use.(*ssa.DebugRef); ok {
					continue
				}
				end, ok := use.(*ssa.Call)
				if !ok || end.Call.Value != cancel {
					later = true
					continue
				}
				if engine.Dominates(end, h.afterInstr) {
					return true
				}
				later = later || engine.MayPrecede(h.afterInstr, end, nil)
				before = before || h.c.flow(h.s.fn).reaches(end, h.afterInstr, h.xRelease, nil, h.c.hearing(h.s, h.speaker))
			}
		}
	}
	return false
}

func (h *hearing) chanInStarter(v ssa.Value) ssa.Value {
	if obj := channelObject(v); obj != nil && obj.Parent() == h.s.fn {
		return obj
	}
	param, ok := engine.Origin(v).(*ssa.Parameter)
	if !ok || h.speaker.body == nil || param.Parent() != h.speaker.body {
		return nil
	}
	goInstr, ok := h.speaker.at.(*ssa.Go)
	if !ok {
		return nil
	}
	common := goInstr.Common()
	if common.StaticCallee() != h.speaker.body {
		return nil
	}
	for i, p := range h.speaker.body.Params {
		if p == param && i < len(common.Args) {
			if argObj := channelObject(common.Args[i]); argObj != nil && argObj.Parent() == h.s.fn {
				return argObj
			}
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
	if h.speaker.body == nil {
		return false // only deafLibrary asks, and the function waits one time
	}
	if h.targetAt == nil {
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
		return x.Op == token.ARROW && h.deafObject(channelObject(x.X))
	case *ssa.Select:
		for _, st := range x.States {
			if st.Dir == types.SendOnly {
				return false
			}
			if !engine.IsTimerChannel(st.Chan) && !h.deafObject(channelObject(st.Chan)) {
				return false
			}
		}
		return true
	}
	return false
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
			if usesObject(sendInstr, object) {
				continue // another run of the function makes its own object
			}
		}
		if h.signalsFor(user, starterHearing) {
			return false
		}
	}
	return true
}

// usesObject reports whether instr is an operation on the channel object itself,
// and not on a parameter that can hold it.
func usesObject(instr ssa.Instruction, object ssa.Value) bool {
	return slices.ContainsFunc(instr.Operands(nil), func(v *ssa.Value) bool { return *v != nil && channelObject(*v) == object })
}

// signalsFor reports whether the speaker, or a goroutine that can hear it, can
// run user, which signals. w is the hearing of the waits of these goroutines.
func (h *hearing) signalsFor(user *ssa.Function, w *hearing) bool {
	if h.c.runs(h.speaker)[user] {
		return true
	}
	known, silent := h.relayed(user, w)
	return !silent || !known && user != h.s.fn // the starter can also run its own function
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
	all := h.allDeaf
	if h.recvOnly {
		all = h.allSendersDeaf
	}
	deaf := all(object)
	if !deaf {
		h.rollbackDeaf(mark)
		h.deafTo[object] = false
		return false
	}
	h.deafTo[object] = true
	h.deafJournal = append(h.deafJournal, deafEntry{object: object})
	return true
}

// relayed reports whether any goroutine spawned by s.fn runs user and, if so,
// whether every acquire in those goroutines is deaf to w.
func (h *hearing) relayed(user *ssa.Function, w *hearing) (known, silent bool) {
	goroutines := h.c.waitsWith(h.s, user)
	return len(goroutines) > 0, !slices.ContainsFunc(goroutines, func(waits []ssa.Instruction) bool {
		return slices.ContainsFunc(waits, func(instr ssa.Instruction) bool { return !w.deaf(instr) })
	})
}

// waitsWith returns the waits of each goroutine of s that runs user, or nil if it does not know them all. The checker keeps the results for one summary, because it examines all
// pairs of accesses of one summary before the next one.
func (c *checker) waitsWith(s *summary, user *ssa.Function) [][]ssa.Instruction {
	if c.waitsOf != s {
		c.waitsOf, c.waitsByUser = s, make(map[*ssa.Function][][]ssa.Instruction)
	}
	out, ok := c.waitsByUser[user]
	if !ok {
		for _, g := range s.spawns {
			if c.runs(g)[user] {
				if slices.ContainsFunc(g.outer, func(l launch) bool { return l.library != nil && l.library.enter != everySignal }) {
					out = nil // the waits are in a different package
					break
				}
				out = append(out, c.waitsIn(g))
			}
		}
		c.waitsByUser[user] = out
	}
	return out
}

// waitsIn returns the instructions of the functions of runs that can wait.
func (c *checker) waitsIn(g spawn) []ssa.Instruction {
	key := summaryKey{g.body, g.ctx.key()}
	out, ok := c.runWaits[key]
	if !ok {
		fns := c.runs(g)
		for fn := range fns {
			engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
				// The instructions of a function of the goroutine have their own check.
				if c.orders.of(instr).acquire != 0 && !c.calleeIn(instr, fns) {
					out = append(out, instr)
				}
				return false
			})
		}
		c.runWaits[key] = out
	}
	return out
}

// allDeaf reports whether no goroutine that signals on the object can be,
// or can hear, the speaker.
func (h *hearing) allDeaf(object ssa.Value) bool {
	users, ok := h.c.signalers(object)
	if !ok {
		return false
	}
	for user := range users {
		if h.signalsFor(user, h) {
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
				case waitedGroup(x) != nil:
					return []ssa.Value{groupObject(waitedGroup(x))}, true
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

// waitedGroup returns the wait group of a call of (*sync.WaitGroup).Wait, or nil.
func waitedGroup(call *ssa.Call) ssa.Value {
	if engine.FuncIs(engine.CalleeOf(&call.Call), "(*sync.WaitGroup).Wait") && len(call.Call.Args) == 1 {
		return call.Call.Args[0]
	}
	return nil
}

func isWaitGroupMethod(m *types.Func) bool {
	return m.Pkg() != nil && m.Pkg().Path() == "sync" && engine.RecvName(m) == "WaitGroup"
}

func isSemaphoreMethod(m *types.Func) bool {
	return m.Pkg() != nil && m.Pkg().Path() == "golang.org/x/sync/semaphore" && engine.RecvName(m) == "Weighted"
}

func isUncancelableContext(v ssa.Value) bool {
	call, ok := v.(*ssa.Call)
	return ok && engine.FuncIs(engine.CalleeOf(&call.Call), "context.Background", "context.TODO")
}

func semObject(v ssa.Value) ssa.Value {
	if x, ok := engine.Origin(v).(*ssa.Call); ok &&
		engine.FuncIs(engine.CalleeOf(&x.Call), "golang.org/x/sync/semaphore.NewWeighted") {
		return x
	}
	return nil
}

// channelObject returns the instruction that makes a channel, or nil.
func channelObject(v ssa.Value) ssa.Value {
	if made, ok := engine.Origin(v).(*ssa.MakeChan); ok {
		return made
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
	switch x := engine.Origin(v).(type) {
	case *ssa.Alloc:
		return x
	case *ssa.Extract:
		if x.Index == 0 {
			if call, ok := x.Tuple.(*ssa.Call); ok &&
				engine.FuncIs(engine.CalleeOf(&call.Call), "golang.org/x/sync/errgroup.WithContext") {
				return x
			}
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
					isWG := engine.IsNamed(elem, "sync", "WaitGroup")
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
				isWG := engine.IsNamed(elem, "sync", "WaitGroup")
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
				if !isChan {
					for _, ref := range *fa.Referrers() {
						if _, ok := ref.(*ssa.DebugRef); ok {
							continue
						}
						call, ok := ref.(ssa.CallInstruction)
						if !ok || call.Common().StaticCallee() == nil ||
							!c.signalsInCall(call, fa, info.senders, func(ssa.Value) bool { return false }) {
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
		known, silent := h.relayed(user, h)
		if !silent {
			return false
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
					if store, sole := engine.StoreNotNil(x.Addr); sole && store == x {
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
				if ok = !wantRecv && c.libraryOnlyWaits(common, v); ok {
					break
				}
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
// group. ok is false if code that is not known can use the object. The function
// that makes the object is a signaler only if another run of it can get the
// object:
//
//	func run(done chan struct{}) {
//		if done != nil { close(done); return }
//		ch := make(chan struct{})
//		go func() { run(ch) }()
//		<-ch
//	}
func (c *checker) signalers(object ssa.Value) (users map[*ssa.Function]bool, ok bool) {
	if call, isCall := object.(*ssa.Call); isCall {
		if _, isCancel := isCancelConstructor(call); isCancel {
			return c.cancelSignalers(call)
		}
	}
	users = make(map[*ssa.Function]bool)
	seen := make(map[ssa.Value]bool)
	given := false
	var visit func(v ssa.Value) bool
	visit = func(v ssa.Value) bool {
		if seen[v] {
			return true
		}
		seen[v] = true
		given = given || isGiven(v, object)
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
					if value, sole := soleValueOf(x.Addr); sole && value == v {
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
	ok = visit(object)
	if !given {
		delete(users, object.Parent())
	}
	return users, ok
}

// isGiven reports whether v, which can hold the object, is a parameter or a
// free variable of the function that makes the object, or the value of such a
// variable. Then v holds the object of another run.
func isGiven(v, object ssa.Value) bool {
	if load, ok := v.(*ssa.UnOp); ok && isLoad(load) {
		v = load.X
	}
	switch v.(type) {
	case *ssa.Parameter, *ssa.FreeVar:
		return v.Parent() == object.Parent()
	}
	return false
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
		case isWaitGroupMethod(m), isGroupMethod(m), isSemaphoreMethod(m):
			if len(common.Args) == 0 || common.Args[0] != v {
				return false
			}
			switch m.Name() {
			case "Wait", "SetLimit", "Acquire", "TryAcquire":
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
	if engine.IsNamed(engine.Deref(v.Type()), "sync", "WaitGroup") && c.libraryOnlyWaits(common, v) {
		return true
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

// libraryOnlyWaits reports whether a function of a different package gets v, and only waits for it.
func (c *checker) libraryOnlyWaits(call *ssa.CallCommon, v ssa.Value) bool {
	rs, ok := c.lookupFact(call.StaticCallee())
	if !ok {
		return false
	}
	for i, arg := range call.Args {
		if arg == v && !slices.ContainsFunc(rs.Callbacks, func(cb facts.RaceCallback) bool { return slices.Contains(cb.Waits, i) }) &&
			!slices.ContainsFunc(rs.Spawns, func(g facts.RaceSpawn) bool { return slices.Contains(g.Waits, i) }) {
			return false
		}
	}
	return true
}
