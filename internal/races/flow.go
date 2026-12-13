package races

import (
	"go/token"
	"go/types"
	"maps"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// signals is a set of channel sets. It tells for every possible channel
// set m whether something holds for m; bit m stands for the set m.
type signals uint16

const everySignal signals = 1<<channelSets - 1

func (s signals) has(m channel) bool { return s&(1<<m) != 0 }

// without returns the channel sets that have nothing in common with m.
func without(m channel) signals {
	var out signals
	for set := channel(0); set < channelSets; set++ {
		if set&m == 0 {
			out |= 1 << set
		}
	}
	return out
}

// flow is the view of one function that the race check needs: what can
// order an event before, after, and between its instructions.
//
// A race needs only one path on which no event of the other goroutine
// was seen. The flow therefore asks "is there a path that avoids these
// channels", and not "can the code wait".
//
// A loop is an exception. The path that runs a loop zero times is often
// not possible, as in
//
//	for range n { <-done }
//
// A path that leaves a loop, or that takes the branch around a loop,
// counts as one that ran the loop.
//
// Each case of a select statement is a path of its own: a case that
// receives from a timer does not wait for the other goroutine.
type flow struct {
	fn *ssa.Function
	// passes gives the channel sets that an instruction lets pass: the
	// instruction does not wait on a channel of the set.
	passes func(ssa.Instruction) signals
	// blockIn gives the free signals at the entry of each block index (0 for
	// unreachable blocks).
	blockIn []signals
	// free gives, for an instruction whose value differs from blockIn[b.Index],
	// the channel sets for which a path from function entry avoids the whole
	// set. Nil when no instruction differs from its block's entry value.
	free map[ssa.Instruction]signals
	// blockEnd gives the channels released after the end of each block index.
	// Nil when no instruction releases any channel (or for 1-block functions).
	blockEnd []channel
	// after gives, for an instruction whose value differs from blockEnd[b.Index]
	// (or is non-zero when blockEnd is nil), the channels on which the function
	// can signal after the instruction.
	after map[ssa.Instruction]channel
	loops []loop

	orders *orders

	throughVal  signals
	throughDone bool
}

// freeAt returns the channel sets for which a path from function entry to
// instr avoids the whole set (0 for unreachable instructions).
func (f *flow) freeAt(instr ssa.Instruction) signals {
	if instr == nil || f == nil || instr.Parent() != f.fn {
		return 0
	}
	b := instr.Block()
	if b == nil || b.Index >= len(f.blockIn) {
		return 0
	}
	base := f.blockIn[b.Index]
	if base == 0 {
		return 0
	}
	if f.free != nil {
		if s, ok := f.free[instr]; ok {
			return s
		}
	}
	return base
}

// afterAt returns the channels on which the function can signal after instr.
func (f *flow) afterAt(instr ssa.Instruction) channel {
	if instr == nil || f == nil || instr.Parent() != f.fn {
		return 0
	}
	if f.after != nil {
		if c, ok := f.after[instr]; ok {
			return c
		}
	}
	if f.blockEnd != nil {
		if b := instr.Block(); b != nil && b.Index < len(f.blockEnd) {
			return f.blockEnd[b.Index]
		}
	}
	return 0
}

// loop is a natural loop and the channels on which it can wait.
type loop struct {
	header  *ssa.BasicBlock
	blocks  map[*ssa.BasicBlock]bool
	exits   map[*ssa.BasicBlock]bool // the blocks that follow the loop
	acquire channel
}

// singleBlockIn is a shared read-only entry-signal slice for 1-block
// functions (go/ssa guarantees the entry block has no predecessors).
var singleBlockIn = []signals{everySignal}

func newFlow(fn *ssa.Function, o *orders, passes func(ssa.Instruction) signals) *flow {
	f := &flow{fn: fn, orders: o, passes: passes}
	nBlocks := len(fn.Blocks)
	if nBlocks == 0 {
		return f
	}
	if nBlocks == 1 {
		f.blockIn = singleBlockIn
		b := fn.Blocks[0]
		s := everySignal
		hasRelease := false
		for _, instr := range b.Instrs {
			if s != everySignal {
				if f.free == nil {
					f.free = make(map[ssa.Instruction]signals)
				}
				f.free[instr] = s
			}
			s &= passes(instr)
			if !hasRelease && o.of(instr).release != 0 {
				hasRelease = true
			}
		}
		if hasRelease {
			var sum channel
			for j := len(b.Instrs) - 1; j >= 0; j-- {
				if sum != 0 {
					if f.after == nil {
						f.after = make(map[ssa.Instruction]channel)
					}
					f.after[b.Instrs[j]] = sum
				}
				sum |= o.of(b.Instrs[j]).release
			}
		}
		return f
	}
	f.findLoops()

	in := make([]signals, nBlocks)
	out := make([]signals, nBlocks)
	in[0] = everySignal
	work := make([]*ssa.BasicBlock, 1, nBlocks)
	work[0] = fn.Blocks[0]
	for head := 0; head < len(work); head++ {
		b := work[head]
		s := in[b.Index]
		for _, instr := range b.Instrs {
			s &= passes(instr)
		}
		out[b.Index] = s
		for _, succ := range b.Succs {
			if next := in[succ.Index] | s&without(f.left(b, succ, nil, nil)|acquiredBy(chosen(b, succ))); next != in[succ.Index] {
				in[succ.Index] = next
				work = append(work, succ)
			}
		}
	}
	f.blockIn = in
	for _, b := range fn.Blocks {
		base := in[b.Index]
		if base == 0 || out[b.Index] == base {
			continue
		}
		s := base
		for _, instr := range b.Instrs {
			if s != base {
				if f.free == nil {
					f.free = make(map[ssa.Instruction]signals)
				}
				f.free[instr] = s
			}
			s &= passes(instr)
		}
	}

	// Only run the backward release fixpoint if at least one instruction can
	// release a channel.
	hasRelease := false
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if o.of(instr).release != 0 {
				hasRelease = true
				break
			}
		}
		if hasRelease {
			break
		}
	}
	if hasRelease {
		start := make([]channel, nBlocks) // releases from the block start on
		end := make([]channel, nBlocks)   // releases after the block end
		for changed := true; changed; {
			changed = false
			for i := nBlocks - 1; i >= 0; i-- {
				b := fn.Blocks[i]
				var sum channel
				for _, succ := range b.Succs {
					sum |= start[succ.Index]
				}
				end[i] = sum
				for j := len(b.Instrs) - 1; j >= 0; j-- {
					sum |= o.of(b.Instrs[j]).release
				}
				if sum != start[i] {
					start[i], changed = sum, true
				}
			}
		}
		f.blockEnd = end
		for i, b := range fn.Blocks {
			base := end[i]
			if start[i] == base {
				continue
			}
			sum := base
			for j := len(b.Instrs) - 1; j >= 0; j-- {
				if sum != base {
					if f.after == nil {
						f.after = make(map[ssa.Instruction]channel)
					}
					f.after[b.Instrs[j]] = sum
				}
				sum |= o.of(b.Instrs[j]).release
			}
		}
	}
	return f
}

// findLoops finds the loops that can wait.
func (f *flow) findLoops() {
	var byHeader map[*ssa.BasicBlock]map[*ssa.BasicBlock]bool
	var headers []*ssa.BasicBlock
	for _, b := range f.fn.Blocks {
		for _, header := range b.Succs {
			if !header.Dominates(b) {
				continue
			}
			if byHeader == nil {
				byHeader = make(map[*ssa.BasicBlock]map[*ssa.BasicBlock]bool)
			}
			body := byHeader[header]
			if body == nil {
				body = map[*ssa.BasicBlock]bool{header: true}
				byHeader[header] = body
				headers = append(headers, header)
			}
			work := []*ssa.BasicBlock{b}
			for len(work) > 0 {
				x := work[len(work)-1]
				work = work[:len(work)-1]
				if !body[x] {
					body[x] = true
					work = append(work, x.Preds...)
				}
			}
		}
	}
	for _, header := range headers {
		blocks := byHeader[header]
		var acquire channel
		for b := range maps.Keys(blocks) {
			for _, instr := range b.Instrs {
				acquire |= f.orders.of(instr).acquire
			}
		}
		if acquire == 0 {
			continue
		}
		exits := make(map[*ssa.BasicBlock]bool)
		for b := range maps.Keys(blocks) {
			for _, succ := range b.Succs {
				if !blocks[succ] {
					exits[succ] = true
				}
			}
		}
		f.loops = append(f.loops, loop{header: header, blocks: blocks, exits: exits, acquire: acquire})
	}
}

// left returns the channels of the loops that the edge leaves or
// bypasses.
// A loop that contains the block inside does not count: the path started
// in the loop. The waits that are deaf to the speaker of h do not count; h
// can be nil.
func (f *flow) left(from, to, inside *ssa.BasicBlock, h *hearing) channel {
	var sum channel
	for _, l := range f.loops {
		if l.blocks[inside] || l.blocks[to] {
			continue
		}
		if l.blocks[from] || (l.exits[to] && slices.Contains(from.Succs, l.header)) {
			if h == nil {
				sum |= l.acquire
				continue
			}
			for b := range l.blocks {
				for _, instr := range b.Instrs {
					if acquire := f.orders.of(instr).acquire; acquire&^sum != 0 && !h.deaf(instr) {
						sum |= acquire
					}
				}
			}
		}
	}
	return sum
}

// acquiredBy returns the channels on which a case of a select statement
// waits. st can be nil.
func acquiredBy(st *ssa.SelectState) channel {
	if st == nil {
		return 0
	}
	return selectCase(st).acquire
}

// chosen returns the case of a select statement whose body the edge
// enters, or nil.
func chosen(from, to *ssa.BasicBlock) *ssa.SelectState {
	branch, ok := from.Instrs[len(from.Instrs)-1].(*ssa.If)
	if !ok || from.Succs[0] != to || from.Succs[1] == to {
		return nil
	}
	cond, ok := branch.Cond.(*ssa.BinOp)
	if !ok || cond.Op != token.EQL {
		return nil
	}
	index, ok := cond.X.(*ssa.Extract)
	if !ok || index.Index != 0 {
		return nil
	}
	sel, ok := index.Tuple.(*ssa.Select)
	if !ok {
		return nil
	}
	k, ok := cond.Y.(*ssa.Const)
	if !ok || k.Int64() < 0 || k.Int64() >= int64(len(sel.States)) {
		return nil
	}
	return sel.States[k.Int64()]
}

// reaches reports whether a path from a to b avoids the channels of m
// and does not execute the instruction birth. If b is birth, then b works
// on a new object, and the answer is false. The path can contain the waits
// that are deaf to the speaker of h; h can be nil.
func (f *flow) reaches(a, b ssa.Instruction, m channel, birth ssa.Instruction, h *hearing) bool {
	if b == birth || exclude(a, b) {
		return false
	}
	return engine.Reaches(a, b,
		func(instr ssa.Instruction) bool { return instr == birth || !f.passes(instr).has(m) && !h.deaf(instr) },
		func(from, to *ssa.BasicBlock) bool {
			if st := chosen(from, to); acquiredBy(st)&m != 0 && !h.deafCase(st) {
				return true
			}
			return f.left(from, to, a.Block(), nil)&m != 0 && f.left(from, to, a.Block(), h)&m != 0
		})
}

// enters reports whether a path from the function entry to b avoids the
// channels of m, ignoring waits that are deaf to the speaker of h.
func (f *flow) enters(b ssa.Instruction, m channel, h *hearing) bool {
	if len(f.fn.Blocks) == 0 || len(f.fn.Blocks[0].Instrs) == 0 {
		return false
	}
	entry := f.fn.Blocks[0].Instrs[0]
	if b == entry {
		return true
	}
	if !f.passes(entry).has(m) && !h.deaf(entry) {
		return false
	}
	return f.reaches(entry, b, m, nil, h)
}

// leaves returns the channel sets that a path from a to the end of the
// function can avoid.
func (f *flow) leaves(a ssa.Instruction) signals {
	var out signals
	for m := channel(0); m < channelSets; m++ {
		for _, ret := range f.successes() {
			if f.reaches(a, ret, m, nil, nil) {
				out |= 1 << m
				break
			}
		}
	}
	return out
}

var errorType = types.Universe.Lookup("error").Type()

// through returns the channel sets that a call of the function can avoid.
func (f *flow) through() signals {
	if f.throughDone {
		return f.throughVal
	}
	f.throughDone = true
	var okOut, allOut signals
	hasOK := false
	for _, b := range f.fn.Blocks {
		if len(b.Instrs) == 0 {
			continue
		}
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok {
			continue
		}
		s := f.freeAt(ret)
		allOut |= s
		if !abandonsWait(ret) {
			hasOK = true
			okOut |= s
		}
	}
	if hasOK {
		f.throughVal = okOut
	} else {
		f.throughVal = allOut
	}
	return f.throughVal
}

func (f *flow) returns() []*ssa.Return {
	var out []*ssa.Return
	for _, b := range f.fn.Blocks {
		if len(b.Instrs) == 0 {
			continue
		}
		if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok {
			out = append(out, ret)
		}
	}
	return out
}

// successes returns the returns of the function, without those that tell
// the caller that a wait failed:
//
//	select {
//	case <-done:
//		return nil
//	case <-time.After(limit):
//		return errors.New("timeout")
//	}
//
// The caller can see that the goroutine did not finish, and normally
// stops. What the caller does later is therefore no evidence. If the
// function has no other returns, all of them count.
func (f *flow) successes() []*ssa.Return {
	all := f.returns()
	if ok := slices.DeleteFunc(slices.Clone(all), abandonsWait); len(ok) > 0 {
		return ok
	}
	return all
}

// abandonsWait reports whether a return statement belongs to a case of a
// select statement and returns an error that is not nil.
func abandonsWait(ret *ssa.Return) bool {
	if len(ret.Results) == 0 || ret.Block().Index == 0 {
		return false
	}
	err := returned(ret, len(ret.Results)-1)
	if !types.Identical(err.Type(), errorType) {
		return false
	}
	inSelect := false
	errNonNil := false
	switch x := err.(type) {
	case *ssa.MakeInterface:
		errNonNil = true
	case *ssa.UnOp:
		// A package variable such as context.DeadlineExceeded.
		if _, ok := x.X.(*ssa.Global); ok && isLoad(x) {
			errNonNil = true
		}
	case *ssa.Call:
		if makesError(x) {
			errNonNil = true
		}
	}
	visitGuards(ret, func(g guard) bool {
		if g.isSelect() {
			inSelect = true
		}
		if !errNonNil {
			if cond, ok := g.cond.(*ssa.BinOp); ok && cond.X == err && isNilConst(cond.Y) &&
				(cond.Op == token.NEQ && g.holds || cond.Op == token.EQL && !g.holds) {
				errNonNil = true
			}
		}
		return !(inSelect && errNonNil)
	})
	return inSelect && errNonNil
}

// returned returns result i of a return statement. In a function with a
// defer statement, SSA form stores the result in a variable first.
func returned(ret *ssa.Return, i int) ssa.Value {
	load, ok := ret.Results[i].(*ssa.UnOp)
	if !ok || !isLoad(load) {
		return ret.Results[i]
	}
	if _, local := load.X.(*ssa.Alloc); local {
		for _, instr := range slices.Backward(ret.Block().Instrs) {
			if store, ok := instr.(*ssa.Store); ok && store.Addr == load.X {
				return store.Val
			}
		}
	}
	return load
}

func isNilConst(v ssa.Value) bool {
	k, ok := v.(*ssa.Const)
	return ok && k.Value == nil
}

// makesError reports whether a call always returns an error: errors.New,
// fmt.Errorf, or the method Err of a context, which code calls after the
// context is done.
func makesError(call *ssa.Call) bool {
	obj := call.Call.Method
	if callee := call.Call.StaticCallee(); callee != nil {
		obj, _ = callee.Object().(*types.Func)
	}
	if obj == nil || obj.Pkg() == nil {
		return false
	}
	switch obj.Pkg().Path() + "." + obj.Name() {
	case "errors.New", "fmt.Errorf", "context.Err":
		return true
	}
	return false
}
