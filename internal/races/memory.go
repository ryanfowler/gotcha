package races

import (
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// blockSplit caches the noteSplit result for one basic block.
// splitOn is immutable once cached and may be shared across accesses.
type blockSplit struct {
	maybe   bool
	split   bool
	splitOn []engine.Location
}

func (c *checker) blockSplit(b *ssa.BasicBlock) blockSplit {
	if b.Index == 0 || len(b.Instrs) == 0 {
		// Entry block has no predecessors, hence no controlling branch guards.
		return blockSplit{}
	}
	if bs, ok := c.blockSplits[b]; ok {
		return bs
	}
	var bs blockSplit
	visitGuards(b.Instrs[0], func(g guard) bool {
		bs.maybe = bs.maybe || !g.loop
		value, ok := g.comparedValue()
		if !ok {
			return true
		}
		if load, ok := value.(*ssa.UnOp); ok && isLoad(load) {
			if l, ok := c.locator().Locate(load.X); ok {
				bs.splitOn = append(bs.splitOn, l)
				return true
			}
		}
		bs.split = true
		return true
	})
	if len(bs.splitOn) > 0 {
		bs.splitOn = slices.Clip(bs.splitOn)
	}
	if c.blockSplits == nil {
		c.blockSplits = make(map[*ssa.BasicBlock]blockSplit)
	}
	c.blockSplits[b] = bs
	return bs
}

func applyBlockSplit(a *access, bs blockSplit) {
	a.maybe = a.maybe || bs.maybe
	a.split = a.split || bs.split
	if len(bs.splitOn) > 0 {
		if len(a.splitOn) == 0 {
			a.splitOn = bs.splitOn
		} else {
			a.splitOn = append(slices.Clip(a.splitOn), bs.splitOn...)
		}
	}
}

// noteSplit records the conditions of the form "value == constant" under
// which instr runs. The goroutines of a loop often divide the work in
// this way:
//
//	for i := range 2 {
//		go func() { if i == 0 { a = f() } else { b = g() } }()
//	}
func (c *checker) noteSplit(a *access, instr ssa.Instruction) {
	applyBlockSplit(a, c.blockSplit(instr.Block()))
}

// extraAccesses returns the non-direct-memory accesses of one instruction
// (builtins, stdlib uses, testing.T uses, WaitGroup uses, channel uses).
func (c *checker) extraAccesses(instr ssa.Instruction, ctx context) []access {
	switch x := instr.(type) {
	case *ssa.Call, *ssa.Defer:
		ci := x.(ssa.CallInstruction)
		if out := c.builtinUses(ci, ctx); len(out) > 0 {
			return out
		}
		if out := c.stdlibUses(ci, ctx); len(out) > 0 {
			return out
		}
		if a, ok := c.testUse(instr); ok {
			return []access{a}
		}
		if a, ok := c.waitGroupUse(instr); ok {
			return []access{a}
		}
		return c.channelUses(instr)
	case *ssa.Send, *ssa.Select:
		return c.channelUses(instr)
	default:
		return nil
	}
}

// builtinUses returns memory accesses of built-in calls (or defers) that can
// touch multiple operands (such as copy) or slice elements (clear, append).
func (c *checker) builtinUses(instr ssa.CallInstruction, ctx context) []access {
	common := instr.Common()
	b, isBuiltin := common.Value.(*ssa.Builtin)
	if !isBuiltin {
		return nil
	}
	switch b.Name() {
	case "copy", "clear", "append":
	default:
		return nil
	}
	lc := c.locatorFor(ctx)
	var out []access
	addSlice := func(v ssa.Value, step string, write bool) {
		if isSlice(v) {
			if l, ok := lc.Locate(v); ok {
				l.Path += step
				out = append(out, access{at: instr, pos: instr.Pos(), loc: l, use: useMemory, write: write})
			}
		}
	}
	switch b.Name() {
	case "copy":
		if len(common.Args) == 2 {
			// copy writes dst[0..min(len(dst),len(src))] and reads src[0..min(...)].
			// Using "[0..]" avoids false positives against disjoint tail indices
			// while still overlapping full-slice accesses "[*]".
			addSlice(common.Args[0], "[0..]", true)
			addSlice(common.Args[1], "[0..]", false)
		}
	case "clear":
		if len(common.Args) == 1 {
			addSlice(common.Args[0], "[*]", true)
		}
	case "append":
		if len(common.Args) == 2 {
			if a, ok := c.appendWrite(instr, lc, common.Args[0], common.Args[1]); ok {
				out = append(out, a)
			}
			addSlice(common.Args[1], "[*]", false)
		}
	}
	return out
}

// modelsOff disables the models of stdlibUses. A test sets it to see
// what the analysis derives from the source of the standard library.
var modelsOff bool

// stdlibUses returns the memory that a call or a deferred call of the
// standard library, or of a common library, uses, as a model tells it.
//
// The analysis derives the accesses of a library from its source; see
// exportFacts and cover. A model adds what the source does not show:
//
//   - An effect that depends on the data, such as the writes of a sort.
//   - An effect of code that has no Go source or that an interface hides.
//   - An effect that the documentation states for each call, such as the
//     change of a reader by Read, which the source skips at the end of the
//     data.
//
// Package engine has the models; see engine.StdlibUses. Do not add a model for an
// effect that the source shows on each path.
func (c *checker) stdlibUses(instr ssa.CallInstruction, ctx context) []access {
	common := instr.Common()
	if modelsOff {
		return nil
	}
	if use, ok := c.orders.exclusive(instr); ok {
		l, ok := c.locatorFor(ctx).Locate(use.object)
		if !ok {
			return nil
		}
		l.Path += engine.SomeState + use.limit.Part
		return []access{{at: instr, pos: instr.Pos(), loc: l, use: useMemory, write: true, limit: use.limit}}
	}
	var out []access
	for use := range engine.StdlibUses(common) {
		if l, ok := locateUse(c.locatorFor(ctx), use); ok {
			if (use.Memory == engine.Object || use.Memory == engine.Delegate) && hidesFields(common.StaticCallee()) {
				l.Path += engine.SomeState
			}
			out = append(out, access{at: instr, pos: instr.Pos(), loc: l, use: useMemory, write: use.Write})
		}
	}
	return out
}

// hidesFields reports whether a model of callee must not claim that it uses the
// complete receiver. A model tells that a method uses its receiver, but not
// which field. The facts of the package name the fields that other methods use.
func hidesFields(callee *ssa.Function) bool {
	if callee == nil || callee.Signature.Recv() == nil || !onlyAccessFacts(callee.Object().Pkg().Path()) {
		return false
	}
	_, ok := pointee(callee.Signature.Recv().Type()).Underlying().(*types.Struct)
	return ok
}

// locateUse returns the location of the memory of a use. ok is false if the
// code does not name it, or if the analysis does not follow such memory.
func locateUse(lc engine.Locator, use engine.StdlibUse) (l engine.Location, ok bool) {
	t := use.Value.Type()
	path := ""
	switch use.Memory {
	case engine.Object, engine.Delegate:
		if use.Field != "" {
			path = "." + use.Field
		}
	case engine.MapEntries:
		if !isMap(use.Value) {
			return l, false
		}
		return lc.Contents(use.Value)
	case engine.Elements, engine.SpareElements:
		path = "[*]"
		if _, ok := t.Underlying().(*types.Pointer); ok {
			path, t = "*[*]", pointee(t)
		}
		if _, ok := t.Underlying().(*types.Slice); !ok {
			return l, false
		}
	case engine.FirstElements:
		if !isSlice(use.Value) {
			return l, false
		}
		path = "[0..]"
	default:
		// engine.ElementOrder: the location of a list has one name for all its
		// memory, but a change of the order does not conflict with Len, for
		// example. The source of the list tells which fields change.
		return l, false
	}
	l, ok = lc.Locate(use.Value)
	l.Path += path
	return l, ok
}

// pointee returns the type that t points to, or t if it is not a pointer.
func pointee(t types.Type) types.Type {
	if ptr, ok := t.Underlying().(*types.Pointer); ok {
		return ptr.Elem()
	}
	return t
}

func isSlice(v ssa.Value) bool {
	_, ok := v.Type().Underlying().(*types.Slice)
	return ok
}

// access returns the access that an instruction makes to a variable, a
// field, or the contents of a map.
func (c *checker) access(instr ssa.Instruction, ctx context) (a access, ok bool) {
	lc := c.locatorFor(ctx)
	a.at, a.pos, a.use = instr, instr.Pos(), useMemory
	switch x := instr.(type) {
	case *ssa.Store:
		if engine.IsSelfStore(x) {
			return a, false
		}
		a.write = true
		a.effect = report.RaceConsequence(x.Val.Type())
		a.loc, ok = lc.Locate(x.Addr)
	case *ssa.UnOp:
		if x.Op != token.MUL {
			return a, false
		}
		a.effect = report.ReadConsequence(x)
		a.loc, ok = lc.Locate(x.X)
		if f, isField := x.X.(*ssa.FieldAddr); isField && !a.pos.IsValid() {
			a.pos = f.Pos()
		}
	case *ssa.MapUpdate:
		a.write, a.effect = true, report.ConsequenceCrash
		a.loc, ok = lc.Contents(x.Map)
	case *ssa.Lookup:
		if isMap(x.X) {
			// The runtime stops the program if it sees a race on a map.
			a.effect = report.ConsequenceCrash
			a.loc, ok = lc.Contents(x.X)
		}
	case *ssa.Convert:
		if basic, isBasic := x.Type().Underlying().(*types.Basic); isBasic && basic.Kind() == types.String && isSlice(x.X) {
			if l, located := lc.Locate(x.X); located {
				l.Path += "[*]"
				a.loc, ok = l, true
			}
		}
	case *ssa.Range:
		if isMap(x.X) {
			// The runtime stops the program if it sees a race on a map.
			a.effect = report.ConsequenceCrash
			a.loc, ok = lc.Contents(x.X)
		}
	case *ssa.Call:
		if b, isBuiltin := x.Call.Value.(*ssa.Builtin); isBuiltin {
			if len(x.Call.Args) == 0 {
				return a, false
			}
			arg := x.Call.Args[0]
			switch b.Name() {
			case "delete", "clear":
				a.write = true
			case "len":
			default:
				return a, false
			}
			if isMap(arg) {
				if a.write {
					a.effect = report.ConsequenceCrash
				}
				a.loc, ok = lc.Contents(arg)
			}
			return a, ok
		}
		callee := x.Call.StaticCallee()
		if callee == nil || callee.Object() == nil || callee.Object().Pkg() == nil ||
			callee.Object().Pkg().Path() != "sync/atomic" {
			return a, false
		}
		target := atomicTarget(&x.Call, callee)
		if target == nil {
			return a, false
		}
		a.atomic, a.write = true, !strings.HasPrefix(callee.Name(), "Load")
		a.loc, ok = lc.Locate(target)
	}
	return a, ok
}

// atomicTarget returns the target address of a sync/atomic function or method
// call, extracting the bound receiver from a MakeClosure when callee is a
// bound method wrapper.
func atomicTarget(common *ssa.CallCommon, callee *ssa.Function) ssa.Value {
	if strings.HasPrefix(callee.Synthetic, "bound method") {
		if mc, ok := common.Value.(*ssa.MakeClosure); ok && len(mc.Bindings) == 1 {
			return mc.Bindings[0]
		}
		return nil
	}
	if len(common.Args) > 0 {
		return common.Args[0]
	}
	return nil
}

func isMap(v ssa.Value) bool {
	_, ok := v.Type().Underlying().(*types.Map)
	return ok
}
