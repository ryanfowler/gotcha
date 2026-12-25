package races

import (
	"go/types"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

func (c *checker) locator() engine.Locator {
	if c.baseLocator.Stable != nil {
		return c.baseLocator
	}
	return engine.Locator{Stable: c.stable, StableMap: c.stableMap, Result: c.resultLocation}
}

func (c *checker) locatorFor(ctx context) engine.Locator {
	if len(ctx) == 0 {
		return c.locator()
	}
	return engine.Locator{
		StableMap: c.stableMap,
		Result:    c.resultLocation,
		Stable: func(addr ssa.Value) bool {
			if c.stable(addr) {
				return true
			}
			fa, ok := addr.(*ssa.FieldAddr)
			if !ok {
				return false
			}
			p, ok := fa.X.(*ssa.Parameter)
			if !ok {
				return false
			}
			ptr, ok := p.Type().Underlying().(*types.Pointer)
			if !ok {
				return false
			}
			st, ok := ptr.Elem().Underlying().(*types.Struct)
			if !ok || fa.Field >= st.NumFields() {
				return false
			}
			_, pinned := ctx[ctxKey{param: p, field: st.Field(fa.Field).Name()}]
			return pinned
		},
	}
}

// stableMap reports whether v resolves to a local map that is never mutated
// after its initial population (before any goroutine starts or any lookup runs).
func (c *checker) stableMap(v ssa.Value) bool {
	for range engine.MaxSteps {
		switch x := v.(type) {
		case *ssa.MakeMap:
			return c.isStableMakeMap(x)
		case *ssa.ChangeType:
			v = x.X
		case *ssa.FreeVar:
			val, ok := engine.CapturedValue(x)
			if !ok {
				return false
			}
			v = val
		case *ssa.UnOp:
			if isLoad(x) {
				if val, ok := engine.SoleValue(x.X); ok {
					v = val
					continue
				}
			}
			return false
		default:
			return false
		}
	}
	return false
}

func (c *checker) isStableMakeMap(mm *ssa.MakeMap) bool {
	if c.stableMaps == nil {
		c.stableMaps = make(map[*ssa.MakeMap]bool)
	}
	if res, ok := c.stableMaps[mm]; ok {
		return res
	}
	c.stableMaps[mm] = false
	fn := mm.Parent()
	if fn == nil {
		return false
	}
	var updates []*ssa.MapUpdate
	var reads []ssa.Instruction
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
			switch x := ref.(type) {
			case *ssa.DebugRef, *ssa.BinOp:
			case *ssa.Lookup:
				if x.X != v {
					return false
				}
				if x.Parent() == fn {
					reads = append(reads, x)
				}
			case *ssa.Range:
				if x.X != v {
					return false
				}
				if x.Parent() == fn {
					reads = append(reads, x)
				}
			case *ssa.MapUpdate:
				if x.Map != v || x.Parent() != fn {
					return false
				}
				updates = append(updates, x)
			case *ssa.ChangeType:
				if !visit(x) {
					return false
				}
			case *ssa.UnOp:
				if !isLoad(x) || !visit(x) {
					return false
				}
			case *ssa.Store:
				if x.Addr == v {
					continue
				}
				if val, sole := engine.SoleValue(x.Addr); sole && val == v {
					if !visit(x.Addr) {
						return false
					}
					continue
				}
				return false
			case *ssa.MakeClosure:
				cl, ok := x.Fn.(*ssa.Function)
				if !ok || !c.isLocal(cl) {
					return false
				}
				for i, b := range x.Bindings {
					if b == v && (i >= len(cl.FreeVars) || !visit(cl.FreeVars[i])) {
						return false
					}
				}
			case ssa.CallInstruction:
				if b, isBuiltin := x.Common().Value.(*ssa.Builtin); isBuiltin && b.Name() == "len" {
					continue
				}
				return false
			default:
				return false
			}
		}
		return true
	}
	if !visit(mm) {
		return false
	}
	if len(updates) > 0 {
		var spawns []ssa.Instruction
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if c.maySpawnInFunc(instr) {
					spawns = append(spawns, instr)
				}
			}
		}
		for _, mu := range updates {
			for _, sp := range spawns {
				if engine.MayPrecede(sp, mu, nil) {
					return false
				}
			}
			for _, rd := range reads {
				if engine.MayPrecede(rd, mu, nil) {
					return false
				}
			}
		}
	}
	c.stableMaps[mm] = true
	return true
}
