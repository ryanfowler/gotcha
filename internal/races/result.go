package races

import (
	"go/token"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file finds the functions that return the same object each time.
//
// Two calls give two values, and the analysis cannot tell that two
// values point to one object. But some functions only give access to an
// object that exists once:
//
//	func registry() *Registry { return &theRegistry }
//
//	func (s *Server) stats() *Stats { return s.statsPtr }
//
// The first function returns the address of a package variable. The
// second returns a pointer from a field that never changes. For such a
// call, the result has the location of that object, and each call with
// the same arguments names the same memory.
//
// A caller can keep the result of one call and compare it with a later
// call. Thus the pointer must never change, also not in code that the
// analysis does not see; see fixedCell.

// resultLocation returns the location that the result of a call points
// to, if the callee returns the same object each time.
func (c *checker) resultLocation(call *ssa.Call) (engine.Location, bool) {
	callee := call.Call.StaticCallee()
	if callee == nil || !c.isLocal(callee) {
		return engine.Location{}, false
	}
	l, ok := c.sameResult(callee)
	if !ok {
		return engine.Location{}, false
	}
	param, isParam := l.Root.(*ssa.Parameter)
	if !isParam {
		return l, true // a package variable
	}
	i := slices.Index(callee.Params, param)
	if i < 0 || i >= len(call.Call.Args) {
		return engine.Location{}, false
	}
	return c.locator().Rebase(l, call.Call.Args[i])
}

// sameResult returns the location of the object that each return of fn
// returns. The root of the location is a package variable or a parameter
// of fn.
func (c *checker) sameResult(fn *ssa.Function) (engine.Location, bool) {
	if l, seen := c.sameResults[fn]; seen {
		return *l, l.Root != nil
	}
	// A function that calls itself has no result until this search ends.
	result := new(engine.Location)
	c.sameResults[fn] = result
	if l, ok := c.findSameResult(fn); ok {
		*result = l
		return l, true
	}
	return engine.Location{}, false
}

func (c *checker) findSameResult(fn *ssa.Function) (engine.Location, bool) {
	// A closure can return a variable of the function around it. Each
	// call of that function makes a new variable.
	if len(fn.Blocks) == 0 || fn.Parent() != nil || fn.Signature.Results().Len() != 1 || fn.Recover != nil {
		return engine.Location{}, false
	}
	var same engine.Location
	found := false
	lc := c.locator()
	for _, b := range fn.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok {
			continue
		}
		l, ok := lc.Locate(ret.Results[0])
		if !ok || l.Birth() != nil || strings.Contains(l.Path, "[") || !c.fixedObject(ret.Results[0]) {
			return engine.Location{}, false
		}
		switch root := l.Root.(type) {
		case *ssa.Global:
		case *ssa.Parameter:
			if root.Parent() != fn {
				return engine.Location{}, false
			}
		default:
			return engine.Location{}, false
		}
		if found && !l.Same(same) {
			return engine.Location{}, false
		}
		same, found = l, true
	}
	return same, found
}

// fixedObject reports whether the pointer v, which a function returns,
// names the same object each time: v is an address inside a package
// variable or a parameter, and each pointer on the way never changes.
func (c *checker) fixedObject(v ssa.Value) bool {
	for range engine.MaxSteps {
		switch x := v.(type) {
		case *ssa.Global, *ssa.Parameter:
			return true
		case *ssa.FieldAddr:
			v = x.X
		case *ssa.UnOp:
			if !isLoad(x) || !c.fixedCell(x.X) {
				return false
			}
			v = x.X
		default:
			return false
		}
	}
	return false
}

// fixedCell reports whether the pointer in a field or in a package
// variable never changes after the initial value. The rule is more
// strict than stable:
//
//   - The name is not exported. Another package cannot assign it.
//   - No init function assigns it.
//   - Each use of its address is a load or a direct store. No code can
//     assign it through a pointer.
func (c *checker) fixedCell(addr ssa.Value) bool {
	if !c.stable(addr) {
		return false
	}
	if c.looseGlobals == nil {
		c.findLooseCells()
	}
	switch x := addr.(type) {
	case *ssa.Global:
		return !x.Object().Exported() && !c.looseGlobals[x]
	case *ssa.FieldAddr:
		key, ok := engine.ResolveFieldKey(x)
		return ok && !token.IsExported(key.FieldName[strings.LastIndexByte(key.FieldName, '.')+1:]) && !c.looseFields[key]
	}
	return false
}

// findLooseCells fills looseGlobals and looseFields: the package
// variables and fields that fixedCell must refuse.
func (c *checker) findLooseCells() {
	c.looseGlobals = make(map[*ssa.Global]bool)
	c.looseFields = make(map[engine.FieldKey]bool)
	var operands []*ssa.Value
	for _, fn := range collectAllPkgFuncs(c.prog) {
		// The initializer of the package has the name "init". It gives
		// each variable its initial value. A declared init function
		// has a name such as "init#1".
		declaredInit := strings.HasPrefix(fn.Name(), "init#")
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				store, isStore := instr.(*ssa.Store)
				load, isLoad := instr.(*ssa.UnOp)
				isLoad = isLoad && load.Op == token.MUL
				operands = instr.Operands(operands[:0])
				for _, op := range operands {
					g, ok := (*op).(*ssa.Global)
					if !ok {
						continue
					}
					direct := isLoad && load.X == g || isStore && store.Addr == g && store.Val != ssa.Value(g)
					if _, field := instr.(*ssa.FieldAddr); field {
						direct = true // the address of a part, not of the pointer
					}
					if !direct || isStore && declaredInit {
						c.looseGlobals[g] = true
					}
				}
				fa, ok := instr.(*ssa.FieldAddr)
				if !ok || fa.Referrers() == nil {
					continue
				}
				for _, ref := range *fa.Referrers() {
					switch ref := ref.(type) {
					case *ssa.UnOp:
						if ref.Op == token.MUL {
							continue
						}
					case *ssa.Store:
						if ref.Addr == fa && ref.Val != ssa.Value(fa) {
							continue
						}
					case *ssa.FieldAddr, *ssa.DebugRef:
						continue
					}
					if key, ok := engine.ResolveFieldKey(fa); ok {
						c.looseFields[key] = true
					}
				}
			}
		}
	}
}
