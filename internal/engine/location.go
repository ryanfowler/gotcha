package engine

import (
	"go/types"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// Location names one piece of memory from the view of one function: a
// variable, a field, or the contents of a map. Two equal locations are
// the same memory, as long as the function does not execute the
// instruction Birth again between the two uses.
//
// A LockKey names memory in a form that other functions can translate.
// A Location cannot leave its function, but it also names local
// variables and the objects that a call returns.
type Location struct {
	// Root is the variable (*ssa.Alloc, *ssa.Global, *ssa.FreeVar), or
	// the pointer or map value, at which the path starts.
	Root ssa.Value
	// Path leads from the root to the memory. Each step is ".name" for
	// a field, "*" for a pointer load, or "[]" for the contents of a map.
	Path string

	name string // the source name of the root, if it has one
}

// Same reports whether l and o are the same location.
func (l Location) Same(o Location) bool { return l.Root == o.Root && l.Path == o.Path }

// Overlaps reports whether l and o share memory: they are equal, or one
// is a struct and the other is a field inside it.
func (l Location) Overlaps(o Location) bool {
	if l.Root != o.Root {
		return false
	}
	long, short := l.Path, o.Path
	if len(long) < len(short) {
		long, short = short, long
	}
	rest, ok := strings.CutPrefix(long, short)
	return ok && (rest == "" || rest[0] == '.') && !strings.ContainsAny(rest, "*[")
}

// Birth returns the instruction that creates the root, or nil if the
// root exists for the whole run of the function.
func (l Location) Birth() ssa.Instruction {
	birth, _ := l.Root.(ssa.Instruction)
	return birth
}

// String returns the location as the source code writes it, such as
// "s.count". A root without a name is shown as its type.
func (l Location) String() string {
	name := l.name
	if name == "" {
		t := l.Root.Type()
		if ptr, ok := t.Underlying().(*types.Pointer); ok {
			t = ptr.Elem()
		}
		name = types.TypeString(t, func(*types.Package) string { return "" })
	}
	return name + strings.ReplaceAll(strings.ReplaceAll(l.Path, "*", ""), "[]", "[...]")
}

// Locator finds the locations that the code of a function uses.
type Locator struct {
	// Stable reports whether the pointer or map that is stored in a
	// field or package variable always stays the same. The argument is
	// the address of that field or variable.
	Stable func(addr ssa.Value) bool

	steps int // the variables that the search went through
}

// MaxSteps is the number of steps that a search for the origin of a value
// makes. Variables can form a cycle, as after "a = b; b = a".
const MaxSteps = 50

// Locate returns the location that v points to. v is an address or a
// pointer, or a map; for a map the caller adds the step to its contents,
// see Contents.
//
// It fails for an element of a slice or an array, because two indices
// can name different elements, and for memory behind a pointer that can
// change.
func (lc Locator) Locate(v ssa.Value) (Location, bool) {
	switch x := v.(type) {
	case *ssa.Const, *ssa.IndexAddr:
		return Location{}, false
	case *ssa.Alloc:
		return Location{Root: x, name: variableName(x)}, true
	case *ssa.Global:
		return Location{Root: x, name: x.Name()}, true
	case *ssa.Parameter, *ssa.FreeVar:
		return Location{Root: x, name: x.Name()}, true
	case *ssa.MakeInterface:
		// An interface that holds a pointer points to the same object.
		if _, ok := x.X.Type().Underlying().(*types.Pointer); ok {
			return lc.Locate(x.X)
		}
	case *ssa.TypeAssert:
		if _, ok := x.Type().Underlying().(*types.Pointer); ok && !x.CommaOk {
			return lc.Locate(x.X)
		}
	case *ssa.ChangeType:
		return lc.Locate(x.X)
	case *ssa.FieldAddr:
		name, ok := fieldAddrName(x)
		l, found := lc.Locate(x.X)
		if !ok || !found {
			return Location{}, false
		}
		l.Path += "." + name
		return l, true
	case *ssa.UnOp:
		if isLoad(x) {
			return lc.locateLoaded(x)
		}
	}
	return Location{Root: v}, true
}

// Contents returns the location of the entries of a map.
func (lc Locator) Contents(m ssa.Value) (Location, bool) {
	l, ok := lc.Locate(m)
	l.Path += "[]"
	return l, ok
}

// Rebase translates a location of a called function to the function that
// calls it. v is the value that the caller has for the root of l: the
// argument for a parameter, or the captured variable.
func (lc Locator) Rebase(l Location, v ssa.Value) (Location, bool) {
	base, ok := Location{}, false
	path := l.Path
	switch v.(type) {
	case *ssa.Alloc, *ssa.FreeVar:
		if rest, loaded := strings.CutPrefix(path, "*"); loaded {
			base, ok = lc.locateContent(v)
			path = rest
			break
		}
		base, ok = lc.Locate(v)
	default:
		base, ok = lc.Locate(v)
	}
	if !ok {
		return Location{}, false
	}
	base.Path += path
	return base, true
}

// locateLoaded returns the location behind a pointer or map that was
// loaded from memory.
func (lc Locator) locateLoaded(load *ssa.UnOp) (Location, bool) {
	if _, ok := load.X.(*ssa.IndexAddr); ok {
		// The element is not known, but the loaded value is one value.
		return Location{Root: load}, true
	}
	return lc.locateContent(load.X)
}

// locateContent returns the location behind the pointer or map that is
// stored at the address cell.
func (lc Locator) locateContent(cell ssa.Value) (Location, bool) {
	if lc.steps++; lc.steps > MaxSteps {
		return Location{}, false
	}
	switch x := cell.(type) {
	case *ssa.Alloc:
		// A variable that is assigned once stands for its value.
		store, ok := soleStore(x)
		if !ok || store.Parent() != x.Parent() {
			return Location{}, false
		}
		l, ok := lc.Locate(store.Val)
		if name := variableName(x); name != "" && l.Path == "" {
			l.name = name
		}
		return l, ok
	case *ssa.FreeVar:
		// A variable of an enclosing function. It must not change
		// there or in any closure.
		alloc := ssa.Value(x)
		for {
			fv, ok := alloc.(*ssa.FreeVar)
			if !ok {
				break
			}
			if alloc, ok = freeVarBinding(fv); !ok {
				return Location{}, false
			}
		}
		if _, ok := soleStore(alloc); !ok {
			return Location{}, false
		}
	default:
		if lc.Stable == nil || !lc.Stable(cell) {
			return Location{}, false
		}
	}
	l, ok := lc.Locate(cell)
	l.Path += "*"
	return l, ok
}

// variableName returns the name of the variable that an allocation
// holds, or "" if the allocation has no variable.
func variableName(a *ssa.Alloc) string {
	switch a.Comment {
	case "complit", "new", "varargs", "slicelit", "makeslice":
		return ""
	}
	if strings.ContainsAny(a.Comment, " .()") {
		return ""
	}
	return a.Comment
}

// CapturedValue returns the value that the enclosing function binds to a
// captured variable when it creates the closure.
func CapturedValue(fv *ssa.FreeVar) (ssa.Value, bool) { return freeVarBinding(fv) }

// IsSelfStore reports whether a store writes the value that the variable
// already holds. SSA form has such a store for "return x" if x is a named
// result. The compiler does not write in this case.
func IsSelfStore(s *ssa.Store) bool {
	load, ok := s.Val.(*ssa.UnOp)
	return ok && isLoad(load) && load.X == s.Addr
}

// SoleValue returns the value of a variable that is assigned once. cell is
// the address of the variable, in the function that declares it or in a
// closure that captures it.
func SoleValue(cell ssa.Value) (ssa.Value, bool) {
	for {
		fv, ok := cell.(*ssa.FreeVar)
		if !ok {
			break
		}
		if cell, ok = freeVarBinding(fv); !ok {
			return nil, false
		}
	}
	alloc, ok := cell.(*ssa.Alloc)
	if !ok {
		return nil, false
	}
	store, ok := soleStore(alloc)
	if !ok {
		return nil, false
	}
	return store.Val, true
}
