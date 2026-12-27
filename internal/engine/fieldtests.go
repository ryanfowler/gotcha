package engine

import (
	"go/token"
	"maps"
	"slices"

	"golang.org/x/tools/go/ssa"
)

// FieldTests holds the results of the tests of fields that code needs to run, such as
// h.mode == 1. The key names the field. The tests of a field are in order.
type FieldTests map[string][]string

// TestsBefore returns the tests of fields that lead to instr in its function, without those of
// the field that instr itself loads or stores.
func TestsBefore(instr ssa.Instruction) FieldTests {
	var tests FieldTests
	var used FieldKey
	switch x := instr.(type) {
	case *ssa.UnOp:
		used, _ = loadedField(x)
	case *ssa.Store:
		used, _ = fieldAt(x.Addr)
	}
	Conditions(instr, func(branch *ssa.If, holds bool) {
		cond, holds := PeelNot(branch.Cond, holds)
		compared, isTest := cond.(*ssa.BinOp)
		isSecond := false // the field is the second operand
		if isTest {
			if _, isSecond = compared.X.(*ssa.Const); isSecond {
				cond = compared.Y
			} else {
				cond = compared.X
			}
		}
		if key, ok := loadedField(cond); ok && key != used {
			suffix := " false"
			if holds {
				suffix = " true"
			}
			var val string
			switch {
			case isSecond:
				val = compared.X.String() + compared.Op.String() + suffix
			case isTest:
				val = compared.Op.String() + compared.Y.String() + suffix
			default:
				val = suffix
			}
			if tests == nil {
				tests = make(FieldTests, 1)
			}
			name := key.PkgPath + "." + key.TypeName + "." + key.FieldName
			tests[name] = insertSorted(tests[name], val)
		}
	})
	return tests
}

// With returns the tests of both t and o.
func (t FieldTests) With(o FieldTests) FieldTests {
	if len(o) == 0 {
		return t
	}
	if len(t) == 0 {
		return o
	}
	// If the smaller map is already in the larger one, return the larger map.
	small, large := o, t
	if len(t) < len(o) {
		small, large = t, o
	}
	contained := true
	for key, tests := range small {
		cur, ok := large[key]
		if !ok || !containsAllSorted(cur, tests) {
			contained = false
			break
		}
	}
	if contained {
		return large
	}
	out := maps.Clone(large)
	for key, tests := range small {
		other, ok := out[key]
		if !ok {
			out[key] = tests
			continue
		}
		if !containsAllSorted(other, tests) {
			out[key] = mergeSorted(other, tests)
		}
	}
	return out
}

func insertSorted(s []string, v string) []string {
	i, found := slices.BinarySearch(s, v)
	if found {
		return s
	}
	return slices.Insert(s, i, v)
}

func containsAllSorted(sup, sub []string) bool {
	if len(sub) > len(sup) {
		return false
	}
	i, j := 0, 0
	for i < len(sup) && j < len(sub) {
		switch {
		case sup[i] == sub[j]:
			i++
			j++
		case sup[i] < sub[j]:
			i++
		default:
			return false
		}
	}
	return j == len(sub)
}

func mergeSorted(a, b []string) []string {
	out := make([]string, 0, len(a)+len(b))
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		switch {
		case a[i] < b[j]:
			out = append(out, a[i])
			i++
		case b[j] < a[i]:
			out = append(out, b[j])
			j++
		default:
			out = append(out, a[i])
			i++
			j++
		}
	}
	out = append(out, a[i:]...)
	out = append(out, b[j:]...)
	return out
}

// Differ reports whether t and o need different results of the tests of one field. Possibly
// the field then never has a value for both.
func (t FieldTests) Differ(o FieldTests) bool {
	for key, tests := range t {
		if others, ok := o[key]; ok && !slices.Equal(tests, others) {
			return true
		}
	}
	return false
}

// NilField returns the address of the field that must be nil for cond to have the result holds.
func NilField(cond ssa.Value, holds bool) (*ssa.FieldAddr, bool) {
	cond, holds = PeelNot(cond, holds)
	cmp, ok := cond.(*ssa.BinOp)
	if !ok || !(cmp.Op == token.EQL && holds || cmp.Op == token.NEQ && !holds) {
		return nil, false
	}
	value := cmp.X
	if IsNilConst(value) {
		value = cmp.Y
	} else if !IsNilConst(cmp.Y) {
		return nil, false
	}
	var addr ssa.Value
	switch x := value.(type) {
	case *ssa.UnOp:
		addr = x.X
	case *ssa.Call:
		if m := CalleeOf(&x.Call); m != nil && m.Pkg() != nil && m.Pkg().Path() == "sync/atomic" && m.Name() == "Load" {
			addr = x.Call.Args[0] // (*atomic.Pointer[T]).Load
		}
	}
	field, ok := addr.(*ssa.FieldAddr)
	return field, ok
}

// loadedField returns the field that v loads, also with sync/atomic.
func loadedField(v ssa.Value) (FieldKey, bool) {
	var addr ssa.Value
	switch x := v.(type) {
	case *ssa.UnOp:
		addr = x.X
	case *ssa.Call:
		if x.Call.IsInvoke() || len(x.Call.Args) != 1 {
			return FieldKey{}, false
		}
		addr = x.Call.Args[0] // (*atomic.Bool).Load
	}
	return fieldAt(addr)
}

func fieldAt(addr ssa.Value) (FieldKey, bool) {
	if fa, ok := addr.(*ssa.FieldAddr); ok {
		return ResolveFieldKey(fa)
	}
	return FieldKey{}, false
}
