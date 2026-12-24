package engine

import (
	"iter"
	"maps"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// SSAFuncIs reports whether one of names is the full name of fn, such as "errors.Is" or
// "(*sync.Once).Do". The result is the same as that of a comparison with fn.String(), but
// SSAFuncIs builds that text only if the last part of a name is the name of fn. No name is
// that of a nil function.
func SSAFuncIs(fn *ssa.Function, names ...string) bool {
	return fn != nil && slices.ContainsFunc(names, func(name string) bool {
		return strings.HasSuffix(name, fn.Name()) && name == fn.String()
	})
}

// A FuncTable holds a value for each of some functions.
type FuncTable[V any] struct {
	values map[string]V
	last   map[string]bool // the last parts of the names, such as "Do"
}

// NewFuncTable returns a table with the given values. The keys are the full names of
// functions without type arguments, as in SSAFuncIs.
func NewFuncTable[V any](values map[string]V) FuncTable[V] {
	last := make(map[string]bool, len(values))
	for name := range values {
		last[name[strings.LastIndexByte(name, '.')+1:]] = true
	}
	return FuncTable[V]{values, last}
}

// Of returns the value of fn, and whether the table has one. It builds the full name of fn
// only if a function in the table has the same last part of its name.
func (t FuncTable[V]) Of(fn *ssa.Function) (V, bool) {
	if fn == nil || !t.last[fn.Name()] {
		var none V
		return none, false
	}
	v, ok := t.values[fn.String()]
	return v, ok
}

// Values returns the values in the table, in no particular order.
func (t FuncTable[V]) Values() iter.Seq[V] { return maps.Values(t.values) }
