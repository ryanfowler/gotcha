package engine

import (
	"go/types"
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

// A FuncSet is a set of functions and methods. In contrast to a FuncTable, a name in it can
// stand for more than one function. The zero FuncSet is empty.
type FuncSet struct {
	names     map[string]nameSet // by owner, as in NewFuncSet
	versioned []versionedOwner
	last      nameSet // the names for all owners
}

// A versionedOwner is an owner whose package can have any major version. The version is between
// the two parts of the owner.
type versionedOwner struct {
	before, after string
	names         nameSet
}

// anyVersion stands in an owner for any major version, such as /v4, and also for no version.
const anyVersion = "/v*"

// NewFuncSet returns the set of the given functions. A key has the owners: packages, such as
// "net/http", or receivers, such as "(*net/http.Client)". The value has the names of the functions.
// Spaces separate the owners and the names. An owner can contain "/v*", which stands for any major
// version, such as "/v4", and also for no version. A name with the end "*" stands for all names
// with this start.
func NewFuncSet(functions map[string]string) FuncSet {
	s := FuncSet{names: make(map[string]nameSet)}
	for owners, list := range functions {
		names := strings.Fields(list)
		s.last.add(names)
		for owner := range strings.FieldsSeq(owners) {
			if before, after, ok := strings.Cut(owner, anyVersion); ok {
				o := versionedOwner{before: before, after: after}
				o.names.add(names)
				s.versioned = append(s.versioned, o)
				continue
			}
			set := s.names[owner]
			set.add(names)
			s.names[owner] = set
		}
	}
	return s
}

// Has reports whether the set has the function with the given full name, such as "fmt.Errorf" or
// "(*net/http.Client).Do".
func (s FuncSet) Has(fullName string) bool {
	owner, name := SplitName(fullName)
	if !s.last.has(name) {
		return false
	}
	return s.names[owner].has(name) || slices.ContainsFunc(s.versioned, func(o versionedOwner) bool {
		rest, ok := strings.CutPrefix(owner, o.before)
		if !ok {
			return false
		}
		version, ok := strings.CutSuffix(rest, o.after)
		return ok && (version == "" || isMajorVersion(version)) && o.names.has(name)
	})
}

// HasFunc is like Has for the full name of fn, but it usually does not build this name. No set has
// a nil function.
func (s FuncSet) HasFunc(fn *types.Func) bool {
	return fn != nil && s.last.has(fn.Name()) && s.Has(fn.FullName())
}

// HasSSAFunc is like HasFunc for a function of the SSA form. Its full name is that of SSAFuncIs.
func (s FuncSet) HasSSAFunc(fn *ssa.Function) bool {
	return fn != nil && s.last.has(fn.Name()) && s.Has(fn.String())
}

// HasPrefix reports whether s contains any wildcard prefix name (e.g. "FindAll*").
func (s FuncSet) HasPrefix() bool { return len(s.last.starts) > 0 }

// ExactShortNames iterates over the non-wildcard short function names in s.
func (s FuncSet) ExactShortNames() iter.Seq[string] { return maps.Keys(s.last.full) }

// MatchesShort reports whether shortName matches any short name or prefix in s.
func (s FuncSet) MatchesShort(shortName string) bool { return s.last.has(shortName) }

// A nameSet holds names of functions without their owners, as in the values of NewFuncSet.
type nameSet struct {
	full   map[string]bool
	starts []string // from the names with the end "*"
}

func (s *nameSet) add(names []string) {
	for _, name := range names {
		if start, ok := strings.CutSuffix(name, "*"); ok {
			s.starts = append(s.starts, start)
			continue
		}
		if s.full == nil {
			s.full = make(map[string]bool)
		}
		s.full[name] = true
	}
}

func (s nameSet) has(name string) bool {
	return s.full[name] || slices.ContainsFunc(s.starts, func(start string) bool { return strings.HasPrefix(name, start) })
}

// SplitName splits the full name of a function into its owner and its own name.
func SplitName(fullName string) (owner, name string) {
	i := strings.LastIndexByte(fullName, '.')
	if i < 0 {
		return "", fullName
	}
	return fullName[:i], fullName[i+1:]
}

// WithoutVersion returns the path of a package without the major version at its end.
func WithoutVersion(path string) string {
	if i := strings.LastIndexByte(path, '/'); i >= 0 && isMajorVersion(path[i:]) {
		return path[:i]
	}
	return path
}

// isMajorVersion reports whether element is the part of a package path for a major version, such as "/v4".
func isMajorVersion(element string) bool {
	number, ok := strings.CutPrefix(element, "/v")
	return ok && number != "" && strings.Trim(number, "0123456789") == ""
}
