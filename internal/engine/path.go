package engine

import (
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// StepKind classifies one step in a typed AccessPath.
type StepKind uint8

const (
	StepField      StepKind = iota + 1 // .name (struct field selection)
	StepDeref                          // * (pointer dereference / load)
	StepMapBody                        // [] (map container contents)
	StepIndex                          // [k] (constant integer array/slice index or integer map key)
	StepMapKey                         // ["k"] (constant quoted string map key)
	StepAnyElem                        // [?] (dynamic / unknown container element)
	StepAllElems                       // [*] (all elements of a container)
	StepSliceRange                     // [0..] (slice backing-array range)
	StepSomeState                      // .~ (opaque external object state)
)

// PathStep is one typed navigation step from an AccessPath root.
//
// Note: Location.Path uses "[k]" for both constant array/slice indices and
// constant integer map keys (including negative keys), so StepIndex covers
// both; callers requiring a non-negative array/slice index should verify
// Index >= 0 and check the container type.
type PathStep struct {
	Kind  StepKind
	Name  string // field name for StepField (without '.'), unquoted key for StepMapKey, or part name for StepSomeState (without ".~")
	Index int64  // constant integer index/key for StepIndex
}

// String formats s in the canonical Location.Path syntax.
func (s PathStep) String() string {
	switch s.Kind {
	case StepField:
		return "." + s.Name
	case StepDeref:
		return "*"
	case StepMapBody:
		return "[]"
	case StepIndex:
		return "[" + strconv.FormatInt(s.Index, 10) + "]"
	case StepMapKey:
		return "[" + strconv.Quote(s.Name) + "]"
	case StepAnyElem:
		return "[?]"
	case StepAllElems:
		return "[*]"
	case StepSliceRange:
		return "[0..]"
	case StepSomeState:
		return SomeState + s.Name
	default:
		return ""
	}
}

// AliasRelation is the sound three-way memory identity relationship between
// two AccessPaths in the same function.
type AliasRelation uint8

const (
	AliasDisjoint AliasRelation = iota // provably distinct memory
	AliasMay                           // may alias or overlap (conservative)
	AliasMust                          // provably the exact same memory location
)

// AccessPath is the structured, typed representation of a Location,
// distinguishing variables, pointer loads, struct fields, map containers,
// constant vs dynamic indices/keys, ranges, and birth instructions.
type AccessPath struct {
	Root  ssa.Value
	Steps []PathStep
	Birth ssa.Instruction
}

// AccessPath parses l into a typed AccessPath, returning false if l.Path
// cannot be parsed into canonical steps.
func (l Location) AccessPath() (AccessPath, bool) {
	steps, ok := ParsePath(l.Path)
	if !ok {
		return AccessPath{}, false
	}
	return AccessPath{
		Root:  l.Root,
		Steps: steps,
		Birth: l.Birth(),
	}, true
}

// ParsePath parses a canonical Location.Path string into typed steps,
// returning false if any segment is unrecognized or malformed.
func ParsePath(path string) ([]PathStep, bool) {
	if path == "" {
		return nil, true
	}
	var steps []PathStep
	for len(path) > 0 {
		var raw string
		raw, path = nextPathStep(path)
		switch raw {
		case "*":
			steps = append(steps, PathStep{Kind: StepDeref})
		case "[]":
			steps = append(steps, PathStep{Kind: StepMapBody})
		case "[?]":
			steps = append(steps, PathStep{Kind: StepAnyElem})
		case "[*]":
			steps = append(steps, PathStep{Kind: StepAllElems})
		case "[0..]":
			steps = append(steps, PathStep{Kind: StepSliceRange})
		default:
			if rest, ok := strings.CutPrefix(raw, SomeState); ok {
				steps = append(steps, PathStep{Kind: StepSomeState, Name: rest})
			} else if strings.HasPrefix(raw, ".") && len(raw) > 1 {
				steps = append(steps, PathStep{Kind: StepField, Name: raw[1:]})
			} else if len(raw) >= 3 && raw[0] == '[' && raw[len(raw)-1] == ']' {
				inner := raw[1 : len(raw)-1]
				if len(inner) >= 2 && inner[0] == '"' && inner[len(inner)-1] == '"' {
					unquoted, err := strconv.Unquote(inner)
					if err != nil {
						return nil, false
					}
					steps = append(steps, PathStep{Kind: StepMapKey, Name: unquoted})
				} else {
					idx, err := strconv.ParseInt(inner, 10, 64)
					if err != nil {
						return nil, false
					}
					steps = append(steps, PathStep{Kind: StepIndex, Index: idx})
				}
			} else {
				return nil, false
			}
		}
	}
	return steps, true
}

// FormatPath formats typed steps back into canonical Location.Path syntax.
func FormatPath(steps []PathStep) string {
	if len(steps) == 0 {
		return ""
	}
	var b strings.Builder
	for _, s := range steps {
		b.WriteString(s.String())
	}
	return b.String()
}

// HasDeref reports whether p traverses a pointer load ("*").
func (p AccessPath) HasDeref() bool {
	for _, s := range p.Steps {
		if s.Kind == StepDeref {
			return true
		}
	}
	return false
}

// HasUnknownIndex reports whether p contains a dynamic index ("[?]").
func (p AccessPath) HasUnknownIndex() bool {
	for _, s := range p.Steps {
		if s.Kind == StepAnyElem {
			return true
		}
	}
	return false
}

func isDistinctConcreteRoot(v ssa.Value) bool {
	switch v.(type) {
	case *ssa.Alloc, *ssa.Global:
		return true
	}
	return false
}

func hasIndirectStep(steps []PathStep) bool {
	for _, s := range steps {
		switch s.Kind {
		case StepDeref, StepMapBody, StepMapKey, StepAnyElem, StepAllElems, StepSliceRange:
			return true
		}
	}
	return false
}

func hasDerefFrom(steps []PathStep, start int) bool {
	for i := start; i < len(steps); i++ {
		if steps[i].Kind == StepDeref {
			return true
		}
	}
	return false
}

// Relation compares two AccessPaths in the same function and returns a sound
// three-way relationship: AliasMust, AliasMay, or AliasDisjoint.
//
// AliasDisjoint is returned only when memory is provably separate (for example,
// two distinct Alloc/Global roots with purely inline paths, or two distinct
// fields/constant indices/keys on the same root without a pointer dereference
// that could reconverge). Unknown/nil roots, distinct pointer parameters,
// differing Birth instructions, pointer dereferences after divergence, map
// bodies, wildcards, and SomeState against fields all conservatively return
// AliasMay.
//
// Relation and Location.Overlaps answer different questions. AliasDisjoint is a
// proof that two locations are separate, and Overlaps gives true only if the
// code shows that they share memory. Thus two locations that overlap are never
// AliasDisjoint, but AliasMay does not tell that they overlap.
func (p AccessPath) Relation(o AccessPath) AliasRelation {
	if p.Root == nil || o.Root == nil {
		return AliasMay
	}
	if p.Root != o.Root {
		if isDistinctConcreteRoot(p.Root) && isDistinctConcreteRoot(o.Root) &&
			!hasIndirectStep(p.Steps) && !hasIndirectStep(o.Steps) {
			return AliasDisjoint
		}
		return AliasMay
	}
	exact := p.Birth == o.Birth
	n := min(len(p.Steps), len(o.Steps))
	for i := range n {
		a, b := p.Steps[i], o.Steps[i]
		if a == b {
			switch a.Kind {
			case StepMapBody, StepAnyElem, StepAllElems, StepSliceRange, StepSomeState:
				exact = false
			}
			continue
		}
		// If either side dereferences at or after divergence, two different
		// pointer fields (e.g. .p*.x vs .q*.x) may point to the same object.
		if hasDerefFrom(p.Steps, i) || hasDerefFrom(o.Steps, i) {
			return AliasMay
		}
		if stepsMayOverlap(a, b) {
			exact = false
			continue
		}
		return AliasDisjoint
	}
	if len(p.Steps) == len(o.Steps) {
		if exact {
			return AliasMust
		}
		return AliasMay
	}
	rest := p.Steps[n:]
	if len(o.Steps) > n {
		rest = o.Steps[n:]
	}
	// A prefix and suffix are disjoint only when the suffix crosses a pointer
	// dereference (the pointer word itself vs the pointee) or map body
	// (the map header variable vs the map's entries). Inline fields, array
	// elements, and ranges on an inline array all overlap the enclosing object.
	for _, s := range rest {
		if s.Kind == StepDeref || s.Kind == StepMapBody {
			return AliasDisjoint
		}
	}
	return AliasMay
}

func stepsMayOverlap(a, b PathStep) bool {
	if a.Kind == StepSomeState && b.Kind == StepSomeState {
		return a.Name == "" || b.Name == "" || a.Name == b.Name
	}
	if a.Kind == StepSomeState || b.Kind == StepSomeState {
		return true
	}
	isContainerElem := func(k StepKind) bool {
		return k == StepIndex || k == StepMapKey || k == StepMapBody ||
			k == StepAnyElem || k == StepAllElems || k == StepSliceRange
	}
	if !isContainerElem(a.Kind) || !isContainerElem(b.Kind) {
		return false
	}
	// Two distinct constant indices or two distinct constant map keys are disjoint.
	if a.Kind == StepIndex && b.Kind == StepIndex {
		return a.Index == b.Index
	}
	if a.Kind == StepMapKey && b.Kind == StepMapKey {
		return a.Name == b.Name
	}
	return true
}
