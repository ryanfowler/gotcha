package engine

import (
	"strconv"
	"strings"
)

// StepKind classifies one step in a Location path.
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

// PathStep is one typed navigation step in a Location path.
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
