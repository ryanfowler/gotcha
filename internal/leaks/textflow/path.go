package textflow

import (
	"fmt"
	"go/types"
	"math"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
)

// A Path selects a text in a value. It has a part for each field, element, and key on the way to the text, with a slash after it: the
// name of the field, [k] for the element with the constant index or key k, [] for an element whose index is not known, or key for
// a key of a map. A pointer has the path of its variable.
type Path string

const (
	elementPath Path = "[]/"
	keyPath     Path = "key/"
	builtPath   Path = "text/" // the text in a strings.Builder or a bytes.Buffer
	hostPath    Path = "Host/" // the host of a url.URL
	nowhere     Path = "?/"
)

// maxPath is the number of parts of a path.
const maxPath = 5

func fieldPath(t types.Type, i int) Path {
	if pointer, ok := t.Underlying().(*types.Pointer); ok {
		t = pointer.Elem()
	}
	if object, ok := t.Underlying().(*types.Struct); ok {
		return Path(object.Field(i).Name()) + "/"
	}
	return nowhere
}

// elementAt returns the path of the element with the given index or key.
func elementAt(index ssa.Value) Path {
	if key, ok := index.(*ssa.Const); ok && key.Value != nil {
		return Path("[" + url.PathEscape(key.Value.ExactString()) + "]/")
	}
	return elementPath
}

// isAt reports whether the first part of path is surely the element with the given index or key.
func (path Path) isAt(index ssa.Value) bool {
	part, _ := path.cut()
	return part != elementPath && part == elementAt(index)
}

// cut returns the first part of path, and the other parts.
func (path Path) cut() (part, rest Path) {
	i := strings.IndexByte(string(path), '/') + 1
	return path[:i], path[i:]
}

// match removes the parts that path and other have in common. ok is false if they lead to different places. An element whose index
// is not known is possibly each element.
func (path Path) match(other Path) (rest, otherRest Path, ok bool) {
	for path != "" && other != "" {
		part, next := path.cut()
		part2, next2 := other.cut()
		if part != part2 && (part[0] != '[' || part2[0] != '[' || part != elementPath && part2 != elementPath) {
			return "", "", false
		}
		path, other = next, next2
	}
	return path, other, true
}

// within returns the rest of path after first. ok is false if path does not start with first.
func (path Path) within(first Path) (rest Path, ok bool) {
	rest, missing, ok := path.match(first)
	return rest, ok && missing == ""
}

// is reports whether path and other are possibly the same place.
func (path Path) is(other Path) bool {
	rest, ok := path.within(other)
	return ok && rest == ""
}

// overlaps reports whether one of the two places possibly contains the other one.
func (path Path) overlaps(other Path) bool {
	_, _, ok := path.match(other)
	return ok
}

// isOtherElement reports whether path and other start with two different elements of a list.
func (path Path) isOtherElement(other Path) bool {
	part, _ := path.cut()
	part2, _ := other.cut()
	return part != "" && part2 != "" && part[0] == '[' && part2[0] == '[' && !part.overlaps(part2)
}

// isTooLong reports whether path is longer than those that a search follows. A list whose elements have a pointer to the next element
// has paths without an end.
func (path Path) isTooLong() bool { return strings.Count(string(path), "/") > maxPath }

// index returns the index at the start of path. ok is false if path does not start with a constant index of a list.
func (path Path) index() (i int64, rest Path, ok bool) {
	part, rest := path.cut()
	i, err := strconv.ParseInt(strings.Trim(string(part), "[]/"), 10, 64)
	return i, rest, err == nil && part[0] == '['
}

// inPartOf returns the path in the list from which the code takes a part that starts at the index low. low is nil for the start.
func (path Path) inPartOf(low ssa.Value) Path {
	i, rest, ok := path.index()
	if !ok || low == nil {
		return path
	}
	if first, ok := inspect.IntConst(low); ok {
		return Path(fmt.Sprintf("[%d]/", first+i)) + rest
	}
	return elementPath + rest
}

// inAppend returns the paths in the two arguments of append, or nowhere if the text does not come from the argument.
func (path Path) inAppend(list ssa.Value) (inList, inAdded Path) {
	i, rest, ok := path.index()
	if !ok {
		return path, path
	}
	switch length := lengthOf(list); {
	case i < length.least:
		return path, nowhere
	case length.exact:
		return nowhere, Path(fmt.Sprintf("[%d]/", i-length.least)) + rest
	}
	return path, elementPath + rest
}

// A listLength is the smallest length of a list that the code shows. exact is true if the list always has this length.
type listLength struct {
	least int64
	exact bool
}

// longList is the length of a list whose elements no rule examines one by one.
const longList = math.MaxInt32

// lengthOf returns the length of list.
func lengthOf(list ssa.Value) listLength { return lengthIn(list, new(inspect.LoopSearch[listLength])) }

// lengthIn is lengthOf. search has the lengths of the lists that come from more than one list: s = append(s, s...) uses s two times.
func lengthIn(list ssa.Value, search *inspect.LoopSearch[listLength]) listLength {
	// A loop only adds elements to the values that come from other edges.
	inLoop := listLength{least: longList}
	switch x := list.(type) {
	case *ssa.Const:
		return listLength{0, true}
	case *ssa.MakeSlice:
		length, exact := inspect.IntConst(x.Len)
		return listLength{length, exact}
	case *ssa.Slice:
		var low int64
		if x.Low != nil {
			var exact bool
			if low, exact = inspect.IntConst(x.Low); !exact {
				return listLength{}
			}
		}
		if x.High != nil {
			high, exact := inspect.IntConst(x.High)
			return listLength{max(high-low, 0), exact}
		}
		if pointer, ok := x.X.Type().Underlying().(*types.Pointer); ok {
			return listLength{pointer.Elem().Underlying().(*types.Array).Len() - low, true}
		}
		length := lengthIn(x.X, search)
		return listLength{max(length.least-low, 0), length.exact}
	case *ssa.Phi:
		return search.Of(x, inLoop, func() listLength {
			length := inLoop
			for _, edge := range x.Edges {
				length.least = min(length.least, lengthIn(edge, search).least)
			}
			return length
		})
	case *ssa.Call:
		if inspect.IsBuiltin(&x.Call, "append") {
			return search.Of(x, inLoop, func() listLength {
				first, second := lengthIn(x.Call.Args[0], search), lengthIn(x.Call.Args[1], search)
				if length := first.least + second.least; length < longList {
					return listLength{length, first.exact && second.exact}
				}
				return inLoop
			})
		}
	}
	return listLength{}
}
