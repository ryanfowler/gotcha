package reach

import "strings"

// This file has the syntax of the paths of claim.Object, root, and binding. A path has the
// names of the fields that lead to an object, with a dot between two steps. The step
// element goes from a map or a slice to one of its elements, as in "stores.[*].count". The
// empty path is the start itself. The paths of an engine.LockKey are the paths without an
// element, so both have the same syntax.

// element is the step of a path from a map or a slice to one of its elements.
// Two objects with equal paths that contain it can be different elements.
const element = "[*]"

// maxDepth is the largest number of steps to follow. A structure with a longer path is
// recursive or too general.
const maxDepth = 8

// join returns the path that goes through a and then through b.
func join(a, b string) string {
	if a == "" || b == "" {
		return a + b
	}
	return a + "." + b
}

// hasElement reports whether a path goes through an element.
func hasElement(path string) bool { return strings.Contains(path, element) }

// tooLong reports whether a path has more steps than the search follows.
func tooLong(path string) bool { return strings.Count(path, ".") >= maxDepth }

// expression returns the text of a path from start for the user, in the form of Go code:
// "s.stores[*].count".
func expression(start, path string) string {
	return strings.ReplaceAll(join(start, path), "."+element, element)
}
