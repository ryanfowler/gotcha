package reach

import (
	"strings"

	"github.com/ryanfowler/gotcha/internal/claim"
)

// tooLong reports whether a path has more steps than the search follows.
func tooLong(path string) bool { return strings.Count(path, ".") >= claim.MaxDepth }

// expression returns the text of a path from start for the user, in the form of Go code:
// "s.stores[*].count".
func expression(start, path string) string {
	return strings.ReplaceAll(claim.Join(start, path), "."+claim.Element, claim.Element)
}
