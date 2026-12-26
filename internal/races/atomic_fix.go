package races

import (
	"go/token"
	"go/types"

	"golang.org/x/tools/go/analysis"
)

// mixedAtomicFix returns a conservative SuggestedFix precomputed by
// syntaxAnalyzer for a plain read or write of a word-sized struct field or
// package variable that is also accessed with sync/atomic.
func (c *checker) mixedAtomicFix(pos token.Pos, obj types.Object, typ types.Type, write bool) []analysis.SuggestedFix {
	return c.syntax.mixedAtomicFix(pos, obj, typ, write)
}
