package misuse

import (
	"fmt"
	"go/constant"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// CheckCutsets reports the calls of strings.TrimLeft and similar functions whose set of characters looks
// like a prefix or a suffix:
//
//	strings.TrimRight("person.json", ".json") // "per"
func CheckCutsets(c *inspect.Checker) {
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		trim, ok := trims[name]
		if !ok {
			return
		}
		cutset, ok := call.Call.Args[1].(*ssa.Const)
		if !ok || cutset.Value == nil || cutset.Value.Kind() != constant.String {
			return
		}
		if text := constant.StringVal(cutset.Value); trim.wrong(text) && !strings.Contains(strings.ToLower(text), "abc") {
			reportCutset(c, fn, call, inspect.CalleeOf(&call.Call).Name(), trim.fix, text)
		}
	})
}

// A text that looks like a prefix or a suffix has at least two letters, and a character that is common at the border of
// a prefix or a suffix. A set of characters usually has only one kind of characters, such as spaces or digits, or the
// complete alphabet.

// looksLikePrefix accepts a text such as "http://" or "/api".
func looksLikePrefix(text string) bool {
	if path, ok := strings.CutPrefix(text, "/"); ok {
		return len(path) >= 2 && inspect.MadeOf(path[:2], inspect.Letters) && inspect.MadeOf(path, inspect.WordBytes+"/-")
	}
	return inspect.MadeOf(text, inspect.WordBytes+"./:-") && strings.Contains(inspect.Letters, text[:1]) &&
		strings.Contains("./:_-", text[len(text)-1:]) && countLetters(text) >= 2
}

// looksLikeSuffix accepts a text such as ".json" or "_test.go".
func looksLikeSuffix(text string) bool {
	if !inspect.MadeOf(text, inspect.WordBytes+".-") || !strings.Contains("._-", text[:1]) {
		return false
	}
	rest := strings.TrimLeft(text[1:], inspect.Letters+inspect.Digits)
	return countLetters(text[:len(text)-len(rest)]) >= 2 && !strings.Contains(rest, "-")
}

func countLetters(text string) (n int) {
	for i := range len(text) {
		if inspect.IsLower(text[i]) || inspect.IsUpper(text[i]) {
			n++
		}
	}
	return n
}

// trims holds the functions that remove a set of characters.
var trims = map[string]struct {
	wrong func(text string) bool // accepts the sets that look like a prefix or a suffix
	fix   string                 // the function that removes a prefix or a suffix
}{
	"strings.TrimLeft":  {looksLikePrefix, "TrimPrefix"},
	"strings.TrimRight": {looksLikeSuffix, "TrimSuffix"},
	"bytes.TrimLeft":    {looksLikePrefix, "TrimPrefix"},
	"bytes.TrimRight":   {looksLikeSuffix, "TrimSuffix"},
}

func reportCutset(c *inspect.Checker, fn *ssa.Function, call *ssa.Call, name, fix, text string) {
	c.Emit(fn, report.RuleTrimCutset, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		name+" gets a prefix or a suffix, but it removes a set of characters",
		fmt.Sprintf("%s removes each character of %q, in any order, so it can also remove a part of the other text; use %s to remove %q", name, text, fix, text),
		[]report.Evidence{{Pos: call.Pos(), Label: name + " removes each of the characters here", Kind: report.StepConflict}})
}
