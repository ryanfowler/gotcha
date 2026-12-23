package leaks

import (
	"fmt"
	"go/constant"
	"regexp"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// checkCutsets reports the calls of strings.TrimLeft and similar functions whose set of characters looks
// like a prefix or a suffix:
//
//	strings.TrimRight("person.json", ".json") // "per"
func (c *checker) checkCutsets() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok {
					continue
				}
				callee := calleeOf(&call.Call)
				if callee == nil {
					continue
				}
				trim, ok := trims[callee.FullName()]
				if !ok {
					continue
				}
				cutset, ok := call.Call.Args[1].(*ssa.Const)
				if !ok || cutset.Value == nil || cutset.Value.Kind() != constant.String {
					continue
				}
				if text := constant.StringVal(cutset.Value); trim.text.MatchString(text) && !strings.Contains(strings.ToLower(text), "abc") {
					c.reportCutset(fn, call, callee.Name(), trim.fix, text)
				}
			}
		}
	}
}

// The texts have at least two letters, and a character that is common at the border of a prefix or a suffix.
// A set of characters usually has only one kind of characters, such as spaces or digits, or the complete alphabet.
var (
	prefixText = regexp.MustCompile(`^[a-zA-Z][\w./:-]*[a-zA-Z][\w./:-]*[./:_-]$|^/[a-zA-Z]{2}[\w/-]*/?$`)
	suffixText = regexp.MustCompile(`^[._-][a-zA-Z0-9]*[a-zA-Z][a-zA-Z0-9]*[a-zA-Z][\w.]*$`)
)

// trims holds the functions that remove a set of characters.
var trims = map[string]struct {
	text *regexp.Regexp // the sets that look like a prefix or a suffix
	fix  string         // the function that removes a prefix or a suffix
}{
	"strings.TrimLeft":  {prefixText, "TrimPrefix"},
	"strings.TrimRight": {suffixText, "TrimSuffix"},
	"bytes.TrimLeft":    {prefixText, "TrimPrefix"},
	"bytes.TrimRight":   {suffixText, "TrimSuffix"},
}

func (c *checker) reportCutset(fn *ssa.Function, call *ssa.Call, name, fix, text string) {
	c.emit(fn, report.RuleTrimCutset, call.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		name+" gets a prefix or a suffix, but it removes a set of characters",
		fmt.Sprintf("%s removes each character of %q, in any order, so it can also remove a part of the other text; use %s to remove %q", name, text, fix, text),
		[]report.Evidence{{Pos: call.Pos(), Label: name + " removes each of the characters here", Kind: report.StepConflict}})
}
