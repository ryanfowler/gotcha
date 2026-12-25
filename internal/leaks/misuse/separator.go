package misuse

import (
	"fmt"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// CheckSeparators reports a text that the code cuts at the result of a search, without a check that the search
// found something:
//
//	token := r.Header.Get("X-Token")
//	id := token[:strings.Index(token, ".")] // panics if the token has no dot
//
// The search gives -1 if it finds nothing. A slice expression such as token[i+1:] is then still correct.
//
// Code often knows the form of a text that the program itself makes. The rule thus examines only a text that
// comes from outside of the program.
func CheckSeparators(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			if inspect.UnreachableBlock(b) {
				continue
			}
			for _, instr := range b.Instrs {
				cut, ok := instr.(*ssa.Slice)
				if !ok {
					continue
				}
				for _, limit := range []ssa.Value{cut.Low, cut.High} {
					if search := searchOf(limit); search != nil && isExternal(search.Call.Args[0], 0) && !examined(cut, search) {
						reportSeparator(c, fn, cut, search)
						break
					}
				}
			}
		}
	}
}

// searches holds the functions of the packages strings and bytes that give -1 if they find nothing.
var searches = []string{"Index", "IndexAny", "IndexByte", "IndexRune", "IndexFunc", "LastIndex", "LastIndexAny", "LastIndexByte", "LastIndexFunc"}

// searchOf returns the call that gives v, if it is a search in a text.
func searchOf(v ssa.Value) *ssa.Call {
	call, ok := v.(*ssa.Call)
	if !ok {
		return nil
	}
	callee := inspect.CalleeOf(&call.Call)
	if callee == nil || callee.Pkg() == nil || callee.Signature().Recv() != nil || !slices.Contains(searches, callee.Name()) {
		return nil
	}
	if path := callee.Pkg().Path(); path != "strings" && path != "bytes" {
		return nil
	}
	return call
}

// examined reports whether a condition before cut depends on the result of the search or on the text.
func examined(cut ssa.Instruction, search *ssa.Call) bool {
	nothing := map[*ssa.If]bool{}
	if examinedElsewhere(cut, search, nothing) {
		return true
	}
	text := search.Call.Args[0]
	for text != nil {
		if examinedElsewhere(cut, text, nothing) {
			return true
		}
		text = textBefore(text)
	}
	return false
}

// textBefore returns the text from which text comes, if the code only converted it or changed or removed some of
// its characters. It returns nil if there is no such text.
func textBefore(text ssa.Value) ssa.Value {
	switch x := text.(type) {
	case *ssa.Convert:
		return x.X
	case *ssa.Call:
		callee := inspect.CalleeOf(&x.Call)
		if callee == nil || callee.Pkg() == nil || callee.Signature().Recv() != nil || !changesCharacters.Matches(callee.Name()) {
			return nil
		}
		if path := callee.Pkg().Path(); path == "strings" || path == "bytes" {
			return x.Call.Args[0]
		}
	}
	return nil
}

// externalText matches the functions that give a text from outside of the program.
var externalText = engine.NewFuncSet(map[string]string{
	"(net/http.Header) (net/url.Values) (net/textproto.MIMEHeader)": "Get",
	"(*net/http.Request)":                   "FormValue PostFormValue PathValue UserAgent Referer",
	"os":                                    "Getenv ReadFile",
	"flag":                                  "Arg",
	"(*bufio.Scanner)":                      "Text Bytes",
	"io":                                    "ReadAll",
	"(*os/exec.Cmd)":                        "Output CombinedOutput",
	"(*github.com/gin-gonic/gin.Context)":   "Param Query PostForm GetHeader",
	"(github.com/labstack/echo/v*.Context) (*github.com/labstack/echo/v5.Context)": "Param QueryParam FormValue",
})

// isExternal reports whether text comes from outside of the program, possibly without some of its characters.
func isExternal(text ssa.Value, depth int) bool {
	if depth == inspect.MaxTextSteps {
		return false
	}
	if before := textBefore(text); before != nil {
		return isExternal(before, depth+1)
	}
	switch x := text.(type) {
	case *ssa.Extract:
		return isExternal(x.Tuple, depth+1)
	case *ssa.Call:
		callee := inspect.CalleeOf(&x.Call)
		return externalText.HasFunc(callee)
	case *ssa.UnOp:
		element, ok := x.X.(*ssa.IndexAddr)
		if !ok || x.Op != token.MUL {
			return false
		}
		args, ok := element.X.(*ssa.UnOp)
		if !ok {
			return false
		}
		global, ok := args.X.(*ssa.Global)
		return ok && global.Pkg.Pkg.Path() == "os" && global.Name() == "Args" && !isConstantIndex(element.Index, 0)
	}
	return false
}

// changesCharacters matches the functions of the packages strings and bytes that change or remove characters.
var changesCharacters = inspect.NameWords{MatchCase: true, Is: inspect.Words("ToLower ToUpper Replace ReplaceAll"), Starts: inspect.Words("Trim")}

func isConstantIndex(v ssa.Value, n int64) bool {
	k, ok := v.(*ssa.Const)
	return ok && k.Value != nil && k.Int64() == n
}

func reportSeparator(c *inspect.Checker, fn *ssa.Function, cut *ssa.Slice, search *ssa.Call) {
	name := inspect.CalleeOf(&search.Call).Name()
	c.Emit(fn, report.RuleUncheckedSearch, cut.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the code cuts a text at the result of a search that can fail",
		fmt.Sprintf("%s gives -1 if it finds nothing, and the slice expression then panics; examine the result first, or use %s", name, saferCut(search.Call.Args[0])),
		[]report.Evidence{
			{Pos: search.Pos(), Label: "the search gives -1 if it finds nothing"},
			{Pos: cut.Pos(), Label: "a slice expression with -1 panics", Kind: report.StepConflict},
		})
}

func saferCut(text ssa.Value) string {
	if _, ok := text.Type().Underlying().(*types.Slice); ok {
		return "bytes.Cut"
	}
	return "strings.Cut"
}
