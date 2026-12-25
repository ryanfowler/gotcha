package misuse

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"net/textproto"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// A caseRule describes the texts that have only one letter case.
type caseRule struct {
	// convert gives the only form of a text that can occur.
	convert func(string) string
	// why tells the user where this form comes from.
	why string
}

var (
	lowerCase = caseRule{strings.ToLower, "ToLower gives a text without upper-case letters"}
	upperCase = caseRule{strings.ToUpper, "ToUpper gives a text without lower-case letters"}

	// keyCases holds the types of maps whose keys always have one form.
	keyCases = map[string]caseRule{
		"net/http.Header":                    {textproto.CanonicalMIMEHeaderKey, "the keys of http.Header have the canonical form"},
		"google.golang.org/grpc/metadata.MD": {strings.ToLower, "the keys of the metadata of gRPC have only lower-case letters"},
	}

	// keepsCase matches the functions whose result has the letter case of the first argument.
	keepsCase = inspect.NewFuncSet(map[string]string{"strings": "Trim*"})
	// looksFor matches the functions that look for the second argument in the first one.
	looksFor = inspect.NewFuncSet(map[string]string{
		"strings": "Contains Count Cut CutPrefix CutSuffix HasPrefix HasSuffix Index LastIndex Replace ReplaceAll Split " +
			"SplitN TrimPrefix TrimSuffix",
	})
)

// CheckLetterCases reports the constant texts that never match because of their letter case:
//
//	strings.ToLower(role) == "Admin"
//	r.Header["x-request-id"]
func CheckLetterCases(c *inspect.Checker) {
	written := writtenKeys(c)
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		matches := caseMatches(c, fn)
		for _, m := range matches {
			want := m.rule.convert(m.text)
			// Code that also looks for the correct form has the right result.
			if want == m.text || m.in == nil && written[m.text] || slices.ContainsFunc(matches, func(other caseMatch) bool { return other.in == m.in && other.text == want }) {
				continue
			}
			c.EmitWithFixes(fn, report.RuleWrongLetterCase, m.at.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
				"a text never matches because of its letter case",
				fmt.Sprintf("%s, so the text %s never matches; use %s", m.rule.why, m.quote(m.text), m.quote(want)),
				[]report.Evidence{{Pos: m.at.Pos(), Label: "the letter case is wrong here", Kind: report.StepConflict}}, caseFix(c, m, want, matches))
		}
	}
}

// caseFix writes want in the place of the text of m. The text must be a usual literal in the expression of m, because
// other code can use a constant with a name.
func caseFix(c *inspect.Checker, m caseMatch, want string, matches []caseMatch) []analysis.SuggestedFix {
	path := c.SyntaxAt(m.at.Pos())
	if len(path) == 0 {
		return nil
	}
	var places []ast.Expr
	switch x := path[0].(type) {
	case *ast.BinaryExpr:
		places = []ast.Expr{x.X, x.Y}
	case *ast.IndexExpr:
		places = []ast.Expr{x.Index}
	case *ast.CallExpr:
		if len(x.Args) >= 2 {
			places = []ast.Expr{x.Args[1]}
		}
	case *ast.BasicLit: // a case of a switch statement
		// Two cases must not become equal, because the code then does not compile.
		if slices.ContainsFunc(matches, func(other caseMatch) bool {
			return other.at != m.at && other.in == m.in && other.rule.convert(other.text) == want
		}) {
			return nil
		}
		places = []ast.Expr{x}
	}
	for _, place := range places {
		if literal, ok := ast.Unparen(place).(*ast.BasicLit); ok && literal.Value == m.quote(m.text) {
			return c.Fix("Use "+m.quote(want), inspect.Replace(literal, m.quote(want)))
		}
	}
	return nil
}

// writtenKeys returns the constant keys that the program writes directly to a map such as http.Header. These keys keep the
// form that the code selects.
func writtenKeys(c *inspect.Checker) map[string]bool {
	keys := make(map[string]bool)
	for _, fn := range c.Prog.Funcs {
		inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
			if update, ok := instr.(*ssa.MapUpdate); ok && keyCases[inspect.TypeName(update.Map.Type())].convert != nil {
				if key, ok := inspect.StringConst(update.Key); ok {
					keys[key] = true
				}
			}
			return false
		})
	}
	return keys
}

// A caseMatch is an instruction that looks for a constant text in a value with only one letter case.
type caseMatch struct {
	at   ssa.Instruction
	in   ssa.Value // nil for the keys of a map
	text string
	rule caseRule
	rune bool // the text is one character
}

func (m caseMatch) quote(text string) string {
	if m.rune {
		return "'" + text + "'"
	}
	return strconv.Quote(text)
}

// caseMatches returns the matches of fn.
func caseMatches(c *inspect.Checker, fn *ssa.Function) (matches []caseMatch) {
	add := func(at ssa.Instruction, in, text ssa.Value) {
		k, ok := text.(*ssa.Const)
		if !ok || k.Value == nil {
			return
		}
		if from, rule, ok := caseOf(in); ok {
			m := caseMatch{at: at, in: from, rule: rule}
			if k.Value.Kind() == constant.String {
				m.text = constant.StringVal(k.Value)
			} else {
				m.text, m.rune = string(rune(k.Int64())), true
			}
			matches = append(matches, m)
		}
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.BinOp:
				if x.Op == token.EQL || x.Op == token.NEQ {
					add(x, x.X, x.Y)
					add(x, x.Y, x.X)
				}
			case *ssa.Lookup:
				if rule, ok := keyCases[inspect.TypeName(x.X.Type())]; ok && isReceived(x.X) {
					if key, ok := inspect.StringConst(x.Index); ok {
						matches = append(matches, caseMatch{at: x, text: key, rule: rule})
					}
				}
			case *ssa.Call:
				if callee := inspect.CalleeOf(&x.Call); looksFor.HasFunc(callee) {
					add(x, x.Call.Args[0], x.Call.Args[1])
				}
			}
		}
	}
	return matches
}

// isReceived reports whether keys is the field Header or Trailer of a request that a handler gets, or of a response, or
// the metadata of a context. For a different map, or for a request that the program sends, code of another package can
// write keys of a different form.
func isReceived(keys ssa.Value) bool {
	switch x := engine.Origin(keys).(type) {
	case *ssa.UnOp:
		addr, ok := x.X.(*ssa.FieldAddr)
		if !ok {
			return false
		}
		if !inspect.PointsTo(addr.X.Type(), "net/http.Request") {
			return strings.HasPrefix(inspect.Pointee(addr.X.Type()), "net/http.")
		}
		switch request := engine.Origin(addr.X).(type) {
		case *ssa.Parameter:
			return inspect.IsHandler(request.Parent())
		case *ssa.UnOp: // the field Request of the context of gin
			field, ok := request.X.(*ssa.FieldAddr)
			return ok && inspect.IsGinContext(field.X.Type())
		}
		return false
	case *ssa.Extract:
		call, ok := x.Tuple.(*ssa.Call)
		return ok && inspect.CalleeOf(&call.Call) != nil && strings.HasPrefix(inspect.CalleeOf(&call.Call).FullName(), "google.golang.org/grpc/metadata.From")
	}
	return false
}

// caseOf returns the rule for the letter case of v, and the call that gives v this letter case.
func caseOf(v ssa.Value) (from ssa.Value, rule caseRule, ok bool) {
	for range engine.MaxSteps {
		call, isCall := engine.Origin(v).(*ssa.Call)
		if !isCall || inspect.CalleeOf(&call.Call) == nil {
			break
		}
		switch name := inspect.CalleeOf(&call.Call).FullName(); {
		case name == "strings.ToLower" || name == "unicode.ToLower":
			return call, lowerCase, true
		case name == "strings.ToUpper" || name == "unicode.ToUpper":
			return call, upperCase, true
		case !keepsCase.Has(name):
			return nil, caseRule{}, false
		}
		v = call.Call.Args[0]
	}
	return nil, caseRule{}, false
}
