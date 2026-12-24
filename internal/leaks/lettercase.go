package leaks

import (
	"fmt"
	"go/constant"
	"go/token"
	"net/textproto"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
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
	keepsCase = regexp.MustCompile(`^strings\.Trim\w*$`)
	// looksFor matches the functions that look for the second argument in the first one.
	looksFor = regexp.MustCompile(`^strings\.(Contains|Count|Cut|CutPrefix|CutSuffix|HasPrefix|HasSuffix|Index|LastIndex|Replace|ReplaceAll|Split|SplitN|TrimPrefix|TrimSuffix)$`)
)

// checkLetterCases reports the constant texts that never match because of their letter case:
//
//	strings.ToLower(role) == "Admin"
//	r.Header["x-request-id"]
func (c *checker) checkLetterCases() {
	written := c.writtenKeys()
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		matches := caseMatches(fn)
		for _, m := range matches {
			want := m.rule.convert(m.text)
			// Code that also looks for the correct form has the right result.
			if want == m.text || m.in == nil && written[m.text] || slices.ContainsFunc(matches, func(other caseMatch) bool { return other.in == m.in && other.text == want }) {
				continue
			}
			c.emit(fn, report.RuleWrongLetterCase, m.at.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
				"a text never matches because of its letter case",
				fmt.Sprintf("%s, so the text %s never matches; use %s", m.rule.why, m.quote(m.text), m.quote(want)),
				[]report.Evidence{{Pos: m.at.Pos(), Label: "the letter case is wrong here", Kind: report.StepConflict}})
		}
	}
}

// writtenKeys returns the constant keys that the program writes directly to a map such as http.Header. These keys keep the
// form that the code selects.
func (c *checker) writtenKeys() map[string]bool {
	keys := make(map[string]bool)
	for _, fn := range c.prog.Funcs {
		anyInstr(fn, func(instr ssa.Instruction) bool {
			if update, ok := instr.(*ssa.MapUpdate); ok && keyCases[typeName(update.Map.Type())].convert != nil {
				if key, ok := stringConst(update.Key); ok {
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
func caseMatches(fn *ssa.Function) (matches []caseMatch) {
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
				if rule, ok := keyCases[typeName(x.X.Type())]; ok && isReceived(x.X) {
					if key, ok := stringConst(x.Index); ok {
						matches = append(matches, caseMatch{at: x, text: key, rule: rule})
					}
				}
			case *ssa.Call:
				if callee := calleeOf(&x.Call); callee != nil && looksFor.MatchString(callee.FullName()) {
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
		if pointee(addr.X.Type()) != "net/http.Request" {
			return strings.HasPrefix(pointee(addr.X.Type()), "net/http.")
		}
		request, isParam := engine.Origin(addr.X).(*ssa.Parameter)
		load, isLoad := engine.Origin(addr.X).(*ssa.UnOp)
		if isLoad { // the field Request of the context of a framework
			field, ok := load.X.(*ssa.FieldAddr)
			return ok && isGinContext(field.X.Type())
		}
		return isParam && isHandler(request.Parent())
	case *ssa.Extract:
		call, ok := x.Tuple.(*ssa.Call)
		return ok && calleeOf(&call.Call) != nil && strings.HasPrefix(calleeOf(&call.Call).FullName(), "google.golang.org/grpc/metadata.From")
	}
	return false
}

// caseOf returns the rule for the letter case of v, and the call that gives v this letter case.
func caseOf(v ssa.Value) (from ssa.Value, rule caseRule, ok bool) {
	for range engine.MaxSteps {
		call, isCall := engine.Origin(v).(*ssa.Call)
		if !isCall || calleeOf(&call.Call) == nil {
			break
		}
		switch name := calleeOf(&call.Call).FullName(); {
		case name == "strings.ToLower" || name == "unicode.ToLower":
			return call, lowerCase, true
		case name == "strings.ToUpper" || name == "unicode.ToUpper":
			return call, upperCase, true
		case !keepsCase.MatchString(name):
			return nil, caseRule{}, false
		}
		v = call.Call.Args[0]
	}
	return nil, caseRule{}, false
}
