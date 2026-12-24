package leaks

import (
	"go/constant"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// hostSchemes has the schemes of a URL whose host is necessary. The URL file:/path is correct.
var hostSchemes = words("http https ws wss ftp s3 gs tcp redis postgres mongodb nats amqp grpc")

// hasScheme reports whether text is a URL with one of the schemes.
func hasScheme(text string, schemes []string) bool {
	scheme, _, ok := strings.Cut(text, "://")
	return ok && slices.Contains(schemes, scheme)
}

// checkJoinedURLs reports a URL that path.Join or filepath.Join changes:
//
//	path.Join("https://example.com", name) // https:/example.com/name
func (c *checker) checkJoinedURLs() {
	c.eachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		if name != "path.Join" && name != "path/filepath.Join" {
			return
		}
		args := argsOf(&call.Call)
		if len(args) < 2 || !c.isURL(args[0]) || repairsURL(call) {
			return
		}
		c.emit(fn, report.RuleJoinedURL, call.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
			name[strings.LastIndex(name, "/")+1:]+" gets a URL",
			"the call replaces the two slashes after the scheme with one, as in https:/example.com, so the URL has no host; use url.JoinPath",
			[]report.Evidence{{Pos: call.Pos(), Label: "the URL loses a slash here", Kind: report.StepConflict}})
	})
}

// isURL reports whether v is the text of a URL with a scheme.
func (c *checker) isURL(v ssa.Value) bool {
	if hasScheme(c.textStart(v), hostSchemes) {
		return true
	}
	if load, ok := engine.Origin(v).(*ssa.UnOp); ok {
		if variable, ok := load.X.(*ssa.Global); ok {
			if value := c.initialValue(variable); value != nil {
				return hasScheme(c.textStart(value), hostSchemes)
			}
		}
	}
	return false
}

// repairsURL reports whether the code replaces a part of the joined text, for example ":/" with "://".
func repairsURL(joined *ssa.Call) bool {
	return slices.ContainsFunc(*joined.Referrers(), func(ref ssa.Instruction) bool {
		call, ok := ref.(*ssa.Call)
		return ok && calleeOf(&call.Call) != nil && strings.HasPrefix(calleeOf(&call.Call).FullName(), "strings.")
	})
}

// uselessCounts has, for the functions with a limit, the largest limit for which the call has no effect.
var uselessCounts = []struct {
	calls  funcSet
	limit  int64
	effect string
}{
	{newFuncSet(map[string]string{"strings bytes": "SplitN SplitAfterN"}), 1, "the result never has more than one element, because the last argument is the largest number of elements, and not of separators"},
	{newFuncSet(map[string]string{"strings bytes": "Replace"}), 0, "the call replaces nothing, because the last argument is the largest number of replacements; use -1 for all"},
	{newFuncSet(map[string]string{"(*regexp.Regexp)": "FindAll*"}), 0, "the call finds nothing, because the last argument is the largest number of matches; use -1 for all"},
}

// checkUselessCounts reports the calls whose limit makes them useless:
//
//	parts := strings.SplitN(line, "=", 1) // always one element
func (c *checker) checkUselessCounts() {
	c.eachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		for _, useless := range uselessCounts {
			if !useless.calls.has(name) {
				continue
			}
			limit, ok := call.Call.Args[len(call.Call.Args)-1].(*ssa.Const)
			if !ok || limit.Value == nil || limit.Value.Kind() != constant.Int || limit.Int64() < 0 || limit.Int64() > useless.limit || isOnlyPrinted(call) {
				return
			}
			c.emit(fn, report.RuleUselessCount, call.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
				calleeOf(&call.Call).Name()+" with a limit of "+limit.Value.String()+" is useless", useless.effect,
				[]report.Evidence{{Pos: call.Pos(), Label: "the limit is too small here", Kind: report.StepConflict}})
		}
	})
}

// isOnlyPrinted reports whether the code only gives the complete list from call to a function such as fmt.Println. A
// lesson does this to show the effect of the limit.
func isOnlyPrinted(call *ssa.Call) bool {
	if _, ok := call.Type().Underlying().(*types.Slice); !ok {
		return false
	}
	refs := *call.Referrers()
	return len(refs) > 0 && !slices.ContainsFunc(refs, func(ref ssa.Instruction) bool {
		_, ok := ref.(*ssa.MakeInterface)
		return !ok
	})
}

// A namedCall is a call of a function or method that the code calls by name.
type namedCall struct {
	in   *ssa.Function
	call *ssa.Call
	name string // the full name of the callee
}

// eachNamedCall calls visit for each call of a function or method that the code calls by name.
// To compare the name with many names, use a funcSet.
func (c *checker) eachNamedCall(visit func(fn *ssa.Function, call *ssa.Call, name string)) {
	if c.namedCalls == nil {
		c.namedCalls = []namedCall{} // not nil, also without calls
		for _, fn := range c.prog.Funcs {
			if c.skip(fn.Pos()) {
				continue
			}
			for _, b := range fn.Blocks {
				for _, instr := range b.Instrs {
					if call, ok := instr.(*ssa.Call); ok && calleeOf(&call.Call) != nil {
						c.namedCalls = append(c.namedCalls, namedCall{fn, call, c.fullName(calleeOf(&call.Call))})
					}
				}
			}
		}
	}
	for _, x := range c.namedCalls {
		visit(x.in, x.call, x.name)
	}
}

// fullName is like fn.FullName, but builds the text only once for each function. To compare the name with
// constant names, use engine.FuncIs, which does not need the text.
func (c *checker) fullName(fn *types.Func) string {
	name, ok := c.fullNames[fn]
	if !ok {
		name = fn.FullName()
		c.fullNames[fn] = name
	}
	return name
}
