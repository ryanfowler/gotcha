package misuse

import (
	"go/constant"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// hostSchemes has the schemes of a URL whose host is necessary. The URL file:/path is correct.
var hostSchemes = inspect.Words("http https ws wss ftp s3 gs tcp redis postgres mongodb nats amqp grpc")

// hasScheme reports whether text is a URL with one of the schemes.
func hasScheme(text string, schemes []string) bool {
	scheme, _, ok := strings.Cut(text, "://")
	return ok && slices.Contains(schemes, scheme)
}

// CheckJoinedURLs reports a URL that path.Join or filepath.Join changes:
//
//	path.Join("https://example.com", name) // https:/example.com/name
func CheckJoinedURLs(c *inspect.Checker) {
	c.EachCallTo(func(fn *ssa.Function, call *ssa.Call, name string) {
		args := inspect.ArgsOf(&call.Call)
		if len(args) < 2 || !isURL(c, args[0]) || repairsURL(call) {
			return
		}
		c.Emit(fn, report.RuleJoinedURL, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			name[strings.LastIndex(name, "/")+1:]+" gets a URL",
			"the call replaces the two slashes after the scheme with one, as in https:/example.com, so the URL has no host; use url.JoinPath",
			[]report.Evidence{{Pos: call.Pos(), Label: "the URL loses a slash here", Kind: report.StepConflict}})
	}, "path.Join", "path/filepath.Join")
}

// isURL reports whether v is the text of a URL with a scheme.
func isURL(c *inspect.Checker, v ssa.Value) bool {
	if hasScheme(textStart(c, v), hostSchemes) {
		return true
	}
	if load, ok := engine.Origin(v).(*ssa.UnOp); ok {
		if variable, ok := load.X.(*ssa.Global); ok {
			if value := c.InitialValue(variable); value != nil {
				return hasScheme(textStart(c, value), hostSchemes)
			}
		}
	}
	return false
}

// repairsURL reports whether the code replaces a part of the joined text, for example ":/" with "://".
func repairsURL(joined *ssa.Call) bool {
	return slices.ContainsFunc(*joined.Referrers(), func(ref ssa.Instruction) bool {
		call, ok := ref.(*ssa.Call)
		return ok && engine.CalleeOf(&call.Call) != nil && strings.HasPrefix(engine.CalleeOf(&call.Call).FullName(), "strings.")
	})
}

// uselessCounts has, for the functions with a limit, the largest limit for which the call has no effect.
var uselessCounts = []struct {
	calls  engine.FuncSet
	limit  int64
	effect string
}{
	{engine.NewFuncSet(map[string]string{"strings bytes": "SplitN SplitAfterN"}), 1, "the result never has more than one element, because the last argument is the largest number of elements, and not of separators"},
	{engine.NewFuncSet(map[string]string{"strings bytes": "Replace"}), 0, "the call replaces nothing, because the last argument is the largest number of replacements; use -1 for all"},
	{engine.NewFuncSet(map[string]string{"(*regexp.Regexp)": "FindAll*"}), 0, "the call finds nothing, because the last argument is the largest number of matches; use -1 for all"},
}

// CheckUselessCounts reports the calls whose limit makes them useless:
//
//	parts := strings.SplitN(line, "=", 1) // always one element
func CheckUselessCounts(c *inspect.Checker) {
	c.EachCallIn(func(fn *ssa.Function, call *ssa.Call, name string) {
		for _, useless := range uselessCounts {
			if !useless.calls.Has(name) {
				continue
			}
			limit, ok := call.Call.Args[len(call.Call.Args)-1].(*ssa.Const)
			if !ok || limit.Value == nil || limit.Value.Kind() != constant.Int || limit.Int64() < 0 || limit.Int64() > useless.limit || isOnlyPrinted(call) {
				return
			}
			c.Emit(fn, report.RuleUselessCount, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
				engine.CalleeOf(&call.Call).Name()+" with a limit of "+limit.Value.String()+" is useless", useless.effect,
				[]report.Evidence{{Pos: call.Pos(), Label: "the limit is too small here", Kind: report.StepConflict}})
		}
	}, uselessCounts[0].calls, uselessCounts[1].calls, uselessCounts[2].calls)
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
