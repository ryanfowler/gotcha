package security

import (
	"fmt"
	"go/types"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

const hostileDomain = "evil.example"

// otherOrigins are origins that a check must refuse.
var otherOrigins = []string{"https://" + hostileDomain, "http://" + hostileDomain}

// comparesPart matches the functions that compare only a part of a text.
var comparesPart = engine.NewFuncSet(map[string]string{"strings": "HasPrefix HasSuffix Contains"})

// checksOriginField matches the names of the fields whose function tells if an origin is correct, as in websocket.Upgrader
// and in the configurations of the packages for CORS.
var checksOriginField = inspect.NameWords{Is: inspect.Words("CheckOrigin"), Starts: inspect.Words("AllowOrigin")}

// sharedDomains are domains below which each person can make a website.
var sharedDomains = inspect.Words(".vercel.app .netlify.app .herokuapp.com .github.io .gitlab.io .pages.dev .workers.dev " +
	".web.app .firebaseapp.com .run.app .onrender.com .fly.dev .surge.sh .ngrok.io .ngrok-free.app .azurewebsites.net " +
	".cloudfront.net .amazonaws.com .trycloudflare.com .loca.lt")

// CheckOriginChecks reports the checks of the header Origin that the website of an attacker can pass:
//
//	if origin := r.Header.Get("Origin"); strings.HasSuffix(origin, "example.com") { // also for https://evilexample.com
//		w.Header().Set("Access-Control-Allow-Origin", origin)
//	}
//
// The rule runs the code with an origin that the check must refuse, and collects the texts with which the code compares a
// part of the origin. It makes an origin for each of these texts, and runs the code again.
func CheckOriginChecks(c *inspect.Checker) {
	var lists map[*ssa.Global]*textList
	reported := make(map[*ssa.Function]bool)
	examine := func(guessed string, permits func(origin string, visit func(*ssa.Call, []any)) permission) {
		if lists == nil {
			lists = constantLists(c.FuncsAndInit())
		}
		for _, part := range comparedParts(otherOrigins, permits) {
			check := part.call.Parent()
			if reported[check] || isForTests(c, check, part.call.Pos()) {
				continue
			}
			for _, origin := range part.hostileOrigins() {
				if permits(origin, nil).given {
					reported[check] = true
					reportOriginCheck(c, part, origin).Guess(guessed)
					break
				}
			}
		}
	}
	for _, fn := range c.FuncsAndInit() {
		if isForTests(c, fn, fn.Pos()) {
			continue
		}
		var source *ssa.Call
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				switch x := instr.(type) {
				case *ssa.Call:
					if source == nil && givesOrigin(x) {
						source = x
					}
				case *ssa.Store:
					if check, field := originFunc(x); check != nil {
						guessed := ""
						if inspect.InKnownModule(c.Pass, field.Pkg()) {
							guessed = field.Name()
						}
						examine(guessed, func(origin string, visit func(*ssa.Call, []any)) permission {
							return returnsTrue(check, origin, lists, visit)
						})
					}
				}
			}
		}
		if source != nil {
			examine("", func(origin string, visit func(*ssa.Call, []any)) permission {
				return permitsOrigin(source, origin, lists, visit)
			})
		}
	}
}

// A permission tells what a run learned about a text.
type permission struct {
	given    bool // the code permits the text on one path
	complete bool // the run examined all paths, so the code refuses the text if given is false
}

// comparedParts returns the comparisons that the code does with the texts others. It returns none if the code possibly
// permits one of them.
func comparedParts(others []string, permits func(text string, visit func(*ssa.Call, []any)) permission) (parts []hostPart) {
	for _, other := range others {
		if p := permits(other, func(call *ssa.Call, args []any) {
			if part, ok := partOf(call, args); ok && !slices.Contains(parts, part) {
				parts = append(parts, part)
			}
		}); p.given || !p.complete {
			return nil
		}
	}
	return parts
}

func reportOriginCheck(c *inspect.Checker, part hostPart, origin string) *claim.Finding {
	fn := part.call.Parent()
	return c.Emit(fn, report.RuleWeakOriginCheck, part.call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the website of an attacker can pass this check of the origin",
		fmt.Sprintf("strings.%s with %q accepts the origin %s, and %s; compare the complete host of the origin", part.kind, part.text, origin, part.why()),
		[]report.Evidence{{Pos: part.call.Pos(), Label: "the check accepts " + origin, Kind: report.StepConflict}})
}

// givesOrigin reports whether call reads the header Origin of a request.
func givesOrigin(call *ssa.Call) bool {
	return originFlow.gives.HasFunc(engine.CalleeOf(&call.Call)) && strings.EqualFold(inspect.ConstantKey(call), "Origin")
}

// originFunc returns the function that store puts into a field for the check of an origin, and the field. It returns nil if
// there is none.
func originFunc(store *ssa.Store) (*ssa.Function, *types.Var) {
	address, ok := store.Addr.(*ssa.FieldAddr)
	if !ok {
		return nil, nil
	}
	field, ok := engine.FieldVar(address)
	if !ok || !checksOriginField.Matches(field.Name()) {
		return nil, nil
	}
	fn := inspect.LiteralOf(inspect.Unconverted(store.Val))
	if fn == nil || !inspect.IsBasic(firstResult(fn), types.IsBoolean) {
		return nil, nil
	}
	if method, ok := fn.Object().(*types.Func); ok && fn.Synthetic != "" { // a method value, such as s.checkOrigin
		return fn.Prog.FuncValue(method), field
	}
	return fn, field
}

func firstResult(fn *ssa.Function) types.Type {
	if results := fn.Signature.Results(); results.Len() > 0 {
		return results.At(0).Type()
	}
	return types.Typ[types.Invalid]
}

// returnsTrue reports whether fn, which gets an origin or a request with an origin, returns true for origin.
func returnsTrue(fn *ssa.Function, origin string, lists map[*ssa.Global]*textList, visit func(*ssa.Call, []any)) permission {
	args := make([]any, len(fn.Params))
	for i, param := range fn.Params {
		args[i] = unknown{}
		if inspect.IsString(param.Type()) {
			args[i] = origin
		}
	}
	run := originRun(origin, lists, visit)
	accepted := slices.ContainsFunc(run.call(fn, args, 0), func(result any) bool {
		results := successfulResults(fn.Signature, result)
		return results != nil && results[0] == any(true)
	})
	return permission{accepted, run.complete()}
}

// permitsOrigin reports whether the code after source, which gives origin, puts it into the header for CORS.
func permitsOrigin(source *ssa.Call, origin string, lists map[*ssa.Global]*textList, visit func(*ssa.Call, []any)) permission {
	permitted := false
	run := originRun(origin, lists, func(call *ssa.Call, args []any) {
		if visit != nil {
			visit(call, args)
		}
		if slices.Contains(args, any(origin)) && corsHeader(call).kind == corsOther {
			permitted = true
		}
	})
	run.from(source)
	return permission{permitted, run.complete()}
}

func originRun(origin string, lists map[*ssa.Global]*textList, visit func(*ssa.Call, []any)) *textRun {
	return &textRun{steps: maxRunSteps, lists: lists, visit: visit, give: func(call *ssa.Call, _ []any) (any, bool) {
		return origin, givesOrigin(call)
	}}
}

// A hostPart is a comparison of a part of an origin, or of an address, with a text.
type hostPart struct {
	call *ssa.Call
	kind string // HasPrefix, HasSuffix, or Contains
	text string
}

// partOf returns the comparison that call does with a hostile origin or its host.
func partOf(call *ssa.Call, args []any) (hostPart, bool) {
	callee := engine.CalleeOf(&call.Call)
	if !comparesPart.HasFunc(callee) {
		return hostPart{}, false
	}
	origin, _ := args[0].(string)
	text, ok := args[1].(string)
	return hostPart{call, callee.Name(), text}, ok && strings.Contains(strings.ToLower(origin), hostileDomain)
}

// why tells why an attacker can have a host that passes the comparison.
func (p hostPart) why() string {
	if slices.Contains(sharedDomains, strings.ToLower(p.text)) {
		return "each person can make a website below " + p.text[1:]
	}
	return "an attacker can register this name"
}

// hostileOrigins returns origins of an attacker that possibly pass the comparison.
func (p hostPart) hostileOrigins() (origins []string) {
	schemes := []string{"https", "http"}
	scheme, host, complete := strings.Cut(strings.ToLower(p.text), "://")
	if complete {
		schemes = []string{scheme}
	} else {
		host = scheme
	}
	add := func(host string) {
		for _, scheme := range schemes {
			origins = append(origins, scheme+"://"+host)
		}
	}
	if complete && scheme != "http" && scheme != "https" || host == "" {
		return nil
	}
	switch name, port, hasPort := strings.Cut(host, ":"); {
	case hasPort && !isPort(port):
		return nil
	case p.kind == "HasSuffix":
		if complete || !isDomain(name) {
			return nil
		}
		if !strings.HasPrefix(name, ".") {
			add("evil" + host)
		} else if slices.Contains(sharedDomains, name) {
			add("evil" + host)
		}
	case p.kind == "Contains" && name == "":
		add(hostileDomain + host)
	case name != host || !isHostText(name):
	default:
		if !isLetterOrDigit(name[0]) {
			name = "x" + name
		}
		if last := name[len(name)-1]; last == '.' {
			name += hostileDomain
		} else if last == '-' {
			name += "x." + hostileDomain
		} else {
			name += "." + hostileDomain
		}
		add(name)
	}
	return origins
}

// isDomain reports whether name ends like a domain that a person can register, such as example.com or .example.com. An
// address such as 0.0.1 and a name such as localhost are different.
func isDomain(name string) bool {
	dot := strings.LastIndexByte(name, '.')
	if dot < 0 || !isHostText(name) || len(name)-dot < 3 {
		return false
	}
	return !strings.ContainsAny(name[dot:], "0123456789-") && !slices.Contains(localDomains, name[dot+1:])
}

// localDomains are domains that the public name servers do not know.
var localDomains = inspect.Words("local localhost internal lan test invalid home corp")

func isPort(text string) bool {
	number, err := strconv.ParseUint(text, 10, 16)
	return err == nil && number > 0 && text[0] != '0'
}

// isHostText reports whether text can be a part of the name of a host. It is false for an empty text.
func isHostText(text string) bool {
	if strings.Contains(text, "..") {
		return false
	}
	for i := range len(text) {
		if !isLetterOrDigit(text[i]) && text[i] != '.' && text[i] != '-' {
			return false
		}
	}
	return text != ""
}

func isLetterOrDigit(char byte) bool {
	return 'a' <= char && char <= 'z' || '0' <= char && char <= '9'
}
