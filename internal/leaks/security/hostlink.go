package security

import (
	"go/token"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// givesHost matches the methods of fiber that give the header Host of a request, or an address with it.
	givesHost = engine.NewFuncSet(map[string]string{
		"(*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx) (github.com/gofiber/fiber/v3.Ctx)": "Hostname Host BaseURL",
	})
	// hostHeaders has the headers with which a client can also select the host of a link, in small letters.
	hostHeaders = inspect.Words("host x-forwarded-host origin referer")
	// opensAccount has the parts of the path of a link that gives access to an account.
	opensAccount = inspect.Words("reset verify verif confirm activat magic recover")
	// namesLinkSecret matches the names of a parameter with the secret of such a link.
	namesLinkSecret = inspect.NameWords{Contains: inspect.Words("token code key hash secret otp")}
	// namesMail matches the names of functions that send a message to a person.
	namesMail = inspect.NameWords{Contains: inspect.Words("mail smtp"), Starts: inspect.Words("send notify")}
	// namesReply matches the methods of web frameworks that namesMail matches only by accident.
	namesReply = inspect.NameWords{Is: inspect.Words("Send SendStatus SendString SendFile SendStream SendError SendResponse SendJSON")}
)

// CheckHostLinks reports the links with a secret whose host the client selects:
//
//	link := "https://" + r.Host + "/reset-password?token=" + token
//	sendMail(user.Email, link)
//
// A person can ask for the link of a different person, with the host of an own server in the header Host. The server then
// sends a message with a link to this host, and the click tells the token to it. The rule is silent if the code possibly
// examines the host.
func CheckHostLinks(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		frame := engine.Frame(fn)
		if c.Skip(fn.Pos()) || !sendsMail(frame) || examinesHost(frame) {
			continue
		}
		inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
			link, ok := instr.(ssa.Value)
			if !ok || !inspect.IsString(link.Type()) {
				return false
			}
			var hosts []ssa.Value
			if text := hostFlow(0).render(link, &hosts, 0); len(hosts) == 0 || !isSecretLink(text) {
				return false
			}
			c.Emit(fn, report.RuleHostInLink, link.Pos(), frame.RelString(c.Pass.Pkg),
				"an attacker can get the secret in this link",
				"the host of this link comes from the request, so a person can ask for a message to a victim with a link to a different server, and the link gives the secret to this server; use an address from the configuration",
				[]report.Evidence{
					{Pos: hosts[0].Pos(), Label: "the request selects the host here"},
					{Pos: link.Pos(), Label: "the link with the secret uses this host", Kind: report.StepConflict},
				})
			return true
		})
	}
}

// hostFlow follows the host of a request into a text. It also follows a function of the program that gives an address with
// the host, as in baseURL(r), but not through more than two such functions.
func hostFlow(depth int) requestFlow {
	return requestFlow{
		builds: engine.NewFuncSet(map[string]string{"fmt": "Sprintf", "strings": "TrimSpace TrimSuffix TrimPrefix TrimRight TrimLeft ToLower"}),
		isText: func(v ssa.Value) bool { return isHost(v) || depth < 2 && givesHostAddress(v, depth+1) },
	}
}

// isHost reports whether v is the host that a client gives in a request, or an address with it.
func isHost(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.UnOp:
		addr, ok := x.X.(*ssa.FieldAddr)
		if !ok || !inspect.PointsTo(addr.X.Type(), "net/http.Request") {
			return false
		}
		field, ok := engine.FieldVar(addr)
		return ok && field.Name() == "Host"
	case *ssa.Call:
		callee := inspect.CalleeOf(&x.Call)
		return givesHost.HasFunc(callee) || readsHeader.HasFunc(callee) && slices.Contains(hostHeaders, strings.ToLower(constantKey(x))) && !isOfResponse(x)
	}
	return false
}

// givesHostAddress reports whether v is the result of a function of the same package that always gives a text with the host
// of a request.
func givesHostAddress(v ssa.Value, depth int) bool {
	call, ok := v.(*ssa.Call)
	if !ok {
		return false
	}
	callee := call.Call.StaticCallee()
	if callee == nil || callee.Pkg != call.Parent().Pkg || len(callee.Blocks) == 0 || !inspect.IsString(call.Type()) || examinesHost(callee) {
		return false
	}
	returns := 0
	return !inspect.AnyInstr(callee, func(instr ssa.Instruction) bool {
		ret, ok := instr.(*ssa.Return)
		if !ok {
			return false
		}
		returns++
		var hosts []ssa.Value
		hostFlow(depth).render(engine.ReturnedValue(ret, 0), &hosts, 0)
		return len(hosts) == 0
	}) && returns > 0
}

// isSecretLink reports whether text, a result of render, has a link that starts with the host of the client, and that gives
// access to an account with a value after the host.
func isSecretLink(text string) bool {
	before, after, _ := strings.Cut(text, clientText)
	if strings.HasSuffix(before, "=") {
		return false
	}
	path, _, _ := strings.Cut(strings.ToLower(after), clientText)
	if !slices.ContainsFunc(opensAccount, func(word string) bool { return strings.Contains(path, word) }) {
		return false
	}
	for {
		start, rest, found := strings.Cut(path, otherText)
		if !found {
			return false
		}
		part := start[strings.LastIndexAny(start, "/?&")+1:]
		if name, isParameter := strings.CutSuffix(part, "="); isParameter && namesLinkSecret.Matches(name) || !isParameter && strings.HasSuffix(start, "/") {
			return true
		}
		path = rest
	}
}

// sendsMail reports whether fn, or a function literal in it, uses a function that sends a message to a person.
func sendsMail(fn *ssa.Function) bool {
	return slices.ContainsFunc(fn.AnonFuncs, sendsMail) || inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(ssa.CallInstruction)
		if !ok {
			return false
		}
		callee := inspect.CalleeOf(call.Common())
		return callee != nil && namesMail.Matches(callee.Name()) && !namesReply.Matches(callee.Name())
	})
}

// examinesHost reports whether fn, or a function literal in it, possibly refuses some hosts of a request. A test for the
// computer of a developer does not count.
func examinesHost(fn *ssa.Function) bool {
	return slices.ContainsFunc(fn.AnonFuncs, examinesHost) || inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
		host, ok := instr.(ssa.Value)
		if !ok || !isHost(host) {
			return false
		}
		return slices.ContainsFunc(*host.Referrers(), func(ref ssa.Instruction) bool {
			switch x := ref.(type) {
			case *ssa.BinOp:
				return (x.Op == token.EQL || x.Op == token.NEQ) && !isLocalHost(x.X) && !isLocalHost(x.Y)
			case *ssa.Lookup:
				return true
			case *ssa.Call:
				callee := inspect.CalleeOf(&x.Call)
				if callee == nil || callee.Pkg() == nil {
					return true
				}
				if callee.Pkg().Path() == "strings" {
					return canRefuse(x) && !slices.ContainsFunc(x.Call.Args, isLocalHost)
				}
				return callee.Pkg().Path() != "net" && canRefuse(x) && !onlyRecords(x)
			}
			return false
		})
	})
}

// isLocalHost reports whether v is an empty constant, a constant with the host of the computer of a developer, or a port.
func isLocalHost(v ssa.Value) bool {
	text, ok := inspect.StringConst(v)
	return ok && (text == "" || strings.HasPrefix(text, ":") || slices.ContainsFunc(localHosts, func(host string) bool { return strings.Contains(text, host) }))
}
