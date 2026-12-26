package security

import (
	"fmt"
	"net/url"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// otherAddresses are addresses that a check for a host must refuse.
var otherAddresses = []string{"https://" + hostileDomain + "/", "http://" + hostileDomain + "/"}

// knownDomains are the last parts of names that are surely hosts. A text such as index.html is different.
var knownDomains = inspect.Words("ai app be br ca cc ch cloud cn co com de dev es eu fm fr gg gov edu in info io it jp kr me " +
	"net nl org pl ru se sh site to tv tw uk us xyz")

// CheckHostChecks reports the checks of an address of a request that the host of an attacker can pass:
//
//	link := r.FormValue("url")
//	if strings.Contains(link, "youtube.com") { // also for https://evil.example/youtube.com
//		http.Get(link)
//	}
//
// The rule runs the code as CheckOriginChecks does.
func CheckHostChecks(c *inspect.Checker) {
	requests := false
	c.EachCallIn(func(*ssa.Function, *ssa.Call, string) { requests = true }, getsAddress, makesRequest)
	if requests {
		checkHosts(c, sendsRequest, report.RuleWeakHostCheck, "a client can make this server send a request to the host of an attacker")
	}
}

// sendsRequest reports whether call sends or makes a request to an address in its arguments.
func sendsRequest(call *ssa.Call) bool {
	callee := engine.CalleeOf(&call.Call)
	return getsAddress.HasFunc(callee) || makesRequest.HasFunc(callee)
}

// checkHosts reports, with the given rule and title, the checks of an address that the host of an attacker can pass before
// a call that uses matches.
func checkHosts(c *inspect.Checker, uses func(*ssa.Call) bool, rule, title string) {
	lists := constantLists(c.FuncsAndInit())
	reported := make(map[*ssa.Function]bool)
	examine := func(source ssa.Value) {
		if isForTests(c, source.Parent(), source.Pos()) {
			return
		}
		var use *ssa.Call
		permits := func(address string, visit func(*ssa.Call, []any)) (p permission) {
			use, p.complete = useOf(source, address, lists, uses, visit)
			p.given = use != nil
			return p
		}
		for _, part := range comparedParts(otherAddresses, permits) {
			check := part.call.Parent()
			if reported[check] || isForTests(c, check, part.call.Pos()) {
				continue
			}
			if i := slices.IndexFunc(part.hostileAddresses(), func(address string) bool { return permits(address, nil).given }); i >= 0 {
				reported[check] = true
				reportHostCheck(c, rule, title, part, source, use, part.hostileAddresses()[i])
			}
		}
	}
	for _, fn := range c.Prog.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if v, ok := instr.(ssa.Value); ok && givesAddress(v) {
					examine(v)
				}
			}
		}
	}
}

// givesAddress reports whether v is the first text of a request with its name in the function.
func givesAddress(v ssa.Value) bool {
	if call, ok := v.(*ssa.Call); ok {
		return addressFlow.gives.HasFunc(engine.CalleeOf(&call.Call)) && !followsSameText(call, inspect.CalleeName(call))
	}
	field, ok := requestFieldOf(v)
	return ok && !engine.AnyInstr(v.Parent(), func(instr ssa.Instruction) bool {
		load, ok := instr.(*ssa.UnOp)
		return ok && load != v && field.isAt(load.X) && engine.Dominates(load, field.read)
	})
}

// useOf runs the code after source, which gives address, and returns the first call that uses matches and that gets an
// address with the same host. complete reports whether the run examined all paths.
func useOf(source ssa.Value, address string, lists map[*ssa.Global]*textList, uses func(*ssa.Call) bool, visit func(*ssa.Call, []any)) (use *ssa.Call, complete bool) {
	origin := originOf(address)
	run := &textRun{steps: maxRunSteps, lists: lists, visit: func(call *ssa.Call, args []any) {
		if visit != nil {
			visit(call, args)
		}
		if use == nil && uses(call) && slices.ContainsFunc(args, func(arg any) bool {
			text, ok := arg.(string)
			return ok && origin != "" && originOf(text) == origin
		}) {
			use = call
		}
	}}
	run.give = func(*ssa.Call, []any) (any, bool) { return nil, false }
	if call, ok := source.(*ssa.Call); ok {
		run.give = func(other *ssa.Call, _ []any) (any, bool) { return textOfRequest(other, call, address) }
	} else {
		field, _ := requestFieldOf(source)
		run.read = func(v ssa.Value) (any, bool) {
			load, ok := v.(*ssa.UnOp)
			return address, ok && field.isAt(load.X)
		}
	}
	run.from(source.(ssa.Instruction))
	return use, run.complete()
}

// originOf returns the scheme and the host of address, or "" if it has none.
func originOf(address string) string {
	link, err := url.Parse(address)
	if err != nil || link.Host == "" {
		return ""
	}
	return link.Scheme + "://" + link.Host
}

// hostileAddresses returns addresses of an attacker that possibly pass the comparison.
func (p hostPart) hostileAddresses() (addresses []string) {
	host := strings.ToLower(p.text)
	if _, after, ok := strings.Cut(host, "://"); ok {
		host = after
	}
	host, _, _ = strings.Cut(host, "/")
	if name, _, _ := strings.Cut(host, ":"); name != "localhost" && !(isDomain(name) && slices.Contains(knownDomains, name[strings.LastIndexByte(name, '.')+1:])) {
		return nil
	}
	for _, origin := range p.hostileOrigins() {
		addresses = append(addresses, origin+"/")
	}
	if p.kind == "Contains" {
		addresses = append(addresses, otherAddresses[0]+p.text, otherAddresses[0]+"?"+p.text)
	}
	return addresses
}

// whyAddress tells why address, one of hostileAddresses, belongs to an attacker.
func (p hostPart) whyAddress(address string) string {
	if strings.HasPrefix(address, otherAddresses[0]) {
		return "the text is not in the host"
	}
	return p.why()
}

func reportHostCheck(c *inspect.Checker, rule, title string, part hostPart, source ssa.Value, use *ssa.Call, address string) {
	fn := part.call.Parent()
	c.Emit(fn, rule, part.call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg), title,
		fmt.Sprintf("strings.%s with %q accepts the address %s, and %s; compare the complete host of the address", part.kind, part.text, address, part.whyAddress(address)),
		[]report.Evidence{
			{Pos: source.Pos(), Label: "the text of the request comes from here"},
			{Pos: part.call.Pos(), Label: "the check accepts " + address},
			{Pos: use.Pos(), Label: "the server uses this address", Kind: report.StepConflict},
		})
}
