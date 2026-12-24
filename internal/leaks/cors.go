package leaks

import (
	"regexp"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// An answer can permit a page of each origin, or it can permit a request with cookies, but not both:
//
//	w.Header().Set("Access-Control-Allow-Origin", "*")
//	w.Header().Set("Access-Control-Allow-Credentials", "true") // a browser refuses the answer
//
// The packages below send these two headers for a configuration with a wildcard and AllowCredentials.
var corsConfigs = []string{"github.com/gin-contrib/cors.Config", "github.com/rs/cors.Options", "github.com/go-chi/cors.Options"}

// setsHeader matches the names of the methods that write a header.
var setsHeader = regexp.MustCompile(`^(Set|Add|Header|SetHeader)$`)

// checkWildcardCredentials reports such an answer, and such a configuration.
func (c *checker) checkWildcardCredentials() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		var wildcard, credentials ssa.Instruction
		exact := false // the code also sends the origin of the request
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				switch x := instr.(type) {
				case *ssa.Alloc:
					c.checkCORSConfig(fn, x)
				case *ssa.Call:
					name, value := headerSetBy(&x.Call)
					text, _ := stringConst(value)
					switch {
					case name == "access-control-allow-origin" && text == "*":
						wildcard = x
					case name == "access-control-allow-origin":
						exact = true
					case name == "access-control-allow-credentials" && text == "true":
						credentials = x
					}
				}
			}
		}
		if wildcard != nil && credentials != nil && !exact && (canFollow(wildcard, credentials) || canFollow(credentials, wildcard)) {
			c.reportWildcard(fn, wildcard, credentials)
		}
	}
}

// headerSetBy returns the name of the header that call writes, in lower-case letters, and its value. The name is empty if
// call does not write a header.
func headerSetBy(call *ssa.CallCommon) (name string, value ssa.Value) {
	callee := calleeOf(call)
	if callee == nil || !setsHeader.MatchString(callee.Name()) || len(call.Args) < 2 {
		return "", nil
	}
	args := call.Args[len(call.Args)-2:]
	name, _ = stringConst(args[0])
	return strings.ToLower(name), args[1]
}

// checkCORSConfig reports a configuration of a CORS package that has a wildcard and permits credentials. If the code
// changes the origins, or gives a function that selects them, the rule is silent.
func (c *checker) checkCORSConfig(fn *ssa.Function, config *ssa.Alloc) {
	if !slices.Contains(corsConfigs, pointee(config.Type())) {
		return
	}
	var wildcard, credentials ssa.Instruction
	for _, ref := range *config.Referrers() {
		addr, ok := ref.(*ssa.FieldAddr)
		if !ok {
			continue
		}
		field, ok := engine.FieldVar(addr)
		if !ok {
			continue
		}
		for _, use := range *addr.Referrers() {
			store, ok := use.(*ssa.Store)
			if !ok || store.Addr != addr {
				continue
			}
			on, _ := boolConstVal(store.Val)
			switch name := field.Name(); {
			case name == "AllowCredentials" && on && credentials == nil:
				credentials = store
			case (name == "AllowAllOrigins" && on || (name == "AllowOrigins" || name == "AllowedOrigins") && hasWildcard(store.Val)) && wildcard == nil:
				wildcard = store
			case name == "AllowCredentials" || strings.Contains(name, "Origin") && !isNilConst(store.Val):
				return
			}
		}
	}
	if wildcard != nil && credentials != nil {
		c.reportWildcard(fn, wildcard, credentials)
	}
}

// hasWildcard reports whether list has the element "*".
func hasWildcard(list ssa.Value) bool {
	slice, ok := list.(*ssa.Slice)
	return ok && slices.ContainsFunc(elementsOf(slice), func(element ssa.Value) bool {
		text, _ := stringConst(element)
		return text == "*"
	})
}

func (c *checker) reportWildcard(fn *ssa.Function, wildcard, credentials ssa.Instruction) {
	c.emit(fn, report.RuleWildcardCredentials, credentials.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		"a browser refuses an answer that allows each origin and also credentials",
		"the code permits credentials, but it also allows each origin with *; a browser refuses this answer to a request with cookies, so permit only the origins that need the credentials",
		[]report.Evidence{
			{Pos: wildcard.Pos(), Label: "the code allows each origin here"},
			{Pos: credentials.Pos(), Label: "the code permits credentials here", Kind: report.StepConflict},
		})
}
