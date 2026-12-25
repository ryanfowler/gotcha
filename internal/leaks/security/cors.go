package security

import (
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// An answer can permit a page of each origin, or it can permit a request with cookies, but not both:
//
//	w.Header().Set("Access-Control-Allow-Origin", "*")
//	w.Header().Set("Access-Control-Allow-Credentials", "true") // a browser refuses the answer
//
// The packages below send these two headers for a configuration with a wildcard and AllowCredentials.
var corsConfigs = []string{"github.com/gin-contrib/cors.Config", "github.com/rs/cors.Options", "github.com/go-chi/cors.Options"}

// writesHeaders reports whether the package with the given path has a method that writes a header.
func writesHeaders(path string) bool {
	switch inspect.WithoutVersion(path) {
	case "net/http", "github.com/gin-gonic/gin", "github.com/gofiber/fiber", "github.com/valyala/fasthttp":
		return true
	}
	return false
}

// A corsSetting is one instruction that sets a header of an answer, or a field of a configuration.
type corsSetting struct {
	at     ssa.Instruction
	target ssa.Value // the response, or the configuration
	kind   corsKind
}

type corsKind int

const (
	corsNone        corsKind = iota
	corsWildcard             // allows each origin
	corsCredentials          // permits credentials
	corsOther                // selects the origins in a different way, or can remove the permission for credentials
)

// CheckWildcardCredentials reports such an answer, and such a configuration. The rule is silent if the function has a
// different setting for the same target.
func CheckWildcardCredentials(c *inspect.Checker) {
	eachCORSCredentials(c, func(fn *ssa.Function, credentials corsSetting, settings []corsSetting) {
		if wildcard := wildcardWith(credentials, settings); wildcard != nil {
			reportWildcard(c, fn, wildcard, credentials.at)
		}
	})
}

// eachCORSCredentials calls visit for each setting that permits credentials, with all the settings of its function.
func eachCORSCredentials(c *inspect.Checker, visit func(fn *ssa.Function, credentials corsSetting, settings []corsSetting)) {
	// The initializer of the package sets the configurations in package variables.
	funcs := c.Prog.Funcs
	if init := c.Prog.SSA.Pkg.Func("init"); init != nil {
		funcs = append(slices.Clone(funcs), init)
	}
	for _, fn := range funcs {
		var settings []corsSetting
		for _, b := range fn.Blocks {
			if inspect.UnreachableBlock(b) {
				continue
			}
			for _, instr := range b.Instrs {
				if s := corsSettingOf(instr); s.kind != corsNone && !c.Skip(instr.Pos()) {
					settings = append(settings, s)
				}
			}
		}
		for _, s := range settings {
			if s.kind == corsCredentials {
				visit(fn, s, settings)
			}
		}
	}
}

// wildcardWith returns the setting that allows each origin in all the executions with the setting credentials, or the
// opposite. It returns nil if there is no such setting, or if a different setting can change the result.
func wildcardWith(credentials corsSetting, settings []corsSetting) ssa.Instruction {
	var wildcard ssa.Instruction
	for _, s := range settings {
		switch {
		case !inspect.SameOrigin(s.target, credentials.target):
		case s.kind == corsOther:
			return nil
		case s.kind == corsWildcard && (engine.Dominates(s.at, credentials.at) || engine.Dominates(credentials.at, s.at)):
			wildcard = s.at
		}
	}
	return wildcard
}

func corsSettingOf(instr ssa.Instruction) corsSetting {
	switch x := instr.(type) {
	case *ssa.Call:
		return corsHeader(x)
	case *ssa.Store:
		return corsField(x)
	}
	return corsSetting{}
}

// corsHeader returns the setting of a call that writes one of the two headers to a response.
func corsHeader(call *ssa.Call) corsSetting {
	callee := inspect.CalleeOf(&call.Call)
	if callee == nil || callee.Pkg() == nil || !slices.Contains([]string{"Set", "Add", "Header"}, callee.Name()) ||
		!writesHeaders(callee.Pkg().Path()) {
		return corsSetting{}
	}
	args := call.Call.Args
	if call.Call.IsInvoke() {
		args = append([]ssa.Value{call.Call.Value}, args...)
	}
	if len(args) < 3 { // an object, a name, and a value
		return corsSetting{}
	}
	response := responseOf(args[0])
	if response == nil {
		return corsSetting{}
	}
	name, _ := inspect.StringConst(args[1])
	value, _ := inspect.StringConst(args[2])
	kind := corsNone
	switch strings.ToLower(name) {
	case "access-control-allow-origin":
		kind = corsOther
		if value == "*" {
			kind = corsWildcard
		}
	case "access-control-allow-credentials":
		kind = corsOther
		if value == "true" {
			kind = corsCredentials
		}
	}
	return corsSetting{call, response, kind}
}

// responseOf returns the object that gives headers, such as w for w.Header(), or c for c.Writer.Header(). It returns nil
// for the headers of a request. A field of a type of the program, such as p.w for p.w.Header(), is a response of its own.
func responseOf(headers ssa.Value) ssa.Value {
	seen := map[ssa.Value]bool{}
	for range engine.MaxSteps {
		headers = engine.Origin(headers)
		if seen[headers] {
			return nil
		}
		seen[headers] = true
		if strings.Contains(inspect.TypeName(headers.Type()), ".Request") {
			return nil
		}
		from := headers
		if load, ok := from.(*ssa.UnOp); ok {
			from = load.X
		}
		switch x := from.(type) {
		case *ssa.FieldAddr:
			if field, ok := engine.FieldVar(x); !ok || field.Pkg() == nil || !writesHeaders(field.Pkg().Path()) {
				return headers
			}
			headers = x.X
		case *ssa.Call:
			switch {
			case x.Call.IsInvoke():
				headers = x.Call.Value
			case len(x.Call.Args) == 1:
				headers = x.Call.Args[0]
			default:
				return x
			}
		default:
			return headers
		}
	}
	return nil
}

// corsField returns the setting of a store in a field of a configuration.
func corsField(store *ssa.Store) corsSetting {
	addr, ok := store.Addr.(*ssa.FieldAddr)
	if !ok || !inspect.PointsTo(addr.X.Type(), corsConfigs...) {
		return corsSetting{}
	}
	field, ok := engine.FieldVar(addr)
	if !ok {
		return corsSetting{}
	}
	on, _ := inspect.BoolConstVal(store.Val)
	kind := corsNone
	switch name := field.Name(); {
	case name == "AllowCredentials" && on:
		kind = corsCredentials
	case name == "AllowAllOrigins" && on, hasWildcard(store.Val) && (name == "AllowOrigins" || name == "AllowedOrigins"):
		kind = corsWildcard
	case name == "AllowCredentials", strings.Contains(name, "Origin") && !engine.IsNilConst(store.Val):
		kind = corsOther
	}
	return corsSetting{store, engine.Origin(addr.X), kind}
}

// hasWildcard reports whether list has the element "*".
func hasWildcard(list ssa.Value) bool {
	slice, ok := list.(*ssa.Slice)
	return ok && slices.ContainsFunc(inspect.ElementsOf(slice), func(element ssa.Value) bool {
		text, _ := inspect.StringConst(element)
		return text == "*"
	})
}

func reportWildcard(c *inspect.Checker, fn *ssa.Function, wildcard, credentials ssa.Instruction) {
	c.Emit(fn, report.RuleWildcardCredentials, credentials.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"a browser refuses an answer that allows each origin and also credentials",
		"the code permits credentials, but it also allows each origin with *; a browser refuses this answer to a request with cookies, so permit only the origins that need the credentials",
		[]report.Evidence{
			{Pos: wildcard.Pos(), Label: "the code allows each origin here"},
			{Pos: credentials.Pos(), Label: "the code permits credentials here", Kind: report.StepConflict},
		})
}
