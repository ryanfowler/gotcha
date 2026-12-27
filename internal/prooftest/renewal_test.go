package prooftest

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// This file makes many small servers from four lists. In each server, a request changes a variable only if the old value has a
// property: a token is not usable, or a counter is not zero. If the program sets a different value at its start, or none, no request
// makes the change, and the server has no race. A proof of a race is then false. The lists hide this from the analysis in different
// ways, and the race detector tells which servers have a race.
//
// In the texts, V is the variable and TYPE is its type. OLD is the condition of the change, and OLD(x) is the condition for x. NEW is
// the value after the change, SET is a value from the start, and UNSET is true if there is none.

// renewalKinds has the kinds of the variable.
var renewalKinds = []struct{ name, typ, unset, old, new, set string }{
	{"token", `*token`, `V == nil`, `V == nil || !V.Usable`, `&token{}`, `&token{Usable: true}`},
	{"countdown", `int`, `V == 0`, `V > 0`, `V - 1 + 1`, `3`},
	{"limit", `int`, `V == 0`, `V < 10`, `V + 0`, `10`},
	{"flag", `bool`, `!V`, `V`, `true`, `true`},
	{"list", `[]string`, `V == nil`, `len(V) > 0`, `V[:len(V):len(V)]`, `[]string{"a"}`},
	{"table", `map[string]int`, `V == nil`, `V["a"] == 1`, `map[string]int{"a": 1}`, `map[string]int{"a": 1}`},
	{"text", `string`, `V == ""`, `V != ""`, `V + ""`, `"a"`},
}

// renewalPlaces has the places of the variable.
var renewalPlaces = []struct{ name, decls, make, variable string }{
	{"field", `type client struct{ Token TYPE }`, `&client{}`, "c.Token"},
	{"nested", "type inner struct{ Token TYPE }\ntype client struct{ In inner }", `&client{}`, "c.In.Token"},
	{"pointer", "type inner struct{ Token TYPE }\ntype client struct{ In *inner }", `&client{In: &inner{}}`, "c.In.Token"},
	{"embedded", "type Inner struct{ Token TYPE }\ntype client struct{ Inner }", `&client{}`, "c.Token"},
	{"generic", "type box[T any] struct{ Value T }\ntype client struct{ Box box[TYPE] }", `&client{}`, "c.Box.Value"},
	{"object", "type client struct{ Token TYPE }\nvar shared = &client{}", `shared`, "c.Token"},
	{"value", "type client struct{ Token TYPE }\nvar shared client", `&shared`, "c.Token"},
	{"variable", "type client struct{ name string }\nvar current TYPE", `&client{}`, "current"},
}

// renewalStarts has the ways to set the token at the start. The server has a race without one.
var renewalStarts = []struct{ name, decls, before, after string }{
	{"none", ``, ``, ``},
	{"empty", ``, `var zero TYPE; V = zero`, ``},
	{"direct", ``, `V = SET`, ``},
	{"after", ``, ``, `V = SET`},
	{"helper", `func set(c *client) { V = SET }`, `set(c)`, ``},
	{"ifnil", `func set(c *client) { if UNSET { V = SET } }`, `set(c)`, ``},
	{"address", `func put(p *TYPE) { *p = SET }`, `put(&V)`, ``},
	{"alias", ``, `p := &V; *p = SET`, ``},
	{"parameter", `func set(c *client, t TYPE) { V = t }`, `set(c, SET)`, ``},
	{"made", "func made() TYPE { return SET }", `V = made()`, ``},
	{"tuple", "func made() (TYPE, error) { return SET, nil }", `var err error; if V, err = made(); err != nil { panic(err) }`, ``},
	{"option", "type option func(*client)\nfunc with(t TYPE) option { return func(c *client) { V = t } }\nfunc apply(c *client, all ...option) { for _, o := range all { o(c) } }", `apply(c, with(SET))`, ``},
	{"method", `func (c *client) set() { V = SET }`, `f := c.set; f()`, ``},
	{"interface", "type setter interface{ set() }\nfunc (c *client) set() { V = SET }", `var s setter = c; s.set()`, ``},
	{"copy", ``, `other := *c; { c := &other; _ = c; V = SET }; *c = other`, ``},
	{"once", `var once sync.Once`, `once.Do(func() { V = SET })`, ``},
	{"goroutine", ``, `done := make(chan bool); go func() { V = SET; close(done) }(); <-done`, ``},
	{"loop", ``, `for range 2 { V = SET }`, ``},
	{"swap", ``, `t := SET; V, t = t, V; _ = t`, ``},
}

// renewalForms has the forms of the condition and of the write in a request.
var renewalForms = []struct{ name, decls, body string }{
	{"inline", ``, `if OLD { V = NEW }`},
	{"early", ``, `if !(OLD) { return }; V = NEW`},
	{"asked", `func old(c *client) bool { return OLD }`, `if old(c) { V = NEW }`},
	{"called", `func renew(c *client) { V = NEW }`, `if OLD { renew(c) }`},
	{"both", "func old(c *client) bool { return OLD }\nfunc renew(c *client) { V = NEW }", `if old(c) { renew(c) }`},
	{"flag", ``, `need := false; if OLD { need = true }; if need { V = NEW }`},
	{"switch", ``, `switch { case OLD: V = NEW }`},
	{"literal", `func run(f func()) { f() }`, `if OLD { run(func() { V = NEW }) }`},
	{"method", "func run(f func()) { f() }\nfunc (c *client) renew() { V = NEW }", `if OLD { run(c.renew) }`},
	{"interface", "type renewer interface{ renew() }\nfunc (c *client) renew() { V = NEW }", `var next renewer = c; if OLD { next.renew() }`},
	{"deferred", ``, `if OLD { defer func() { V = NEW }() }`},
	{"getter", `func get(c *client) TYPE { return V }`, `if t := get(c); OLD(t) { V = NEW }`},
	{"local", ``, `t := V; if OLD(t) { t = NEW; V = t }`},
	{"error", `func check(c *client) error { if OLD { return errors.New("old") }; return nil }`, `if err := check(c); err != nil { V = NEW }`},
	{"sentinel", "var errOld = errors.New(\"old\")\nfunc check(c *client) error { if OLD { return errOld }; return nil }", `if err := check(c); errors.Is(err, errOld) { V = NEW }`},
	{"loop", ``, `for OLD { V = NEW; break }`},
	{"address", ``, `p := &V; if t := *p; OLD(t) { *p = NEW }`},
	{"argument", `func renew(c *client, need bool) { if need { V = NEW } }`, `renew(c, OLD)`},
	{"tuple", `func state(c *client) (string, bool) { return "token", OLD }`, `if _, need := state(c); need { V = NEW }`},
	{"struct", `type state struct{ need bool }`, `s := state{need: OLD}; if s.need { V = NEW }`},
	{"number", ``, `n := 0; if OLD { n++ }; if n > 0 { V = NEW }`},
	{"closure", ``, `old := func() bool { return OLD }; if old() { V = NEW }`},
	{"twocalls", "func first(c *client) { second(c) }\nfunc second(c *client) { if OLD { third(c) } }\nfunc third(c *client) { V = NEW }", `first(c)`},
	{"result", `func renewed(c *client) (TYPE, bool) { if OLD { return NEW, true }; return V, false }`, `if t, ok := renewed(c); ok { V = t }`},
	{"text", `func state(c *client) string { if OLD { return "old" }; return "" }`, `if state(c) == "old" { V = NEW }`},
}

const renewalCode = `package %[1]s

import (
	"errors"
	"net/http"
	"sync"
)

var (
	_ = errors.New
	_ sync.Mutex
)

type token struct{ Usable bool }

%[2]s

func Routes() {
	c := %[3]s
	_ = c
	%[4]s
	http.HandleFunc("/%[1]s", func(w http.ResponseWriter, r *http.Request) {
		%[5]s
	})
	%[6]s
}
`

// renewalMain sends requests to all the servers.
const renewalMain = `package main

import (
	"net/http"
	"net/http/httptest"
	"sync"

%s)

func main() {
	http.HandleFunc("/", http.NotFound)
	for _, routes := range []func(){
%s	} {
		routes()
	}
	for _, path := range []string{
%s	} {
		var requests sync.WaitGroup
		start := make(chan bool)
		for range 4 {
			requests.Go(func() {
				<-start
				for range 50 {
					http.DefaultServeMux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", path, nil))
				}
			})
		}
		close(start)
		requests.Wait()
	}
}
`

// TestRenewalsOccur looks for a proof of a race in the servers that have none.
func TestRenewalsOccur(t *testing.T) {
	if testing.Short() {
		t.Skip("the test builds the standard library with the race detector")
	}
	t.Parallel()
	files := map[string]string{"go.mod": "module example.com/demo\n\ngo 1.25\n"}
	var names []string
	var imports, routes, paths strings.Builder
	for i, start := range renewalStarts {
		for j, form := range renewalForms {
			// Each start meets each form one time. The places and the kinds take turns.
			place, kind := renewalPlaces[(i+j)%len(renewalPlaces)], renewalKinds[(i+2*j)%len(renewalKinds)]
			name := kind.name + "_" + place.name + "_" + start.name + "_" + form.name
			code := fmt.Sprintf(renewalCode, name, strings.Join([]string{place.decls, start.decls, form.decls}, "\n"), place.make, start.before, form.body, start.after)
			code = strings.NewReplacer("OLD(t)", replaceWord(kind.old, "V", "t"), "OLD", kind.old, "NEW", kind.new, "SET", kind.set, "TYPE", kind.typ, "UNSET", kind.unset).Replace(code)
			files[name+"/case.go"] = replaceWord(code, "V", place.variable)
			names = append(names, name)
			fmt.Fprintf(&imports, "\t%q\n", "example.com/demo/"+name)
			fmt.Fprintf(&routes, "\t\t%s.Routes,\n", name)
			fmt.Fprintf(&paths, "\t\t%q,\n", "/"+name)
		}
	}
	files["run/main.go"] = fmt.Sprintf(renewalMain, imports.String(), routes.String(), paths.String())
	dir := clitest.WriteModule(t, files)
	binary := filepath.Join(dir, "servers")

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	buildCmd := exec.CommandContext(ctx, "go", "build", "-buildvcs=false", "-race", "-o", binary, "./run")
	buildCmd.Dir = dir
	if out, err := buildCmd.CombinedOutput(); err != nil {
		if strings.Contains(string(out), "-race ") {
			t.Skipf("the race detector does not run here: %s", out)
		}
		t.Fatalf("the servers do not build: %v\n%s", err, out)
	}
	out, _ := exec.CommandContext(ctx, binary).CombinedOutput() // the status tells that there are races
	if !strings.Contains(string(out), "DATA RACE") {
		t.Fatalf("no server has a race:\n%s", out)
	}
	proven, found := make(map[string]string), make(map[string]bool)
	for _, f := range clitest.JSONReportIn(t, dir, "--enable=races", "./...").Findings {
		name := filepath.Base(filepath.Dir(f.File))
		found[name] = true
		if f.Confidence == report.ConfidenceProven {
			proven[name] = fmt.Sprintf("%s at line %d: %s", f.Rule, f.Line, f.Message)
		}
	}
	missed, unproven := 0, 0
	for _, name := range names {
		races := strings.Contains(string(out), "/"+name+"/case.go:")
		switch {
		case !races && proven[name] != "":
			t.Errorf("a false proof: %s\n%s", proven[name], files[name+"/case.go"])
		case races && !found[name]:
			missed++
		case races && proven[name] == "":
			unproven++
		}
	}
	t.Logf("%d servers: %d races without a finding, and %d without a proof", len(names), missed, unproven)
}

// replaceWord replaces each identifier old of the code.
func replaceWord(code, old, with string) string {
	isLetter := func(b byte) bool {
		return b == '_' || b >= '0' && b <= '9' || b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z'
	}
	var out strings.Builder
	for i := 0; i < len(code); i++ {
		if strings.HasPrefix(code[i:], old) && (i == 0 || !isLetter(code[i-1])) && (i+len(old) == len(code) || !isLetter(code[i+len(old)])) {
			out.WriteString(with)
			i += len(old) - 1
			continue
		}
		out.WriteByte(code[i])
	}
	return out.String()
}
