package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// sourceCases are about the source of the value that the way to a race needs. In a case that shows a race, the source gives this value. In
// the others, the source looks the same, but no run has the value at the necessary time.
var sourceCases = concat(
	// The way needs the value true in the field on. The first argument is the code before the race, and the second one is code of the
	// package.
	needsOn("srcenv", "race", `t.on = os.Getenv("PATH") != ""`, ""),
	needsOn("srcenvall", "race", `t.on = len(os.Environ()) > 0`, ""),
	needsOn("srcfile", "race", `if data, err := os.ReadFile("/proc/self/stat"); err == nil && len(data) > 0 { t.on = true }`, ""),
	needsOn("srcclock", "race", `t.on = time.Now().Unix() > 0`, ""),
	needsOn("srcstore", "race", `t.turn()`, `func (t *task) turn() { t.on = true }`),
	needsOn("srcstoreoff", "", `t.turn()`, `func (t *task) turn() { t.on = false }`),
	needsOn("srcsetter", "race", `t.set(true)`, `func (t *task) set(on bool) { t.on = on }`),
	needsOn("srcsetteroff", "", `t.set(false)`, `func (t *task) set(on bool) { t.on = on }`),
	needsOn("srcsetterunused", "", ``, `func (t *task) set() { t.on = true }`),
	needsOn("srcdead", "", `if verbose { t.on = true }`, `const verbose = false`),
	needsOn("srcresult", "race", `t.on = ready()`, `func ready() bool { return os.Getenv("PATH") != "" }`),
	needsOn("srcresultoff", "", `t.on = ready()`, `func ready() bool { return false }`),
	needsOn("srcjson", "race", `json.Unmarshal([]byte("{\"On\": true}"), t.config())
	t.on = t.settings.On`, `func (t *task) config() *settings { return &t.settings }`),
	needsOn("srcparam", "race", `t.Turn(true)`, `func (t *task) Turn(on bool) { t.on = on }`),
	needsOn("srcatomic", "race", `ready.Store(true); t.on = ready.Load()`, `var ready atomic.Bool`),
	needsOn("srcatomicoff", "likely", `ready.Store(false); t.on = ready.Load()`, `var ready atomic.Bool`),
	// The program always replaces the value before the condition.
	needsOn("srcreset", "likely", `t.on = true; t.on = false`, ""),
	needsOn("srcresetlog", "likely", `t.on = true; println(os.Getpid()); t.on = false`, ""),
	needsOn("srcresetcall", "likely", `t.start(); t.stop()`, `func (t *task) start() { t.on = true }
func (t *task) stop() { t.on = false }`),
	needsOn("srcresetatomic", "likely", `ready.Store(true); ready.Store(false); t.on = ready.Load()`, `var ready atomic.Bool`),
	needsOn("srcresetother", "race", `t.on = true; (&task{}).stop()`, `func (t *task) stop() { t.on = false }`),
	needsOn("srcresetsometimes", "race", `t.on = true; if os.Getenv("NEVER_SET") != "" { t.on = false }`, ""),
	needsOn("srcresetafter", "race", `t.on = true; defer func() { t.on = false }()`, ""),
	needsOn("srcresetlater", "race", `t.on = true; t.run(); t.on = false`, ""),
	needsOn("srcentry", "race", `t.names["b"] = true; _, t.on = t.names["b"]`, ""),
	needsOn("srctype", "race", `t.value = 5; _, t.on = t.value.(int)`, ""),
	needsOn("srclength", "race", `t.list = append(t.list, 1); t.on = len(t.list) > 0`, ""),
	needsOn("srcrange", "race", `for range 2 { for range t.names { t.on = true } }`, ""),
	needsOn("srclist", "race", `t.list = append(t.list, 1); for range 2 { for range t.list { t.on = true } }`, ""),
	needsOn("srccopy", "race", `*t = task{on: true, names: t.names}`, ""),
	[]pathCase{
		// The only store of the value is after the race.
		{name: "srclate", rule: report.RuleGoroutineRace, code: `
func demo() { (&task{}).run() }

type task struct{ on bool }

func (t *task) run() {
	x := 0
	var all sync.WaitGroup
	all.Add(2)
	go func() { defer all.Done(); if t.on { x = 1 } }()
	go func() { defer all.Done(); if t.on { x = 2 } }()
	all.Wait()
	t.on = true
	_ = &x
}
`},
		// The ways need different values of one field.
		{name: "srcdiffer", rule: report.RuleGoroutineRace, code: `
func demo() { (&task{on: os.Getenv("PATH") != ""}).run() }

type task struct{ on bool }

func (t *task) run() {
	x := 0
	var all sync.WaitGroup
	all.Add(2)
	go func() { defer all.Done(); if t.on { x = 1 } }()
	go func() { defer all.Done(); if !t.on { x = 2 } }()
	all.Wait()
	_ = &x
}
`},
		// One way needs both values of one field.
		{name: "srctwice", rule: report.RuleGoroutineRace, code: `
func demo() { (&task{on: os.Getenv("PATH") != ""}).run() }

type task struct{ on bool }

func (t *task) run() {
	x := 0
	_ = &x
	if t.on {
		if !t.on {
			go func() { x = 1 }()
			go func() { x = 2 }()
		}
	}
}
`},
	},
	// The goroutine needs one mode, and the code after its start needs a different one. The mode never changes.
	oneMode("modecall", `n.kind() == "a"`, `n.kind() == "b"`, `func (n *mode) kind() string { return n.name }`),
	oneMode("modecallfield", `n.kind() == "a"`, `n.name == "b"`, `func (n *mode) kind() string { return n.name }`),
	oneMode("modecalldeep", `n.is("a")`, `!n.is("a")`, `func (n *mode) is(name string) bool { return name == n.kind() }
func (n *mode) kind() string { return n.name }`),
	oneMode("modecalltwo", `n.first()`, `n.second()`, `func (n *mode) first() bool { return n.name == "a" }
func (n *mode) second() bool { if n.name == "b" { return true }; return false }`),
	oneMode("modeliteral", `func() bool { return n.name == "a" }()`, `func() bool { return n.name == "b" }()`, ``),
	oneMode("modeparameter", `name == "a"`, `name == "b"`, ``),
	oneMode("modevariable", `async`, `!async`, ``),
	oneMode("modeargument", `writes(async)`, `!async`, `func writes(async bool) bool { return async }`),
	oneMode("modeglobal", `current == "a"`, `current == "b"`, ``),
	oneMode("modeglobalcall", `isCurrent("a")`, `isCurrent("b")`, `func isCurrent(name string) bool { return current == name }`),
	// A program can change all the fields of a struct together.
	needsOn("srcwhole", "race", `set(t)`, `func set(t *task) { *t = other[0] }
var other = []task{{on: true}}`),
	needsOn("srcwholeparam", "race", `t.settings.reset(settings{On: true}); t.on = t.settings.On`, `func (s *settings) reset(to settings) { *s = to }`),
)

// oneMode returns a case without a race: the goroutine that writes x needs the condition first, and the code that reads x needs second.
// There is no finding if the two conditions are the opposite of each other.
func oneMode(name, first, second, code string) []pathCase {
	rule := report.RuleGoroutineRace
	if second == "!"+first || first == "writes("+second[1:]+")" {
		rule = ""
	}
	return []pathCase{{name: name, rule: rule, code: `
func demo() {
	name := os.Getenv("NO_MODE")
	current = name
	run(&mode{name}, name)
}

type mode struct{ name string }

var current string

func run(n *mode, name string) {
	x := 0
	async := name == "a"
	done := make(chan bool)
	go func() {
		if ` + first + ` { x = 1 }
		done <- true
	}()
	if ` + second + ` { fmt.Println(x) }
	<-done
	_ = async
}

` + code + "\n"}}
}

func concat(lists ...[]pathCase) []pathCase {
	var all []pathCase
	for _, list := range lists {
		all = append(all, list...)
	}
	return all
}

// needsOn returns a case with a race that occurs only if the field on is true. If shows is "", the code gives no finding, and if it is
// "likely", there is a finding without a proof.
func needsOn(name, shows, before, code string) []pathCase {
	rule := ""
	if shows != "" {
		rule = report.RuleGoroutineRace
	}
	if shows == "likely" {
		shows = ""
	}
	return []pathCase{{name: name, rule: rule, shows: shows, code: `
func demo() {
	t := &task{names: map[string]bool{"a": true}}
	` + before + `
	t.run()
}

type settings struct{ On bool }

type task struct {
	on       bool
	names    map[string]bool
	value    any
	list     []int
	settings settings
}

func (t *task) run() {
	x := 0
	_ = &x
	if t.on {
		go func() { x = 1 }()
		go func() { x = 2 }()
	}
}

` + code + "\n"}}
}

// TestSources is TestPathsOccur for sourceCases.
func TestSources(t *testing.T) {
	t.Parallel()
	checkPaths(t, sourceCases)
}

// examinedCases are about code that examines or changes a request before the condition on the way to a race.
var examinedCases = []pathCase{
	examined("exmethodset", "", "POST", "/", `http.Handle("/", only(http.HandlerFunc(s.handle)))`, `if r.Method == "POST" { s.n++ }`,
		`func only(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { r.Method = "GET"; next.ServeHTTP(w, r) })
}`),
	examined("exmethodhelper", "", "POST", "/", `http.HandleFunc("/", s.handle)`, `rewrite(r); if r.Method == "POST" { s.n++ }`,
		`func rewrite(r *http.Request) { r.Method = "GET" }`),
	examined("exmethodcaller", "", "POST", "/", `http.HandleFunc("/", s.first)`, `if r.Method == "POST" { s.n++ }`,
		`func (s *server) first(w http.ResponseWriter, r *http.Request) { rewrite(r); s.handle(w, r) }

func rewrite(r *http.Request) { r.Method = "GET" }`),
	examined("exheaderdel", "", "POST", "/", `http.Handle("/", without(http.HandlerFunc(s.handle)))`, `if r.Header.Get("X-Count") == "yes" { s.n++ }`,
		`func without(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { r.Header.Del("X-Count"); next.ServeHTTP(w, r) })
}`),
	examined("exheaderclone", "", "POST", "/", `http.Handle("/", without(http.HandlerFunc(s.handle)))`, `if r.Header.Get("X-Count") == "yes" { s.n++ }`,
		`func without(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		other := r.Clone(r.Context())
		other.Header.Set("X-Count", "no")
		next.ServeHTTP(w, other)
	})
}`),
	examined("exheaderhelper", "", "POST", "/", `http.HandleFunc("/", s.handle)`, `setCount(r); if r.Header.Get("X-Count") == "yes" { s.n++ }`,
		`func setCount(r *http.Request) { r.Header.Set("X-Count", "no") }`),
	examined("exlength", "", "POST", "/", `http.Handle("/", empty(http.HandlerFunc(s.handle)))`, `if r.ContentLength > 0 { s.n++ }`,
		`func empty(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { r.ContentLength = 0; next.ServeHTTP(w, r) })
}`),
	examined("expathset", "", "GET", "/count", `http.Handle("/", root(http.HandlerFunc(s.handle)))`, `if r.URL.Path == "/count" { s.n++ }`,
		`func root(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { r.URL.Path = "/"; next.ServeHTTP(w, r) })
}`),
	examined("exresponse", "race", "POST", "/", `http.HandleFunc("/", s.handle)`,
		`w.Header().Set("X-Count", "no"); if r.Header.Get("X-Count") == "yes" { s.n++ }`, ""),
	examined("exstrip", "", "GET", "/pfx/a", `http.Handle("/pfx/", http.StripPrefix("/pfx/", http.HandlerFunc(s.handle)))`, `if r.URL.Path == "/pfx/a" { s.n++ }`, ""),
	examined("exstripped", "race", "GET", "/sp/items", `http.Handle("/sp/", http.StripPrefix("/sp", http.HandlerFunc(s.handle)))`, `if r.URL.Path == "/items" { s.n++ }`, ""),
	examined("exmux", "", "POST", "/sub/a", `
	inner := http.NewServeMux()
	inner.HandleFunc("/sub/a", s.handle)
	http.Handle("GET /sub/", inner)`, `if r.Method == "POST" { s.n++ }`, ""),
	examined("exwrapped", "", "POST", "/", `http.Handle("/", around(http.HandlerFunc(s.handle)))`, `if r.Method == "POST" { s.n++ }`,
		`func around(next http.Handler) http.Handler {
	wrap := func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" { return }
			h.ServeHTTP(w, r)
		})
	}
	return wrap(next)
}`),
	examined("exbodytwo", "", "POST", "/", `http.HandleFunc("/", s.handle)`, `
	var p struct { Op string }
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil { return }
	if p.Op == "safe" { if p.Op == "write" { s.n++ } }`, ""),
	examined("exmethodtwo", "", "POST", "/", `http.HandleFunc("/", s.handle)`, `
	var p struct { Op string }
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil { return }
	if r.Method == "GET" { if r.Method == "POST" { s.n++ } }`, ""),
	examined("exhelperbody", "race", "POST", "/", `http.HandleFunc("/", s.handle)`, `
	var p struct { Op string }
	if err := parse(r, &p); err != nil { return }
	if p.Op == "write" { s.n++ }`, `func parse(r *http.Request, into any) error { return json.NewDecoder(r.Body).Decode(into) }`),
}

// examined returns a case in which requests with the method and the path use the handler with the body. The code of routes gives it to the
// router.
func examined(name, shows, method, path, routes, body, code string) pathCase {
	rule := report.RuleRequestRace
	if name == "exbodytwo" || name == "exmethodtwo" {
		rule = "" // no run has both results
	}
	return pathCase{name: name, rule: rule, shows: shows, code: asks + `
func demo() {
	s := &server{}
	` + routes + `
	ask("` + method + `", "` + path + `")
}

type server struct{ n int }

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	` + body + `
}

` + code + "\n"}
}

// TestExaminedRequests is TestPathsOccur for examinedCases.
func TestExaminedRequests(t *testing.T) {
	t.Parallel()
	checkPaths(t, examinedCases)
}
