package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// asks sends many requests to the handlers of the program at the same time.
const asks = `
func ask(method, path string) { send(func(int) (string, string) { return method, path }) }

func both() { send(func(i int) (string, string) { return []string{"GET", "POST"}[i%2], "/" }) }

func many() { send(func(i int) (string, string) { return "GET", fmt.Sprint("/", i) }) }

func send(next func(i int) (method, path string)) {
	server := httptest.NewServer(nil)
	defer server.Close()
	var all sync.WaitGroup
	for i := range 8 {
		all.Go(func() {
			for j := range 20 {
				method, path := next(i + j*8)
				request, _ := http.NewRequest(method, server.URL+path, strings.NewReader("{\"op\": \"write\", \"size\": 5}"))
				request.Header.Set("X-Count", "yes")
				if resp, err := http.DefaultClient.Do(request); err == nil {
					resp.Body.Close()
				}
			}
		})
	}
	all.Wait()
}
`

// wayCases are about the way to the two accesses of a race. In a case that shows a race, something outside of the program decides the
// conditions on the way. In the others, the program never has the value that the way needs. There is no finding if the code of the package
// shows this, and a finding with an assumption if other code can change it.
var wayCases = []pathCase{
	{name: "waymethod", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/", s.handle)
	ask("POST", "/")
}

type server struct {
	n int
	
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost { s.n++ }
}
`},
	{name: "waymethodswitch", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/", s.handle)
	ask("PUT", "/")
}

type server struct {
	n int
	
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		return
	}
	s.n++
}
`},
	{name: "waypath", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/", s.handle)
	ask("GET", "/count")
}

type server struct {
	n int
	
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/count" { http.NotFound(w, r); return }
	s.n++
}
`},
	{name: "waypathother", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/", s.handle)
	ask("GET", "/other")
}

type server struct {
	n int
	
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" { s.n++ }
}
`},
	{name: "wayprefix", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/", s.handle)
	ask("GET", "/api/a")
}

type server struct {
	n int
	
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api") { s.n++ }
}
`},
	{name: "wayheader", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/", s.handle)
	ask("GET", "/")
}

type server struct {
	n int
	
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Count") != "" { s.n++ }
}
`},
	{name: "wayform", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/", s.handle)
	ask("GET", "/?count=yes")
}

type server struct {
	n int
	
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if r.FormValue("count") == "yes" { s.n++ }
}
`},
	{name: "wayquery", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/", s.handle)
	ask("GET", "/?count=yes")
}

type server struct {
	n int
	
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if q := r.URL.Query().Get("count"); q != "" && r.Method == "GET" { s.n++ }
}
`},
	{name: "waytoken", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	s := &server{token: "yes"}
	http.HandleFunc("/", s.handle)
	ask("GET", "/")
}

type server struct {
	n int
	token string
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Count") != s.token { http.Error(w, "no", 401); return }
	s.n++
}
`},
	{name: "waytwoways", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/", s.handle)
	both()
}

type server struct {
	n int
	
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method == "POST" { s.n = 1; return }
	s.show(w)
}
func (s *server) show(w http.ResponseWriter) { fmt.Fprintln(w, s.n) }`},
	{name: "waycreate", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/", s.handle)
	ask("POST", "/?count=yes")
}

type server struct {
	n int
	
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		s.create(w, r)
	}
}
func (s *server) create(w http.ResponseWriter, r *http.Request) {
	if r.FormValue("count") != "" { s.n++ }
}`},
	{name: "wayliteral", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	http.HandleFunc("/", (&server{}).handler())
	ask("POST", "/")
}

type server struct{ n int }

func (s *server) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			s.n++
		}
	}
}
`},
	{name: "wayaround", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/", around(true, s.handle))
	ask("GET", "/")
}

type server struct {
	n int
	
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	s.n++
}

func around(on bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Count") == "yes" {
			next(w, r)
		}
	}
}
`},
	{name: "waycache", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	s := &server{m: map[string]int{}}
	http.HandleFunc("/", s.handle)
	many()
}

type server struct {
	n int
	m map[string]int
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	k := r.URL.Path
	if _, ok := s.m[k]; ok { return }
	s.m[k] = len(k)
}
`},
	{name: "wayerror", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/", s.handle)
	ask("GET", "/")
}

type server struct {
	n int
	
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if _, err := os.ReadFile("missing"); err != nil { s.n++ }
}
`},
	{name: "wayrange", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/", s.handle)
	ask("GET", "/")
}

type server struct {
	n int
	
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	for range r.Header { s.n++ }
}
`},
	{name: "wayfield", rule: report.RuleRequestRace, code: asks + `
func demo() {
	s := newServer(false)
	http.HandleFunc("/", s.handle)
	ask("GET", "/")
}

type server struct {
	n int
	on bool
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if s.on { s.n++ }
	fmt.Fprintln(w, s.n)
}
func NewServer(on bool) *server { return &server{on: on} }

func newServer(on bool) *server { return NewServer(on) }`},
	{name: "waymode", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	Mode = "write"
	s := &server{mode: Mode}
	http.HandleFunc("/", s.handle)
	ask("GET", "/")
}

type server struct {
	n int
	mode string
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if s.mode == "write" { s.n++ }
}
var Mode = "read"`},
	{name: "wayhook", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	s := &server{}
	s.SetHook(func() {})
	http.HandleFunc("/", s.handle)
	ask("GET", "/")
}

type server struct {
	n int
	hook func()
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if s.hook != nil { s.n++ }
}
func (s *server) SetHook(f func()) { s.hook = f }`},
	{name: "waylist", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	Cookies = []http.Cookie{{Secure: true}}
	s := &server{}
	http.HandleFunc("/", s.handle)
	ask("GET", "/")
}

type server struct{ n int }

// Cookies comes from outside, thus also the field of its element.
var Cookies []http.Cookie

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if Cookies[0].Secure { s.n++ }
}`},
	{name: "waycaller", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	On = true
	s := &server{on: On}
	http.HandleFunc("/", s.handle)
	ask("GET", "/")
}

type server struct {
	n int
	on bool
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if s.on { s.add() }
}
var On bool

func (s *server) add() { s.n++ }`},
	{name: "waycallers", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	On = true
	s := &server{on: On}
	http.HandleFunc("/", s.handle)
	ask("GET", "/")
}

type server struct {
	n int
	on bool
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	s.first(w, r)
}
var On bool

func (s *server) first(w http.ResponseWriter, r *http.Request) { if s.on { s.second() } }

func (s *server) second() { s.n++ }`},
	{name: "waymethodvalue", code: asks + `
func demo() {
	s := &server{on: On}
	http.HandleFunc("/", s.handle)
	ask("GET", "/")
}

type server struct {
	n int
	on bool
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	add := s.add
	if s.on { add() }
}
var On bool

func (s *server) add() { s.n++ }`},
	{name: "wayaroundoff", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	On = true
	s := &server{}
	http.HandleFunc("/", around(On, s.handle))
	ask("GET", "/")
}

type server struct {
	n int
	
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	s.n++
}
var On bool

func around(on bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if on {
			next(w, r)
		}
	}
}
`},
	{name: "wayaroundtwo", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	On = true
	s := &server{}
	http.HandleFunc("/", around(true, around(On, s.handle)))
	ask("GET", "/")
}

type server struct {
	n int
	
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	s.n++
}
var On bool

func around(on bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if on {
			next(w, r)
		}
	}
}
`},
	{name: "wayroute", rule: report.RuleRequestRace, code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/count", s.handle)
	ask("GET", "/count")
}

type server struct {
	n int
	
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/count" { s.n++ }
}
`},
	{name: "wayroutemethod", rule: report.RuleRequestRace, code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("POST /", s.handle)
	ask("POST", "/")
}

type server struct {
	n int
	
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" { s.n++ }
}
`},
	{name: "wayrouteserve", rule: report.RuleRequestRace, code: asks + `
func demo() {
	s := &counter{}
	http.Handle("/count", s)
	ask("GET", "/count")
}

type server struct {
	n int
	
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	
}
type counter struct{ n int }

func (c *counter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/count" { c.n++ }
}`},
	{name: "wayasked", rule: report.RuleRequestRace, code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/", s.handle)
	ask("POST", "/")
}

type server struct {
	n int
	
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method == "POST" { s.create(w, r) }
}
func (s *server) create(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" { s.n++ }
}`},
	{name: "waytokenempty", rule: report.RuleRequestRace, code: asks + `
func demo() {
	s := &server{token: Token}
	http.HandleFunc("/", s.handle)
	ask("GET", "/")
}

type server struct {
	n int
	token string
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	t := r.Header.Get("X-Count")
	if t == "" { return }
	if t == s.token { s.n++ }
}
var Token string`},
	{name: "waychanged", rule: report.RuleRequestRace, code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/", s.handle)
	ask("POST", "/")
}

type server struct {
	n int
	
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	r.Method = "GET"
	if r.Method == "POST" { s.n++ }
}
`},
	{name: "waycheckedby", rule: report.RuleRequestRace, code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/", s.handle)
	ask("POST", "/")
}

type server struct {
	n int
	
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if !valid(r) { return }
	if r.Method != "POST" { s.n++ }
}
func valid(r *http.Request) bool { return r.Method == "POST" }`},
	{name: "waybeforeform", rule: report.RuleRequestRace, code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/{id}", s.handle)
	ask("GET", "/a")
}

type server struct {
	n int
	
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("id") == "" { s.n++ }
}
`},
	{name: "wayfilled", rule: report.RuleRequestRace, code: asks + `
func demo() {
	s := &server{m: map[string]int{"a": 1}}
	http.HandleFunc("/", s.handle)
	ask("GET", "/")
}

type server struct {
	n int
	m map[string]int
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.m[Key(r)]; !ok { s.m[Key(r)] = 1 }
}
func Key(r *http.Request) string { return "a" }`},
	{name: "waygoroutine", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	On = true
	s := &server{on: On}
	http.HandleFunc("/", s.handle)
	ask("GET", "/")
}

type server struct {
	n int
	on bool
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if s.on {
		go func() { s.n++ }()
	}
}
var On bool`},
	{name: "waysettled", code: asks + `
func demo() {
	s := &server{on: false}
	http.HandleFunc("/", s.handle)
	ask("GET", "/")
}

type server struct {
	n int
	on bool
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if s.on { s.n++ }
	fmt.Fprintln(w, s.n)
}
`},
	{name: "waysettledmode", code: asks + `
func demo() {
	s := &server{mode: "read"}
	http.HandleFunc("/", s.handle)
	ask("GET", "/")
}

type server struct {
	n int
	mode string
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if s.mode == "write" { s.n++ }
}
`},
	{name: "waysettledhook", code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/", s.handle)
	ask("GET", "/")
}

type server struct {
	n int
	hook func()
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if s.hook != nil { s.n++ }
}
`},
	{name: "waysettledcaller", code: asks + `
func demo() {
	s := &server{on: false}
	http.HandleFunc("/", s.handle)
	ask("GET", "/")
}

type server struct {
	n int
	on bool
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if s.on { s.add() }
}
func (s *server) add() { s.n++ }`},
	{name: "waymethods", code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/", s.handle)
	ask("GET", "/")
}

type server struct {
	n int
	
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" && r.Method != "POST" { return }
	switch r.Method {
	case "GET", "POST":
		return
	}
	s.n++
}
`},
	{name: "waygo", rule: report.RuleGoroutineRace, shows: "race", code: `
func demo() { On = true; (&task{on: On}).run() }

type task struct{ on bool }

var On bool

func (g *task) run() int {
	x := 0
	if g.on { go func() { x = 1 }() }
	return x
}
`},
	{name: "waygosettled", code: `
func demo() { (&task{}).run() }

type task struct{ on bool }

var On bool

func (g *task) run() int {
	x := 0
	if g.on { go func() { x = 1 }() }
	return x
}
`},
	{name: "waygotwo", rule: report.RuleGoroutineRace, shows: "race", code: `
func demo() { On = true; (&task{on: On}).run() }

type task struct{ on bool }

var On bool

func (g *task) run() {
	x := 0
	_ = &x
	if g.on {
		go func() { x = 1 }()
		go func() { x = 2 }()
	}
}
`},
	{name: "waygoloop", rule: report.RuleGoroutineRace, shows: "race", code: `
func demo() { On = true; (&task{on: On}).run() }

type task struct{ on bool }

var On bool

func (g *task) run() {
	x := 0
	_ = &x
	if g.on {
		for range 3 { go func() { x++ }() }
	}
}
`},
	{name: "waygonested", code: `
func demo() { (&task{on: On}).run() }

type task struct{ on bool }

var On bool

func (g *task) run() int {
	x := 0
	func() {
		if g.on { go func() { x = 1 }() }
	}()
	return x
}
`},
	{name: "waygoerror", rule: report.RuleGoroutineRace, shows: "race", code: `
func demo() { run() }

func run() int {
	x := 0
	if _, err := os.Stat("missing"); err != nil { go func() { x = 1 }() }
	return x
}
`},
	{name: "waygorequest", rule: report.RuleGoroutineRace, shows: "race", code: asks + `
func demo() { http.HandleFunc("/", server{}.handle); ask("POST", "/") }

type server struct{}

func (server) handle(w http.ResponseWriter, r *http.Request) {
	x := 0
	if r.Method == "POST" { go func() { x = 1 }() }
	fmt.Fprintln(w, x)
}
`},
	{name: "waygoselect", rule: report.RuleGoroutineRace, shows: "race", code: `
func demo() { run() }

func run() int {
	x := 0
	a := make(chan int, 1)
	b := make(chan int, 1)
	a <- 1
	select {
	case <-a:
		go func() { x = 1 }()
	case <-b:
	}
	return x
}
`},
	{name: "waygowait", rule: report.RuleGoroutineRace, shows: "race", code: `
func demo() { run() }

func run() int {
	x := 0
	done := make(chan bool, 1)
	done <- true
	<-done
	go func() { x = 1 }()
	return x
}
`},
	{name: "wayclose", rule: report.RuleCloseRace, shows: "race", code: `
func demo() { On = true; (&task{on: On}).run() }

type task struct{ on bool }

var On bool

func (g *task) run() {
	ch := make(chan int, 1)
	if g.on { go func() { close(ch) }() }
	ch <- 1
}
`},
	{name: "wayadd", code: `
func demo() { (&task{on: On}).run() }

type task struct{ on bool }

var On bool

func (g *task) run() {
	var wg sync.WaitGroup
	if g.on { go func() { wg.Add(1); wg.Done() }() }
	wg.Wait()
}
`},
	{name: "wayaddafter", code: `
func demo() { (&task{on: On}).run() }

type task struct{ on bool }

var On bool

func (g *task) run() {
	var wg sync.WaitGroup
	if g.on {
		go func() { wg.Done() }()
		wg.Add(1)
	}
	wg.Wait()
}
`},
	{name: "waysendclosed", rule: report.RuleSendAfterClose, shows: "panic", code: `
func demo() { On = true; (&task{on: On}).run() }

type task struct{ on bool }

var On bool

func (g *task) run() {
	ch := make(chan int, 1)
	if g.on {
		close(ch)
		ch <- 1
	}
}
`},
	{name: "waydoubleclose", rule: report.RuleDoubleClose, shows: "panic", code: `
func demo() { On = true; (&task{on: On}).run() }

type task struct{ on bool }

var On bool

func (g *task) run() {
	ch := make(chan int, 1)
	if g.on {
		close(ch)
		close(ch)
	}
}
`},
	{name: "wayput", rule: report.RulePoolUseAfterPut, shows: "race", code: `
func demo() {
	On = true
	g := &task{on: On}
	var all sync.WaitGroup
	for range 32 {
		all.Go(func() {
			for range 5000 { g.run() }
		})
	}
	all.Wait()
}

type task struct{ on bool }

var On bool

var pool = sync.Pool{New: func() any { return new(bytes.Buffer) }}

func (g *task) run() {
	b := pool.Get().(*bytes.Buffer)
	if g.on {
		pool.Put(b)
		b.WriteString("a")
	}
}
`},
	{name: "wayprefixroute", rule: report.RuleRequestRace, code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/api/", s.handle)
	ask("GET", "/api/a")
}

type server struct {
	n int
	
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/count" { s.n++ }
}
`},
	{name: "wayprefixinside", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/api/", s.handle)
	ask("GET", "/api/a")
}

type server struct {
	n int
	
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/api/a" { s.n++ }
}
`},
	{name: "wayotherroute", rule: report.RuleRequestRace, code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/", s.handle)
	http.HandleFunc("/count", func(http.ResponseWriter, *http.Request) {})
	ask("GET", "/count")
}

type server struct {
	n int
	
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/count" { s.n++ }
}
`},
	{name: "waypost", rule: report.RuleRequestRace, code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/", post(s.handle))
	both()
}

type server struct {
	n int
	
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" { s.n++ }
}

func post(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "method", 405)
			return
		}
		next(w, r)
	}
}
`},
	{name: "waypostform", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/", post(s.handle))
	ask("POST", "/?a=b")
}

type server struct {
	n int
	
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if r.FormValue("a") != "" { s.n++ }
}

func post(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "method", 405)
			return
		}
		next(w, r)
	}
}
`},
	{name: "waymapfilled", code: asks + `
func demo() {
	s := &server{m: map[string]int{"a": 1}}
	http.HandleFunc("/", s.handle)
	ask("GET", "/")
}

type server struct {
	n int
	m map[string]int
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if len(s.m) == 0 { s.m[r.URL.Path] = 1 }
}
`},
	{name: "wayinner", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	s := &server{inner: struct{ on bool }{true}}
	http.HandleFunc("/", s.handle)
	ask("GET", "/")
}

type server struct {
	n int
	inner struct{ on bool }
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if s.inner.on || r.Header.Get("X-Count") != "" { s.n++ }
}
`},
	{name: "wayconverted", rule: report.RuleRequestRace, code: asks + `
func demo() {
	s := &server{o: options(given{on: true})}
	http.HandleFunc("/", s.handle)
	ask("GET", "/")
}

type server struct {
	n int
	o options
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if s.o.on { return }
	s.n++
}

type options struct{ on bool }

type given struct{ on bool }
`},
	{name: "waytimeout", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	s := &server{}
	http.Handle("/", http.TimeoutHandler(http.HandlerFunc(s.handle), time.Second, "a / late"))
	ask("POST", "/")
}

type server struct {
	n int
	
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method == "POST" { s.n++ }
}
`},
	{name: "waybody", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/", s.handle)
	ask("POST", "/")
}

type server struct{ n int }

type order struct {
	Op   string ` + "`json:\"op\"`" + `
	Size int    ` + "`json:\"size\"`" + `
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	var o order
	if err := json.NewDecoder(r.Body).Decode(&o); err != nil { return }
	if o.Op == "write" && o.Size > 3 { s.n++ }
}
`},
	{name: "waybodyread", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/", s.handle)
	ask("POST", "/")
}

type server struct{ n int }

type order struct {
	Op   string ` + "`json:\"op\"`" + `
	Size int    ` + "`json:\"size\"`" + `
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1000)
	data, err := io.ReadAll(r.Body)
	if err != nil { return }
	var o order
	if err := json.Unmarshal(data, &o); err != nil { return }
	if strings.Compare(o.Op, "read") == 0 {
		w.WriteHeader(204)
	} else if strings.Compare(o.Op, "write") == 0 {
		s.n++
	}
}
`},
	{name: "waybodyset", rule: report.RuleRequestRace, code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/", s.handle)
	ask("POST", "/")
}

type server struct{ n int }

type order struct {
	Op   string ` + "`json:\"op\"`" + `
	Size int    ` + "`json:\"size\"`" + `
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	var o order
	if err := json.NewDecoder(r.Body).Decode(&o); err != nil { return }
	o.Op = clean(o.Op)
	if o.Op == "write" { s.n++ }
}

func clean(op string) string { return op + "!" }
`},
	{name: "waybodytwice", rule: report.RuleRequestRace, code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/", s.handle)
	ask("POST", "/")
}

type server struct{ n int }

type order struct {
	Op   string ` + "`json:\"op\"`" + `
	Size int    ` + "`json:\"size\"`" + `
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	data, _ := io.ReadAll(r.Body)
	var o, other order
	json.Unmarshal(data, &o)
	json.Unmarshal(data, &other)
	if o.Op == "write" { return }
	if other.Op == "write" { s.n++ }
}
`},
	{name: "waybodytype", rule: report.RuleRequestRace, code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/", s.handle)
	ask("POST", "/")
}

type server struct{ n int }

type order struct {
	Op   string ` + "`json:\"op\"`" + `
	Size int    ` + "`json:\"size\"`" + `
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	var o struct{ Op kind }
	if err := json.NewDecoder(r.Body).Decode(&o); err != nil { return }
	if o.Op == "write" { s.n++ }
}

type kind string

func (k *kind) UnmarshalJSON([]byte) error { *k = "read"; return nil }
`},
	{name: "waybodybefore", rule: report.RuleRequestRace, code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/", s.handle)
	ask("POST", "/")
}

type server struct{ n int }

type order struct {
	Op   string ` + "`json:\"op\"`" + `
	Size int    ` + "`json:\"size\"`" + `
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	var o order
	if o.Op == "write" { s.n++ }
	json.NewDecoder(r.Body).Decode(&o)
}
`},
	{name: "waybodycaller", rule: report.RuleRequestRace, code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/", s.handle)
	ask("POST", "/")
}

type server struct{ n int }

type order struct {
	Op   string ` + "`json:\"op\"`" + `
	Size int    ` + "`json:\"size\"`" + `
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	data, _ := io.ReadAll(r.Body)
	if strings.Contains(string(data), "write") { return }
	r.Body = io.NopCloser(bytes.NewReader(data))
	s.save(w, r)
}

func (s *server) save(w http.ResponseWriter, r *http.Request) {
	var o order
	if err := json.NewDecoder(r.Body).Decode(&o); err != nil { return }
	if o.Op == "write" { s.n++ }
}
`},
	{name: "waycopied", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/", s.handle)
	ask("POST", "/")
}

type server struct{ n int }

type order struct {
	Op   string ` + "`json:\"op\"`" + `
	Size int    ` + "`json:\"size\"`" + `
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	defer func() { io.WriteString(w, r.Method) }()
	r = r.WithContext(context.WithValue(r.Context(), order{}, 1))
	if r.Header.Get("X-None") != "" { return }
	switch r.Method {
	case http.MethodPost:
		s.n++
	}
}
`},
	{name: "waycopiedasked", code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/", s.handle)
	ask("POST", "/")
}

type server struct{ n int }

type order struct {
	Op   string ` + "`json:\"op\"`" + `
	Size int    ` + "`json:\"size\"`" + `
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method == "POST" { return }
	copied := r.WithContext(context.Background())
	if copied.Method == "POST" { s.n++ }
}
`},
	{name: "waygocall", rule: report.RuleGoroutineRace, shows: "race", code: `
func demo() { (&state{}).start() }

type state struct {
	n    int
	wide bool
}

func (s *state) setWide(on bool) { s.wide = on }

func (s *state) draw() {
	if s.wide { panic("too wide") }
}

func (s *state) start() {
	if _, err := os.ReadDir("."); err != nil { return }
	s.draw()
	go func() { s.n++ }()
	s.n++
}
`},
	{name: "waylength", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/", s.handle)
	ask("POST", "/")
}

type server struct{ n int }

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength > 1000 || r.ContentLength == -1 {
		return
	}
	s.n++
}
`},
	{name: "waycookie", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/", s.handle)
	ask("POST", "/")
}

type server struct{ n int }

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if _, err := r.Cookie("session"); err != nil { s.n++ }
}
`},
	{name: "wayauth", rule: report.RuleRequestRace, shows: "race", code: asks + `
func demo() {
	s := &server{}
	http.HandleFunc("/", s.handle)
	ask("POST", "/")
}

type server struct{ n int }

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := r.BasicAuth(); !ok { s.n++ }
}
`},
	{name: "waylog", code: `
func demo() {
	all := func(_, _ string) (bool, error) { return true, nil }
	testing.Main(all, []testing.InternalTest{{Name: "TestLog", F: TestLog}, {Name: "TestOther", F: func(*testing.T) { time.Sleep(50 * time.Millisecond) }}}, nil, nil)
}

var late bool

func TestLog(t *testing.T) {
	if late {
		go func() {
			time.Sleep(10 * time.Millisecond)
			t.Error("late")
		}()
	}
}
`},
}

// TestWaysOccur is TestPathsOccur for wayCases.
func TestWaysOccur(t *testing.T) {
	t.Parallel()
	checkPaths(t, wayCases)
}
