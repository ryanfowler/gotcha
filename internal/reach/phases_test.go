package reach

import (
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestDisjoint checks which claims about store.set and store.get are not possible because of the goroutines of the program.
func TestDisjoint(t *testing.T) {
	const store = `package main

type store struct{ n int }

func (s *store) set() { s.n++ }
func (s *store) get() int { return s.n }

var global = &store{}

func use(any) {}
`
	for _, tc := range []struct {
		name, code string
		want       bool
	}{
		{"init functions", `
func init() { global.set() }
func main() { go global.get(); global.get() }
`, true},
		{"the value of a variable", `
var n = first()

func first() int { global.set(); return 1 }
func main() { go global.get(); global.get() }
`, true},
		{"an init function starts a goroutine", `
func init() { go func() { global.get() }() }
func init() { global.set() }
func main() {}
`, false},
		{"a goroutine of an init function changes the data", `
func init() { go global.set() }
func main() { global.get() }
`, false},
		{"main only", `
func main() { global.set(); global.get(); go func() { println() }() }
`, true},
		{"main and a goroutine", `
func main() { go global.get(); global.set() }
`, false},
		{"one goroutine", `
func main() { go run(); println() }
func run() { global.set(); func() { global.get() }() }
`, true},
		{"a goroutine in a loop", `
func main() { for range 2 { go run() } }
func run() { global.set(); global.get() }
`, false},
		{"two go statements", `
func main() { go run(); go run() }
func run() { global.set(); global.get() }
`, false},
		{"a goroutine for each object", `
func main() { for range 2 { s := &store{}; go s.run() } }
func (s *store) run() { s.set(); s.get() }
`, true},
		{"goroutines for one new object", `
func main() { s := &store{}; for range 2 { go s.run() } }
func (s *store) run() { s.set(); s.get() }
`, false},
		{"two goroutines for each new object", `
func main() { for range 2 { s := &store{}; for range 2 { go s.run() } } }
func (s *store) run() { s.set(); s.get() }
`, false},
		{"goroutines for a part of a new object", `
type app struct{ s *store }

func main() { for range 2 { a := &app{global}; go a.s.run() } }
func (s *store) run() { s.set(); s.get() }
`, false},
		{"a new object with a shared part", `
type app struct{ s *store }

func main() { for range 2 { a := &app{global}; go a.run() } }
func (a *app) run() { a.s.set(); a.s.get() }
`, false},
		{"a goroutine for each object of a constructor", `
func main() { for range 2 { open() } }
func open() *store { s := &store{}; s.start(); return s }
func (s *store) start() { go s.run() }
func (s *store) run() { s.set(); s.get() }
`, true},
		{"an object that is not new", `
func main() { for range 2 { open(global) } }
func open(s *store) { go s.run() }
func (s *store) run() { s.set(); s.get() }
`, false},
		{"the starter uses the object", `
func main() { for range 2 { s := &store{}; go s.run(); s.get() } }
func (s *store) run() { s.set(); s.get() }
`, false},
		{"a new object of the starter", `
func main() { for range 2 { s := &store{}; s.set(); go s.run() } }
func (s *store) run() { s.set(); s.get() }
`, true},
		{"a use after the start of the goroutine", `
func main() { for range 2 { s := &store{}; s.init() } }
func (s *store) init() { s.start(); s.set() }
func (s *store) start() { go s.run() }
func (s *store) run() { s.get(); s.set() }
`, false},
		{"a use after a function starts the goroutine", `
func main() { for range 2 { s := &store{}; s.start(); s.set() } }
func (s *store) start() { go s.run() }
func (s *store) run() { s.get(); s.set() }
`, false},
		{"a goroutine of a function that changes the object", `
func main() { for range 2 { s := &store{}; s.open() } }
func (s *store) open() { go func() { s.set(); s.get() }(); s.set() }
`, false},
		{"other goroutines can find the object", `
var all = map[int]*store{}

func main() { for i := range 2 { s := &store{}; s.open(i) }; go run() }
func (s *store) open(i int) { all[i] = s; s.set() }
func run() { for _, s := range all { s.set(); s.get() } }
`, false},
		{"a goroutine of the goroutine", `
func main() { go run() }
func run() { global.set(); go global.get() }
`, false},
		{"a function value", `
func main() { f := global.set; use(f); go global.get() }
`, false},
		{"a method of an interface value", `
func main() { use(global); go run() }
func run() { global.get() }
`, false},
		{"a function that the program does not run", `
func main() { global.get(); go global.get() }
`, true},
		{"a method that a library can find", `
type command struct{}

func (command) Run() { global.set() }

func main() { global.get(); go global.get(); fmt.Println(command{}) }
`, false},
		{"a method that no code can find", `
type command struct{}
func (command) Run() { global.set() }
func main() { global.get(); go global.get(); _ = command{} }
`, true},
		{"a function that other programs can run", `
func main() { sub.Set() }
`, false},
		{"other programs can call the function that calls the reader", `
func main() { sub.Set() } // unused in sub calls sub.Read
`, false},
		{"other programs can call a recursive function", `
func main() { sub.Set() } // sub.Walk
`, false},
		{"other programs can call a function of a cycle", `
func main() { sub.Set() } // sub.Visit
`, false},
		{"a function of a cycle that main calls", `
func main() { sub.Set(); sub.Visit() }
`, true},
		{"a library calls a recursive method of a field", `
type part struct{}
func (p part) String() string { if global.get() > 0 { return p.String() }; return "" }
type row struct{ Part *part }
func main() { go global.set(); fmt.Println(row{}) }
`, false},
		{"a library also calls a method of an element", `
type part struct{}
func (p part) String() string { global.get(); return "" }
func main() { global.set(); _ = part{}.String(); go func() { fmt.Println([]part{{}}) }() }
`, false},
		{"a library cannot call a method of a field that is not exported", `
type part struct{}
func (p part) String() string { global.get(); return "" }
type row struct{ part *part }
func main() { global.set(); _ = part{}.String(); go func() { fmt.Println(row{}) }() }
`, true},
		{"one goroutine of a group", `
func main() { var wg sync.WaitGroup; wg.Go(func() { run() }); wg.Wait() }
func run() { global.set(); global.get() }
`, true},
		{"goroutines of a group", `
func main() { var wg sync.WaitGroup; for range 2 { wg.Go(func() { run() }) }; wg.Wait() }
func run() { global.set(); global.get() }
`, false},
		{"a timer", `
func main() { time.AfterFunc(1, func() { run() }).Reset(1) }
func run() { global.set(); global.get() }
`, false},
		{"an init function calls a function value that starts a goroutine", `
var start = func() { go func() { global.get() }() }
func init() { start() }
func init() { global.set() }
func main() {}
`, false},
		{"an init function calls a method of an interface that starts a goroutine", `
type starter interface{ start() }
type reader struct{}
func (reader) start() { go global.get() }
var first starter = reader{}
func init() { first.start() }
func init() { global.set() }
func main() {}
`, false},
		{"an init function starts a method of an interface", `
type runner interface{ run() }
type reader struct{}
func (reader) run() { global.get() }
var first runner = reader{}
func init() { go first.run() }
func init() { global.set() }
func main() {}
`, false},
		{"an init function starts a function value", `
var read = func() { global.get() }
func init() { go read() }
func init() { global.set() }
func main() {}
`, false},
		{"an init function starts a method value", `
func init() { read := global.get; go read() }
func init() { global.set() }
func main() {}
`, false},
		{"an init function gives a declared function to a library in an interface", `
func finish(*store) { global.get() }
func init() { runtime.SetFinalizer(&store{}, finish); runtime.GC() }
func init() { global.set() }
func main() {}
`, false},
		{"a library calls a method of a part of a value", `
type part struct{}
func (part) String() string { global.get(); return "" }
type whole struct{ P *part }
func init() { go println(fmt.Sprint(whole{})) }
func init() { global.set() }
func main() {}
`, false},
		{"a library calls a method of a type argument", `
type part struct{}
func (part) String() string { return fmt.Sprint(global.get()) }
func init() { go func() { _ = fmt.Sprint(sql.Null[part]{Valid: true}) }() }
func init() { global.set() }
func main() {}
`, false},
		{"a library calls a method of a type argument of a field", `
type part struct{}
func (part) String() string { return fmt.Sprint(global.get()) }
type row struct{ Val sql.Null[part] }
func init() { go func() { _ = fmt.Sprint(row{}) }() }
func init() { global.set() }
func main() {}
`, false},
		{"only main starts a method value", `
func init() { global.set() }
func main() { read := global.get; go read() }
`, true},
		{"an init function gives a function to a library that starts it", `
func init() { ctx, cancel := context.WithCancel(context.Background()); context.AfterFunc(ctx, func() { global.get() }); cancel() }
func init() { global.set() }
func main() {}
`, false},
		{"a function value gets the new object", `
var hook = func(s *store) { go s.get() }
func main() { for range 2 { s := &store{}; hook(s); s.set() } }
`, false},
		{"a function value gets a parameter with a new object", `
var hook = func(s *store) { go s.get() }
func main() { for range 2 { s := &store{}; prepare(s); s.set() } }
func prepare(s *store) { hook(s) }
`, false},
		{"a method of an interface starts a goroutine for the new object", `
type starter interface{ start(s *store) }
type reader struct{}
func (reader) start(s *store) { go s.get() }
func main() { run(reader{}) }
func run(r starter) { s := &store{}; r.start(s); s.set() }
`, false},
		{"recursive functions start a goroutine for the new object", `
func main() { for range 2 { s := &store{}; b(s, 3); s.set() }; s := &store{}; a(s, 3); s.set() }
func a(s *store, n int) { if n > 0 { b(s, n-1); c(s, n-1) } }
func b(s *store, n int) { if n > 0 { a(s, n-1) } }
func c(s *store, n int) { b(s, n); go s.get() }
`, false},
		{"a function that does not return gives the new object away", `
var last chan *store
func main() { go receive(); go receive(); s := &store{}; defer func() { recover(); s.set() }(); give(s) }
func give(s *store) { last <- s; panic("done") }
func receive() { s := <-last; s.get() }
`, false},
		{"a request", `
func main() { http.HandleFunc("/", serve); http.ListenAndServe("", nil) }
func serve(http.ResponseWriter, *http.Request) { global.set(); global.get() }
`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			imports := ""
			for _, pkg := range []string{"context", "database/sql", "fmt", "net/http", "runtime", "sub", "sync", "time"} {
				name := pkg[strings.LastIndex(pkg, "/")+1:]
				if strings.Contains(tc.code, " "+name+".") || strings.Contains(tc.code, "("+name+".") {
					imports += "\nimport \"" + pkg + "\"\n"
				}
			}
			files := map[string]string{
				"main/store.go": store, "main/main.go": "package main\n" + imports + tc.code,
				"sub/sub.go": "package sub\n\nvar n int\n\nfunc Set() { n++ }\nfunc Get() { println(n) }\nfunc Read() { read() }\nfunc read() { println(n) }\nfunc unused() { Read() }\n" +
					"func Walk(i int) { if i > 0 { Walk(i - 1) }; println(n) }\nfunc Visit() { visit() }\nfunc visit() { if n > 0 { Visit() } }\n",
			}
			summaries := []*Summary{analyzeSummary(t, files, "main")}
			change, use := "(*main.store).set", "(*main.store).get"
			if strings.Contains(tc.code, "sub.") {
				summaries = append(summaries, analyzeSummary(t, files, "sub"))
				change, use = "sub.Set", "sub.Get"
				for name, reader := range map[string]string{"sub.Read": "sub.read", "sub.Walk": "sub.Walk", "sub.Visit": "sub.visit"} {
					if strings.Contains(tc.code, name) {
						use = reader
					}
				}
			}
			about := &claim.Claim{
				Use:     claim.Access{Place: claim.Place{Func: use}},
				Changes: []claim.Access{{Place: claim.Place{Func: change}, Write: true}},
			}
			finding := claim.Of(report.Finding{Rule: report.RuleProtectedData, Package: "main", Impact: report.Impact{Confidence: report.ConfidenceLikely}}, about)
			if got := len(Join(summaries).Settle([]claim.Finding{finding})) == 0; got != tc.want {
				t.Errorf("the claim is not possible: %v, want %v", got, tc.want)
			}
			if len(JoinPartial(summaries).Settle([]claim.Finding{finding})) == 0 {
				t.Error("a partial program shows that the claim is not possible")
			}
		})
	}
}
