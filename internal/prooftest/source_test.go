package prooftest

import (
	"strings"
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
	// The conditions about the name are before the two go statements, thus they do not tell the goroutines apart.
	[]pathCase{{name: "srcbefore", rule: report.RuleGoroutineRace, shows: "race", code: `
func demo() { file, _ := os.Executable(); run(file) }

func run(name string) {
	if _, err := os.Stat(name); err != nil { return }
	if _, err := os.ReadFile(name); err != nil { return }
	x := 0
	_ = &x
	go func() { x = 1 }()
	go func() { x = 2 }()
}
`}},
	needsOn("srcsteps", "race", `on := false; for i, n := 0, len(os.Args); i+n < len(os.Environ()); i++ { if os.Getenv("NO_MODE") == "" { on = true; break } }; t.on = on`, ""),
	overList("srcoverlist", "", `items []string`, `h.items`),
	overList("srcovermap", "", `items map[string]bool`, `h.items`),
	overList("srcoverglobal", "", ``, `items`),
	overList("srcoverglobalmap", "", ``, `table`),
	overList("srcoverfilled", "race", `items []string`, `h.items`),
	needsOn("srclistempty", "", `for range t.list { t.on = true }`, ""),
	needsOn("srclistsize", "", `if len(t.list) > 0 { t.on = true }`, ""),
	needsOn("srclistglobal", "", `for range items { t.on = true }`, `var items []string`),
	needsOn("srclistbefore", "race", `if len(t.list) == 0 { t.on = true }`, ""),
	needsOn("srclistdecoded", "race", `json.Unmarshal([]byte("[1]"), &items); for range items { t.on = true }`, `var items []int`),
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
	// An earlier condition gives the value that the later condition reads.
	decided("", "decidedbefore", `ready := false; if n.on { ready = n.fast }`, ``, `!n.on`, `ready`),
	decided(report.RuleGoroutineRace, "decidedbeforetext", `text := ""; if n.on { text = n.name }`, ``, `!n.on`, `text == "a"`),
	decided("", "decidedafter", ``, `ready := false; if n.on { ready = n.fast }`, `!n.on`, `ready`),
	decided(report.RuleGoroutineRace, "decidedaftertext", ``, `text := ""; if n.on { text = n.name }`, `!n.on`, `text == "a"`),
	decided("", "decidedlocal", `on := n.on; ready := false; if on { ready = n.fast }`, ``, `!on`, `ready`),
	decided("", "decidedlocaltext", `on := n.on; text := ""; if on { text = n.name }`, ``, `!on`, `text == "a"`),
	decided("", "decidedlen", `on := n.on; var list []string; if on { list = strings.Fields(n.name) }`, ``, `!on`, `len(list) > 0`),
	decided("", "decidedcall", `on := n.isOn(); ready := false; if on { ready = n.fast }`, ``, `!on`, `ready`),
	decided("", "decidedcallagain", `ready := false; if n.isOn() { ready = n.fast }`, ``, `!n.isOn()`, `ready`),
	decided(report.RuleGoroutineRace, "decidedparam", `ready := false; if n.on { ready = n.fast }; onto := func(ok bool) bool { return !n.on && ok }`, ``, `onto(ready)`, `true`),
	decided(report.RuleGoroutineRace, "decidedcallee", `ready := false; if n.on { ready = n.fast }`, ``, `n.offAnd(ready)`, `true`),
	decided(report.RuleGoroutineRace, "decidedcalleetext", `text := ""; if n.on { text = n.name }`, ``, `n.offAndText(text)`, `true`),
	decided(report.RuleGoroutineRace, "decidedresult", ``, ``, `!n.on`, `n.ready()`),
	decided(report.RuleGoroutineRace, "decidedresulttext", ``, ``, `!n.on`, `n.text() == "a"`),
	decided(report.RuleGoroutineRace, "decidedresultnil", ``, ``, `!n.on`, `n.made() != nil`),
	decided(report.RuleGoroutineRace, "decidedclosure", `ready := false; if n.on { ready = n.fast }; onto := func() bool { return !n.on && ready }`, ``, `onto()`, `true`),
	decided("", "decidedloop", `ready := false; for i := 0; i < 3; i++ { if n.on { ready = n.fast } }`, ``, `!n.on`, `ready`),
	decided(report.RuleGoroutineRace, "decidedlooptext", `text := ""; for i := 0; i < 3; i++ { if n.on { text = n.name } }`, ``, `!n.on`, `text == "a"`),
	decided(report.RuleGoroutineRace, "decidedswitch", `text := ""; switch { case n.on: text = n.name; default: text = "none" }`, ``, `!n.on`, `text == "a"`),
	decided(report.RuleGoroutineRace, "decidedcopy", `text := ""; if n.on { text = n.name }; other := text + "b"`, ``, `!n.on`, `other == "ab"`),
	decided(report.RuleGoroutineRace, "decidednumber", `size := 0; if n.on { size = len(n.name) }`, ``, `!n.on`, `size > 0`),
	decided(report.RuleGoroutineRace, "decidednumberplus", `size := 0; if n.on { size = len(n.name) }; size++`, ``, `!n.on`, `size > 1`),
	decided(report.RuleGoroutineRace, "decidedpointer", `var p *mode; if n.on { p = n }`, ``, `!n.on`, `p != nil`),
	decided(report.RuleGoroutineRace, "decidedpointerfield", `p := &mode{}; if n.on { p = n }`, ``, `!n.on`, `p.fast`),
	decided(report.RuleGoroutineRace, "decidedfield", `var m mode; if n.on { m.fast = n.fast }`, ``, `!n.on`, `m.fast`),
	decided(report.RuleGoroutineRace, "decidedfieldpointer", `m := &mode{}; if n.on { m.fast = n.fast }`, ``, `!n.on`, `m.fast`),
	decided(report.RuleGoroutineRace, "decidedargument", ``, ``, `n.slowAnd(n.fast)`, `true`),
	decided(report.RuleGoroutineRace, "decidedstore", `if n.on { n.set = n.fast }`, ``, `!n.on`, `n.set`),
	decided(report.RuleGoroutineRace, "decidedconstructor", `n = newMode(n.on, n.fast)`, ``, `!n.on`, `n.set`),
	decided(report.RuleGoroutineRace, "decidedobjects", `n = map[bool]*mode{true: {on: true, set: false}, false: {set: n.fast}}[n.on]`, ``, `n.on`, `n.set`),
	decided(report.RuleGoroutineRace, "decidedconstructorfield", `n = copyMode(n)`, ``, `!n.on`, `n.set`),
	decided(report.RuleGoroutineRace, "decidedatomic", `if n.on { n.count.Store(int64(len(n.name))) }`, ``, `!n.on`, `n.count.Load() > 0`),
	decided("", "decidedswap", `ready := false; if n.on { ready = n.fast }`, ``, `ready`, `!n.on`),
	// Two goroutines need opposite values of one field: one directly, and the other one through a variable.
	twoSides("", "decidedgoroutine", `if size > 0 { x = 1 }`, `!n.on`),
	twoSides(report.RuleGoroutineRace, "decidedgoroutinestart", `if !n.on { x = 1 }`, `size > 0`),
	// The two goroutines need different values of one variable, which gotcha cannot always compare.
	together("togethercall", "", `isRead(name)`, `isWrite(name)`),
	together("togethercallnot", "", `isRead(name)`, `!isRead(name)`),
	together("togetherlen", "", `len(list) == 0`, `len(list) > 0`),
	together("togetherlenrange", "", `len(list) == 0`, `any(list)`),
	together("togetherprefix", "", `strings.HasPrefix(name, "a")`, `strings.HasPrefix(name, "b")`),
	// These two agree.
	together("togethersame", "race", `isLong(name)`, `isLong(name)`),
	together("togetherloops", "race", `any(list)`, `any(list)`),
	// The two conditions agree, so the race occurs.
	agreed("agreedbefore", `size := 0; if n.on { size = len(n.name) }`, `n.on`, `size > 0`),
	agreed("agreedcallee", `ready := false; if n.on { ready = n.fast }`, `n.onAnd(ready)`, `true`),
	agreed("agreedstore", `if n.on { n.set = n.fast }`, `n.on`, `n.set`),
	agreed("agreedconstructor", `n = newMode(n.on, n.fast)`, `n.on`, `n.set`),
	agreed("agreednot", `isLong := !(len(n.name) < len(os.Args))`, `n.on`, `isLong`),
	agreed("agreedother", `size := 0; if n.on { size = len(n.name) }`, `n.fast`, `size > 0`),
	needsOn("srctaken", "race", `ready = true; t.on = take()`, `func take() bool { old := ready; ready = false; return old }
var ready bool`),
	// The code sets the field in a function that it calls through a value.
	needsOn("srcmethodvalue", "race", `turn := t.turn; turn()`, `func (t *task) turn() { t.on = true }`),
	needsOn("srcmethodfield", "race", `h := hooks{t.turn}; h.run()`, `func (t *task) turn() { t.on = true }
type hooks struct{ run func() }`),
	needsOn("srcmethodparam", "race", `call(t.turn)`, `func (t *task) turn() { t.on = true }
func call(f func()) { f() }`),
	needsOn("srcmethodslice", "race", `for _, turn := range []func(){t.turn} { turn() }`, `func (t *task) turn() { t.on = true }`),
	needsOn("srccallback", "race", `call(func() { t.on = true })`, `func call(f func()) { f() }`),
	needsOn("srcinterface", "race", `var s turner = t; s.turn()`, `func (t *task) turn() { t.on = true }
type turner interface{ turn() }`),
	needsOn("srcinterfaceresult", "race", `var s asker = answer{}; t.on = s.ask()`, `type asker interface{ ask() bool }
type answer struct{}
func (answer) ask() bool { return true }`),
	needsOn("srcinterfaceoff", "", `var s asker = answer{}; t.on = s.ask()`, `type asker interface{ ask() bool }
type answer struct{}
func (answer) ask() bool { return false }`),
	needsOn("srcfuncresult", "race", `t.on = askWith(func() bool { return true })`, `func askWith(f func() bool) bool { return f() }`),
	needsOn("srcfuncresultoff", "", `t.on = askWith(func() bool { return false }); if !t.on { askWith(func() bool { return true }) }`, `func askWith(f func() bool) bool { return f() }`),
	needsOn("srcstructcopy", "race", `*t = made()`, `func made() task { return task{on: true, names: map[string]bool{"a": true}} }`),
	// A program can change all the fields of a struct together.
	needsOn("srcwhole", "race", `set(t)`, `func set(t *task) { *t = other[0] }
var other = []task{{on: true}}`),
	needsOn("srcwholeparam", "race", `t.settings.reset(settings{On: true}); t.on = t.settings.On`, `func (s *settings) reset(to settings) { *s = to }`),
)

// overList returns a case with a race in each iteration over list, a field of the type holder or a package variable. The code sets the list only
// if the case shows a race.
func overList(name, shows, field, list string) []pathCase {
	rule, fill := "", ""
	if shows != "" {
		rule, fill = report.RuleGoroutineRace, `h.items = append(h.items, "a")`
	}
	return []pathCase{{name: name, rule: rule, shows: shows, code: `
func demo() {
	h := &holder{}
	` + fill + `
	h.run()
	fmt.Println(len(items), len(table))
}

var items []string
var table map[string]bool

type holder struct { ` + field + ` }

func (h *holder) run() {
	for range ` + list + ` {
		x := 0
		go func() { x = 1 }()
		x = 2
		_ = &x
	}
}
`}}
}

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

// together returns a case with two goroutines that write x. Each one needs its condition. any(list) stands for a loop over list. If shows is
// "", no run fulfills both conditions.
func together(name, shows, first, second string) []pathCase {
	write := func(cond, value string) string {
		if cond == "any(list)" {
			return `for range list { x = ` + value + ` }`
		}
		return `if ` + cond + ` { x = ` + value + ` }`
	}
	return []pathCase{{name: name, rule: report.RuleGoroutineRace, shows: shows, code: `
func demo() {
	run(os.Getenv("PATH"), strings.Split(os.Getenv("PATH"), ":"))
}

func isRead(name string) bool  { return name == "read" }
func isWrite(name string) bool { return name == "write" }
func isLong(name string) bool  { return len(name) > 1 }

func run(name string, list []string) {
	x := 0
	size := len(name)
	var all sync.WaitGroup
	all.Add(2)
	go func() {
		defer all.Done()
		` + write(first, "1") + `
	}()
	go func() {
		defer all.Done()
		` + write(second, "2") + `
	}()
	all.Wait()
	_, _ = &x, size
}
`}}
}

// twoSides returns a case without a race: size is not 0 only if n.on. The goroutine runs write, and the code that reads x needs reads.
func twoSides(rule, name, write, reads string) []pathCase {
	c := decided(rule, name, `size := 0; if n.on { size = len(n.name) }`, "", reads, "true")[0]
	c.code = strings.Replace(c.code, "\t\tx = 1\n", "\t\t"+write+"\n", 1)
	return []pathCase{c}
}

// agreed returns a case with a race; see decided.
func agreed(name, before, first, second string) []pathCase {
	c := decided(report.RuleGoroutineRace, name, before, "", first, second)[0]
	c.shows = "race"
	c.code = strings.ReplaceAll(c.code, `os.Getenv("NO_MODE")`, `os.Getenv("PATH")`)
	return []pathCase{c}
}

// decided returns a case without a race: before and after give a variable a value only if n.on, and the code that reads x needs the
// conditions first and second, one of which is !n.on.
func decided(rule, name, before, after, first, second string) []pathCase {
	return []pathCase{{name: name, rule: rule, code: `
func demo() {
	name := os.Getenv("NO_MODE")
	run(&mode{on: name != "", fast: name != "b", name: name})
}

type mode struct {
	on, fast, set bool
	name          string
	count         atomic.Int64
}

func (n *mode) onAnd(ok bool) bool { return n.on && ok }

func (n *mode) isOn() bool { return n.on }

func (n *mode) offAnd(ok bool) bool { return !n.on && ok }

func (n *mode) offAndText(text string) bool { return !n.on && text == "a" }

func (n *mode) slowAnd(ok bool) bool { return !n.fast && ok }

func newMode(on, fast bool) *mode {
	n := &mode{on: on, fast: fast}
	if on {
		n.set = fast
	}
	return n
}

func copyMode(from *mode) *mode {
	n := &mode{on: from.on, fast: from.fast}
	if n.on {
		n.set = n.fast
	}
	return n
}

func (n *mode) ready() bool { return n.on && n.fast }

func (n *mode) text() string {
	if n.on {
		return n.name
	}
	return ""
}

func (n *mode) made() *mode {
	if n.on {
		return n
	}
	return nil
}

func run(n *mode) {
	x := 0
	done := make(chan bool)
	` + before + `
	go func() {
		x = 1
		done <- true
	}()
	` + after + `
	if ` + first + ` {
		if ` + second + ` { fmt.Println(x) }
	}
	<-done
	_ = strings.Fields
}
`}}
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
