package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// neverRunsCases have a defect in the body of a loop or of an if statement, or in a function that such code calls. For each form there is a
// case in which no run gets to the body: the loop has no iteration, or the condition is always false.
var neverRunsCases = []pathCase{
	{name: "loopflagnone", rule: report.RuleResourceLeak, code: `
func demo() { open(appendIf(nil, ".", false)) }

func appendIf(names []string, name string, flag bool) []string {
	if flag {
		names = append(names, name)
	}
	return names
}

func open(names []string) {
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "loopflag", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { open(appendIf(nil, ".", true)) }

func appendIf(names []string, name string, flag bool) []string {
	if flag {
		names = append(names, name)
	}
	return names
}

func open(names []string) {
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "loopflagliteralnone", rule: report.RuleResourceLeak, code: `
func demo() { open(namesOf(".", false)) }

func namesOf(name string, all bool) []string {
	var names []string
	if all {
		names = append(names, name)
	}
	return names
}

func open(names []string) {
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "loopflagliteral", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { open(namesOf(".", true)) }

func namesOf(name string, all bool) []string {
	var names []string
	if all {
		names = append(names, name)
	}
	return names
}

func open(names []string) {
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "loopfilternone", rule: report.RuleResourceLeak, code: `
func demo() { Run([]string{".", ""}) }

func Run(names []string) { open(filter(names)) }

func filter(names []string) []string {
	var out []string
	for _, name := range names {
		if len(name) < 0 {
			out = append(out, name)
		}
	}
	return out
}

func open(names []string) {
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "loopfilter", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { Run([]string{".", ""}) }

func Run(names []string) { open(filter(names)) }

func filter(names []string) []string {
	var out []string
	for _, name := range names {
		if len(name) > 0 {
			out = append(out, name)
		}
	}
	return out
}

func open(names []string) {
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "loopfilterlocalnone", code: `
func demo() { Run([]string{".", ""}) }

func Run(names []string) {
	var out []string
	for _, name := range names {
		if len(name) < 0 {
			out = append(out, name)
		}
	}
	for _, name := range out {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "loopfilterlocal", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { Run([]string{".", ""}) }

func Run(names []string) {
	var out []string
	for _, name := range names {
		if len(name) > 0 {
			out = append(out, name)
		}
	}
	for _, name := range out {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "loopconstnone", rule: report.RuleResourceLeak, code: `
const enabled = false

func demo() { Run(".") }

func Run(name string) { open(namesOf(name)) }

func namesOf(name string) []string {
	var out []string
	if enabled && name != "" {
		out = append(out, name)
	}
	return out
}

func open(names []string) {
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "loopconst", rule: report.RuleResourceLeak, shows: "file", code: `
const enabled = true

func demo() { Run(".") }

func Run(name string) { open(namesOf(name)) }

func namesOf(name string) []string {
	var out []string
	if enabled && name != "" {
		out = append(out, name)
	}
	return out
}

func open(names []string) {
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "looptwocallersnone", rule: report.RuleResourceLeak, code: `
func demo() { first("."); second(".") }

func first(name string)  { open(namesOf(name)) }
func second(name string) { open(namesOf(name + "x")) }

func namesOf(name string) []string {
	var out []string
	if name == "" {
		println("no name")
	}
	return out
}

func open(names []string) {
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "looptwocallers", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { first("."); second(".") }

func first(name string)  { open(namesOf(name)) }
func second(name string) { open(namesOf(name + "x")) }

func namesOf(name string) []string {
	var out []string
	if name != "" {
		out = append(out, name)
	}
	return out
}

func open(names []string) {
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "loopclosurenone", rule: report.RuleResourceLeak, code: `
func demo() { open(namesOf(".")) }

func namesOf(name string) []string {
	find := func() []string {
		println(name)
		return nil
	}
	return find()
}

func open(names []string) {
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "loopclosure", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { open(namesOf(".")) }

func namesOf(name string) []string {
	find := func() []string { return []string{name} }
	return find()
}

func open(names []string) {
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "loopgenericnone", rule: report.RuleResourceLeak, code: `
func demo() { open(listOf(".")) }

func listOf[T any](v T) []T { return nil }

func open(names []string) {
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "loopgeneric", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { open(listOf(".")) }

func listOf[T any](v T) []T { return []T{v} }

func open(names []string) {
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "looprecursivenone", rule: report.RuleResourceLeak, code: `
func demo() { open(namesOf(".", 2)) }

func namesOf(name string, n int) []string {
	if n == 0 {
		return nil
	}
	return namesOf(name, n-1)
}

func open(names []string) {
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "looprecursive", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { open(namesOf(".", 2)) }

func namesOf(name string, n int) []string {
	if n == 0 {
		return []string{name}
	}
	return namesOf(name, n-1)
}

func open(names []string) {
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "loopexported", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { Run([]string{"."}) }

func Run(names []string) {
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "loopenv", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() {
	os.Setenv("LOOP_NAMES", ".")
	Run()
}

func Run() { open(strings.Fields(os.Getenv("LOOP_NAMES"))) }

func open(names []string) {
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "loopcount", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { Run(2) }

func Run(n int) {
	for i := 0; i < n; i++ {
		f, err := os.Open(".")
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "loopcountnone", rule: report.RuleResourceLeak, code: `
func demo() { open(0) }

func open(n int) {
	for i := 0; i < n; i++ {
		f, err := os.Open(".")
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "loopmapnone", rule: report.RuleResourceLeak, code: `
func demo() { open(namesOf(".")) }

func namesOf(name string) map[string]bool { return map[string]bool{} }

func open(names map[string]bool) {
	for name := range names {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "neverflagnone", rule: report.RuleResourceLeak, code: `
func demo() { open(".", false) }

func open(name string, all bool) {
	if !all {
		return
	}
	f, err := os.Open(name)
	if err != nil {
		return
	}
	f.Stat()
}
`},
	{name: "neverflag", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { open(".", true) }

func open(name string, all bool) {
	if !all {
		return
	}
	f, err := os.Open(name)
	if err != nil {
		return
	}
	f.Stat()
}
`},
	{name: "nevercallnone", rule: report.RuleResourceLeak, code: `
func demo() { run(".", false) }

func run(name string, all bool) {
	if all {
		open(name)
	}
}

func open(name string) {
	f, err := os.Open(name)
	if err != nil {
		return
	}
	f.Stat()
}
`},
	{name: "nevercall", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { run(".", true) }

func run(name string, all bool) {
	if all {
		open(name)
	}
}

func open(name string) {
	f, err := os.Open(name)
	if err != nil {
		return
	}
	f.Stat()
}
`},
	{name: "nevercallloopnone", rule: report.RuleResourceLeak, code: `
func demo() { each(nil) }

func each(names []string) {
	for _, name := range names {
		open(name)
	}
}

func open(name string) {
	f, err := os.Open(name)
	if err != nil {
		return
	}
	f.Stat()
}
`},
	{name: "nevercallloop", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { each([]string{"."}) }

func each(names []string) {
	for _, name := range names {
		open(name)
	}
}

func open(name string) {
	f, err := os.Open(name)
	if err != nil {
		return
	}
	f.Stat()
}
`},
	{name: "neverformatnone", rule: report.RuleResourceLeak, code: `
func demo() { Run("5") }

func Run(name string) {
	if _, err := strconv.Atoi(fmt.Sprintf("x%s", name)); err != nil {
		return
	}
	name = "."
	f, err := os.Open(name)
	if err != nil {
		return
	}
	f.Stat()
}
`},
	{name: "neverformat", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { Run("5") }

func Run(name string) {
	if _, err := strconv.Atoi(fmt.Sprintf("1%s", name)); err != nil {
		return
	}
	name = "."
	f, err := os.Open(name)
	if err != nil {
		return
	}
	f.Stat()
}
`},
	{name: "neverusenone", rule: report.RuleUseAfterError, code: `
func demo() { Run("5") }

func Run(name string) {
	if _, err := strconv.Atoi("x" + name); err == nil {
		info, err := os.Stat("missing" + name)
		if err != nil {
			println(err.Error())
		}
		println(info.Size())
	}
}
`},
	{name: "neveruse", rule: report.RuleUseAfterError, shows: "panic", code: `
func demo() { Run("5") }

func Run(name string) {
	if _, err := strconv.Atoi(name); err == nil {
		info, err := os.Stat("missing" + name)
		if err != nil {
			println(err.Error())
		}
		println(info.Size())
	}
}
`},
	{name: "neveruseflagnone", rule: report.RuleUseAfterError, code: `
func demo() { run("5", false) }

func run(name string, all bool) {
	if all {
		info, err := os.Stat("missing" + name)
		if err != nil {
			println(err.Error())
		}
		println(info.Size())
	}
}
`},
	{name: "neveruseflag", rule: report.RuleUseAfterError, shows: "panic", code: `
func demo() { run("5", true) }

func run(name string, all bool) {
	if all {
		info, err := os.Stat("missing" + name)
		if err != nil {
			println(err.Error())
		}
		println(info.Size())
	}
}
`},
	{name: "neveruseloopnone", rule: report.RuleUseAfterError, code: `
func demo() { run(nil) }

func run(names []string) {
	for _, name := range names {
		info, err := os.Stat("missing" + name)
		if err != nil {
			println(err.Error())
		}
		println(info.Size())
	}
}
`},
	{name: "neveruseloop", rule: report.RuleUseAfterError, shows: "panic", code: `
func demo() { run([]string{"5"}) }

func run(names []string) {
	for _, name := range names {
		info, err := os.Stat("missing" + name)
		if err != nil {
			println(err.Error())
		}
		println(info.Size())
	}
}
`},
	// A deferred function changes the list after the return statement.
	{name: "neverdefernone", rule: report.RuleResourceLeak, code: `
func demo() { Run("."); Run("") }

func Run(name string) {
	names, err := namesOf(name)
	if err != nil {
		return
	}
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}

func namesOf(name string) (names []string, err error) {
	defer func() {
		if err == nil {
			names = nil
		}
	}()
	if name != "" {
		return []string{name}, nil
	}
	return []string{"x"}, os.ErrInvalid
}
`},
	{name: "neverdefer", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { Run("."); Run("") }

func Run(name string) {
	names, err := namesOf(name)
	if err != nil {
		return
	}
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}

func namesOf(name string) (names []string, err error) {
	defer func() {
		if err == nil {
			println(len(names))
		}
	}()
	if name != "" {
		return []string{name}, nil
	}
	return []string{"x"}, os.ErrInvalid
}
`},
	{name: "neverdeferpanic", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { Run("."); Run("") }

func Run(name string) {
	names, err := namesOf(name)
	if err != nil {
		return
	}
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}

func namesOf(name string) (names []string, err error) {
	defer func() {
		if r := recover(); r != nil {
			names, err = nil, os.ErrInvalid
		}
	}()
	if name != "" {
		return []string{name}, nil
	}
	return []string{"x"}, os.ErrInvalid
}
`},
	// The caller and the function examine the same text. gotcha does not know what one condition tells about the other one, and this is no
	// reason against a proof.
	{name: "neverexaminedagain", rule: report.RuleUseAfterError, shows: "panic", code: `
func demo() { Serve("/api/logout") }

func Serve(path string) {
	if path == "/api/logout" {
		forward(path)
	}
}

func forward(path string) {
	name := strings.TrimPrefix(path, "/api")
	if name == path {
		return
	}
	info, err := os.Stat("missing" + name)
	if err != nil {
		println(err.Error())
	}
	println(info.Size())
}
`},
	{name: "neverexaminedagainnone", rule: report.RuleUseAfterError, code: `
func demo() { Serve("/api/logout") }

func Serve(path string) {
	if path == "/api/logout" {
		forward(path)
	}
}

func forward(path string) {
	name := strings.TrimPrefix(path, "/api")
	if path != "/api/other" {
		return
	}
	info, err := os.Stat("missing" + name)
	if err != nil {
		println(err.Error())
	}
	println(info.Size())
}
`},
	{name: "neverrangenone", rule: report.RuleUseAfterError, code: `
func demo() { Top(7); Top(20) }

func Top(size int) {
	if size <= 10 {
		return
	}
	middle(size)
}

func middle(size int) { inner(size) }

func inner(size int) {
	if size < 5 {
		info, err := os.Stat("missing")
		if err != nil {
			println(err.Error())
		}
		println(info.Size())
	}
}
`},
	{name: "neverrange", rule: report.RuleUseAfterError, shows: "panic", code: `
func demo() { Top(7); Top(20) }

func Top(size int) {
	if size <= 10 {
		return
	}
	middle(size)
}

func middle(size int) { inner(size) }

func inner(size int) {
	if size < 50 {
		info, err := os.Stat("missing")
		if err != nil {
			println(err.Error())
		}
		println(info.Size())
	}
}
`},
	{name: "neveroncenone", rule: report.RuleSelfDeadlock, code: `
type cache struct {
	once  sync.Once
	reset bool
	n     int
}

func demo() { (&cache{}).open() }

func (c *cache) open() {
	if c.reset {
		c.once.Do(c.fill)
	}
}

func (c *cache) fill() { c.once.Do(func() { c.n++ }) }
`},
	{name: "neveronce", rule: report.RuleSelfDeadlock, shows: "deadlock", code: `
type cache struct {
	once  sync.Once
	reset bool
	n     int
}

func demo() { (&cache{reset: true}).open() }

func (c *cache) open() {
	if c.reset {
		c.once.Do(c.fill)
	}
}

func (c *cache) fill() { c.once.Do(func() { c.n++ }) }
`},
	{name: "neveroncelocalnone", rule: report.RuleSelfDeadlock, code: `
func demo() { fill(false) }

func fill(again bool) {
	if again {
		var once sync.Once
		once.Do(func() {
			once.Do(func() { println("filled") })
		})
	}
}
`},
	{name: "neveroncelocal", rule: report.RuleSelfDeadlock, shows: "deadlock", code: `
func demo() { fill(true) }

func fill(again bool) {
	if again {
		var once sync.Once
		once.Do(func() {
			once.Do(func() { println("filled") })
		})
	}
}
`},
	{name: "nevercondnone", rule: report.RuleCondWaitUnlocked, code: `
type queue struct {
	mu    sync.Mutex
	ready *sync.Cond
	block bool
}

func demo() {
	q := &queue{}
	q.ready = sync.NewCond(&q.mu)
	q.next()
}

func (q *queue) next() {
	if q.block {
		q.ready.Wait()
	}
}
`},
	{name: "nevercond", rule: report.RuleCondWaitUnlocked, shows: "panic", code: `
type queue struct {
	mu    sync.Mutex
	ready *sync.Cond
	block bool
}

func demo() {
	q := &queue{block: true}
	q.ready = sync.NewCond(&q.mu)
	q.next()
}

func (q *queue) next() {
	if q.block {
		q.ready.Wait()
	}
}
`},
	{name: "neverdeferaddressnone", rule: report.RuleResourceLeak, code: `
func demo() { Run("."); Run("") }

func Run(name string) {
	names, err := namesOf(name)
	if err != nil {
		return
	}
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}

type clearer struct{ names *[]string }

func (c clearer) run() { *c.names = nil }

func namesOf(name string) (names []string, err error) {
	c := clearer{&names}
	defer c.run()
	if name != "" {
		return []string{name}, nil
	}
	return []string{"x"}, os.ErrInvalid
}
`},
	// The address goes to other code, but the only deferred call does not change the result.
	{name: "neverdeferaddress", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { Run("."); Run("") }

func Run(name string) {
	names, err := namesOf(name)
	if err != nil {
		return
	}
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}

var mu sync.Mutex

func add(names *[]string, name string) { *names = append(*names, name) }

func namesOf(name string) (names []string, err error) {
	mu.Lock()
	defer mu.Unlock()
	add(&names, name)
	if name != "" {
		return []string{name}, nil
	}
	return names, os.ErrInvalid
}
`},
}

// TestCodeRuns is TestPathsOccur for neverRunsCases.
func TestCodeRuns(t *testing.T) {
	t.Parallel()
	checkPaths(t, neverRunsCases)
}
