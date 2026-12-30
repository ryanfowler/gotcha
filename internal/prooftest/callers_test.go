package prooftest

import (
	"slices"
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// callerCases have a condition that a different part of the program decides: the callers of a function, the original of a copied struct, or
// the code that removes the elements of a list. For each form with a defect, there are similar programs without one.
var callerCases = []pathCase{
	{name: "callerone", rule: report.RuleResourceLeak, code: `
func demo() {
	Run(New(true, 1))
	Run(New(false, 1))
}

type cfg struct {
	enabled bool
	mode    int
	items   []string
}

func New(on bool, n int, items ...string) *cfg { return &cfg{on, n, items} }
func openIfOn(c *cfg) {
	f, err := os.Open(".")
	if err != nil {
		return
	}
	if !c.enabled {
		return
	}
	f.Close()
}
func Run(c *cfg) {
	if !c.enabled {
		return
	}
	openIfOn(c)
}
`},
	{name: "callertwo", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() {
	Run(New(true, 1))
	Run(New(false, 1))
	Run2(New(false, 1))
}

type cfg struct {
	enabled bool
	mode    int
	items   []string
}

func New(on bool, n int, items ...string) *cfg { return &cfg{on, n, items} }
func openIfOn(c *cfg) {
	f, err := os.Open(".")
	if err != nil {
		return
	}
	if !c.enabled {
		return
	}
	f.Close()
}
func Run(c *cfg) {
	if !c.enabled {
		return
	}
	openIfOn(c)
}
func Run2(c *cfg) { openIfOn(c) }
`},
	{name: "callerlevels", rule: report.RuleResourceLeak, code: `
func demo() {
	Run(New(true, 1))
	Run(New(false, 1))
}

type cfg struct {
	enabled bool
	mode    int
	items   []string
}

func New(on bool, n int, items ...string) *cfg { return &cfg{on, n, items} }
func openIfOn(c *cfg) {
	f, err := os.Open(".")
	if err != nil {
		return
	}
	if !c.enabled {
		return
	}
	f.Close()
}
func middle(c *cfg) { openIfOn(c) }
func Run(c *cfg) {
	if !c.enabled {
		return
	}
	middle(c)
}
`},
	{name: "callerexported", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() {
	Run(New(true, 1))
	Run(New(false, 1))
	OpenIfOn(New(false, 1))
}

type cfg struct {
	enabled bool
	mode    int
	items   []string
}

func New(on bool, n int, items ...string) *cfg { return &cfg{on, n, items} }
func OpenIfOn(c *cfg) {
	f, err := os.Open(".")
	if err != nil {
		return
	}
	if !c.enabled {
		return
	}
	f.Close()
}
func Run(c *cfg) {
	if !c.enabled {
		return
	}
	OpenIfOn(c)
}
`},
	{name: "callervalue", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() {
	Run(New(true, 1))
	Run(New(false, 1))
	Hook(New(false, 1))
}

type cfg struct {
	enabled bool
	mode    int
	items   []string
}

func New(on bool, n int, items ...string) *cfg { return &cfg{on, n, items} }
func openIfOn(c *cfg) {
	f, err := os.Open(".")
	if err != nil {
		return
	}
	if !c.enabled {
		return
	}
	f.Close()
}

var Hook = openIfOn

func Run(c *cfg) {
	if !c.enabled {
		return
	}
	openIfOn(c)
}
`},
	{name: "callermethod", rule: report.RuleResourceLeak, code: `
func demo() {
	Run(New(true, 1))
	Run(New(false, 1))
}

type cfg struct {
	enabled bool
	mode    int
	items   []string
}

func New(on bool, n int, items ...string) *cfg { return &cfg{on, n, items} }
func (c *cfg) openIfOn() {
	f, err := os.Open(".")
	if err != nil {
		return
	}
	if !c.enabled {
		return
	}
	f.Close()
}
func Run(c *cfg) {
	if !c.enabled {
		return
	}
	c.openIfOn()
}
`},
	{name: "callerinterface", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() {
	Run(New(true, 1))
	Run(New(false, 1))
	All(New(false, 1))
}

type cfg struct {
	enabled bool
	mode    int
	items   []string
}

func New(on bool, n int, items ...string) *cfg { return &cfg{on, n, items} }
func (c *cfg) openIfOn() {
	f, err := os.Open(".")
	if err != nil {
		return
	}
	if !c.enabled {
		return
	}
	f.Close()
}
func Run(c *cfg) {
	if !c.enabled {
		return
	}
	c.openIfOn()
}

type Opener interface{ openIfOn() }

func All(o Opener) { o.openIfOn() }
`},
	{name: "callerparameter", rule: report.RuleResourceLeak, code: `
func demo() {
	Run(true)
	Run(false)
}
func openIfOn(on bool) {
	f, err := os.Open(".")
	if err != nil {
		return
	}
	if !on {
		return
	}
	f.Close()
}
func Run(on bool) {
	if !on {
		return
	}
	openIfOn(on)
}
`},
	{name: "callerunused", rule: report.RuleResourceLeak, code: `
func demo() {
	Run(New(true, 1))
	Run(New(false, 1))
}

type cfg struct {
	enabled bool
	mode    int
	items   []string
}

func New(on bool, n int, items ...string) *cfg { return &cfg{on, n, items} }
func openIfOn(c *cfg) {
	f, err := os.Open(".")
	if err != nil {
		return
	}
	if !c.enabled {
		return
	}
	f.Close()
}
func Run(c *cfg) {
	if !c.enabled {
		return
	}
	openIfOn(c)
}
func unused(c *cfg) { openIfOn(c) }
`},
	{name: "callerother", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() {
	Run(New(true, 1))
	Run(New(false, 1))
}

type cfg struct {
	enabled bool
	mode    int
	items   []string
}

func New(on bool, n int, items ...string) *cfg { return &cfg{on, n, items} }
func openIfOn(c *cfg) {
	f, err := os.Open(".")
	if err != nil {
		return
	}
	if !c.enabled {
		return
	}
	f.Close()
}
func Run(c *cfg) {
	if c.mode == 2 {
		return
	}
	openIfOn(c)
}
`},
	{name: "callersets", rule: report.RuleResourceLeak, code: `
func demo() {
	Run(New(true, 1))
	Run(New(false, 1))
}

type cfg struct {
	enabled bool
	mode    int
	items   []string
}

func New(on bool, n int, items ...string) *cfg { return &cfg{on, n, items} }
func openIfOn(c *cfg) {
	f, err := os.Open(".")
	if err != nil {
		return
	}
	if !c.enabled {
		return
	}
	f.Close()
}
func Run(c *cfg) {
	c.enabled = true
	openIfOn(c)
}
`},
	{name: "callerhelper", rule: report.RuleResourceLeak, code: `
func demo() {
	Run(New(true, 1))
	Run(New(false, 1))
}

type cfg struct {
	enabled bool
	mode    int
	items   []string
}

func New(on bool, n int, items ...string) *cfg { return &cfg{on, n, items} }
func openIfOn(c *cfg) {
	f, err := os.Open(".")
	if err != nil {
		return
	}
	if off(c) {
		return
	}
	f.Close()
}
func off(c *cfg) bool { return !c.enabled }
func Run(c *cfg) {
	if off(c) {
		return
	}
	openIfOn(c)
}
`},
	// What the caller knows about a name does not tell if the file exists.
	{name: "calleropens", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { Run(".") }

func poll(name string) {
	if _, err := os.Stat(name); err != nil {
		return
	}
	f, err := os.Open(".")
	if err != nil {
		return
	}
	if _, err := io.ReadAll(f); err != nil {
		return
	}
	f.Close()
}

func Run(name string) {
	if name == "" {
		return
	}
	for range 2 {
		poll(name)
	}
}
`},
	{name: "calleropensnever", rule: report.RuleResourceLeak, code: `
func demo() { Run("") }

func poll(name string) {
	if _, err := os.Stat(name); err != nil {
		return
	}
	f, err := os.Open(".")
	if err != nil {
		return
	}
	if _, err := io.ReadAll(f); err != nil {
		return
	}
	f.Close()
}

func Run(name string) {
	if name != "" {
		return
	}
	for range 2 {
		poll(name)
	}
}
`},
	{name: "callersplits", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { Run("., ,") }

func Run(all string) {
	for _, name := range strings.Split(all, ",") {
		name = strings.TrimSpace(name)
		if len(name) > 0 {
			read(name)
		}
	}
}

func read(name string) {
	f, err := os.Open(".")
	if err != nil {
		return
	}
	if _, err := os.Stat(name); err != nil {
		f.Close()
		return
	}
	f.Stat()
}
`},
	{name: "callersplitsempty", rule: report.RuleResourceLeak, code: `
func demo() { Run("., ,") }

func Run(all string) {
	for _, name := range strings.Split(all, ",") {
		name = strings.TrimSpace(name)
		if len(name) == 0 {
			read(name)
		}
	}
}

func read(name string) {
	f, err := os.Open(".")
	if err != nil {
		return
	}
	if _, err := os.Stat(name); err != nil {
		f.Close()
		return
	}
	f.Stat()
}
`},
	{name: "callerexamines", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { Run(".") }

func hash(name string) {
	f, err := os.Open(name)
	if err != nil {
		return
	}
	if _, err := io.Copy(io.Discard, f); err != nil {
		return
	}
	f.Close()
}

func Run(name string) {
	_, err := os.Stat(name)
	if err != nil && !os.IsNotExist(err) {
		return
	}
	if err == nil {
		hash(name)
	}
}
`},
	{name: "callerexaminesnumber", rule: report.RuleResourceLeak, code: `
func demo() { Run("."); Run("1") }

func read(name string) {
	f, err := os.Open(".")
	if err != nil {
		return
	}
	if _, err := strconv.Atoi(name); err != nil {
		return
	}
	f.Close()
}

func Run(name string) {
	if _, err := strconv.Atoi(name); err != nil {
		return
	}
	read(name)
}
`},
	{name: "copytwo", code: `
func demo() {
	Run(*New(true, 1))
	Run(*New(true, 2))
}

type cfg struct {
	enabled bool
	mode    int
	items   []string
}

func New(on bool, n int, items ...string) *cfg { return &cfg{on, n, items} }
func Run(c cfg) {
	a, b := c, c
	if a.mode != 1 {
		return
	}
	f, err := os.Open(".")
	if err != nil {
		return
	}
	if b.mode == 2 {
		return
	}
	f.Close()
}
`},
	{name: "copyofcopy", code: `
func demo() {
	Run(*New(true, 1))
	Run(*New(true, 2))
}

type cfg struct {
	enabled bool
	mode    int
	items   []string
}

func New(on bool, n int, items ...string) *cfg { return &cfg{on, n, items} }
func Run(c cfg) {
	a := c
	b := a
	if a.mode != 1 {
		return
	}
	f, err := os.Open(".")
	if err != nil {
		return
	}
	if b.mode == 2 {
		return
	}
	f.Close()
}
`},
	{name: "copyinstruct", code: `
func demo() {
	Run(*New(true, 1))
	Run(*New(true, 2))
}

type cfg struct {
	enabled bool
	mode    int
	items   []string
}

func New(on bool, n int, items ...string) *cfg { return &cfg{on, n, items} }

type outer struct{ c cfg }

func Run(c cfg) {
	o := outer{}
	o.c = c
	a := c
	b := c
	if a.mode != 1 {
		return
	}
	f, err := os.Open(".")
	if err != nil {
		return
	}
	if b.mode == 2 {
		return
	}
	f.Close()
}
`},
	{name: "copyfield", code: `
func demo() {
	Run(*New(true, 1))
	Run(*New(true, 2))
}

type cfg struct {
	enabled bool
	mode    int
	items   []string
}

func New(on bool, n int, items ...string) *cfg { return &cfg{on, n, items} }
func Run(c cfg) {
	b := c
	if c.mode != 1 {
		return
	}
	f, err := os.Open(".")
	if err != nil {
		return
	}
	if b.mode == 2 {
		return
	}
	f.Close()
}
`},
	{name: "copychanged", rule: report.RuleResourceLeak, code: `
func demo() {
	Run(*New(true, 0))
	Run(*New(true, 1))
}

type cfg struct {
	enabled bool
	mode    int
	items   []string
}

func New(on bool, n int, items ...string) *cfg { return &cfg{on, n, items} }
func Run(c cfg) {
	c.mode++
	a := c
	b := c
	if a.mode != 1 {
		return
	}
	f, err := os.Open(".")
	if err != nil {
		return
	}
	if b.mode == 2 {
		return
	}
	f.Close()
}
`},
	{name: "copyliteral", rule: report.RuleResourceLeak, code: `
func demo() {
	Run(*New(true, 1))
	Run(*New(true, 2))
}

type cfg struct {
	enabled bool
	mode    int
	items   []string
}

func New(on bool, n int, items ...string) *cfg { return &cfg{on, n, items} }
func Run(c cfg) {
	a := cfg{mode: c.mode}
	b := c
	if a.mode != 1 {
		return
	}
	f, err := os.Open(".")
	if err != nil {
		return
	}
	if b.mode == 2 {
		return
	}
	f.Close()
}
`},
	{name: "copypointer", rule: report.RuleResourceLeak, code: `
func demo() {
	Run(New(true, 1))
	Run(New(true, 2))
}

type cfg struct {
	enabled bool
	mode    int
	items   []string
}

func New(on bool, n int, items ...string) *cfg { return &cfg{on, n, items} }
func Run(c *cfg) {
	a, b := *c, *c
	if a.mode != 1 {
		return
	}
	f, err := os.Open(".")
	if err != nil {
		return
	}
	if b.mode == 2 {
		return
	}
	f.Close()
}
`},
	{name: "copyseparate", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { Run(*New(true, 1), *New(true, 2)) }

type cfg struct {
	enabled bool
	mode    int
	items   []string
}

func New(on bool, n int, items ...string) *cfg { return &cfg{on, n, items} }
func Run(c, d cfg) {
	a, b := c, d
	if a.mode != 1 {
		return
	}
	f, err := os.Open(".")
	if err != nil {
		return
	}
	if b.mode == 2 {
		return
	}
	f.Close()
}
`},
	{name: "copyother", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { Run(*New(false, 1)) }

type cfg struct {
	enabled bool
	mode    int
	items   []string
}

func New(on bool, n int, items ...string) *cfg { return &cfg{on, n, items} }
func Run(c cfg) {
	a, b := c, c
	if a.mode != 1 {
		return
	}
	f, err := os.Open(".")
	if err != nil {
		return
	}
	if !b.enabled {
		return
	}
	f.Close()
}
`},
	{name: "emptyfield", code: `
func demo() { Run(New(true, 1, ".")) }

type cfg struct {
	enabled bool
	mode    int
	items   []string
}

func New(on bool, n int, items ...string) *cfg { return &cfg{on, n, items} }
func more() []string                           { return []string{"."} }
func (c *cfg) add()                            { c.items = append(c.items, more()...) }
func Run(c *cfg) {
	c.items = c.items[:0]
	for _, name := range c.items {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "emptynil", code: `
func demo() { Run(New(true, 1, ".")) }

type cfg struct {
	enabled bool
	mode    int
	items   []string
}

func New(on bool, n int, items ...string) *cfg { return &cfg{on, n, items} }
func more() []string                           { return []string{"."} }
func (c *cfg) add()                            { c.items = append(c.items, more()...) }
func Run(c *cfg) {
	c.items = nil
	for _, name := range c.items {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "emptyfilled", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { Run(New(true, 1, ".")) }

type cfg struct {
	enabled bool
	mode    int
	items   []string
}

func New(on bool, n int, items ...string) *cfg { return &cfg{on, n, items} }
func more() []string                           { return []string{"."} }
func (c *cfg) add()                            { c.items = append(c.items, more()...) }
func Run(c *cfg) {
	c.items = c.items[:0]
	c.add()
	for _, name := range c.items {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "emptynever", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { Run(New(true, 1, ".")) }

type cfg struct {
	enabled bool
	mode    int
	items   []string
}

func New(on bool, n int, items ...string) *cfg { return &cfg{on, n, items} }
func more() []string                           { return []string{"."} }
func (c *cfg) add()                            { c.items = append(c.items, more()...) }
func Run(c *cfg) {
	_ = c.items
	for _, name := range c.items {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
}

// TestCallersDecide is TestPathsOccur for callerCases.
func TestCallersDecide(t *testing.T) {
	t.Parallel()
	checkPaths(t, slices.Concat(callerCases, excludedCases))
}

// excluded returns a case that opens a file with open, and forgets it. Its caller excludes the box with the name x. The code of open has the
// rest of the program: if it accepts only this box, no run forgets a file.
func excluded(name, shows, open string) pathCase {
	return pathCase{name: name, rule: report.RuleResourceLeak, shows: shows, code: `
var errRefused = errors.New("refused")

type checker interface{ check() error }

type box struct {
	name string
	once sync.Once
	err  error
	hook func() error
	next checker
}

func demo() {
	for _, name := range []string{"x", "y"} {
		b := &box{name: name}
		b.hook, b.next = b.check, b
		Run(b)
	}
}

func Run(b *box) error {
	if b.name == "x" {
		return errRefused
	}
	return use(b)
}

func use(b *box) error {
	f, err := open(b)
	if err != nil {
		return err
	}
	if _, err := f.Stat(); err == nil {
		return errors.New("exists")
	}
	return f.Close()
}

func (b *box) check() error {
	if b.name != "x" {
		return errRefused
	}
	return nil
}

func create(err error) (*os.File, error) {
	if err != nil {
		return nil, err
	}
	return os.Open(".")
}
` + open}
}

// excludedCases have a caller that excludes a value, and a function that possibly needs exactly this value.
var excludedCases = []pathCase{
	excluded("excludeddeep", "", `
func open(b *box) (*os.File, error) { return create(b.first()) }
func (b *box) first() error         { return b.second() }
func (b *box) second() error        { return b.third() }
func (b *box) third() error         { return b.check() }
`),
	excluded("excludedhook", "", `
func open(b *box) (*os.File, error) { return create(b.hook()) }
`),
	excluded("excludedinterface", "", `
func open(b *box) (*os.File, error) { return create(b.next.check()) }
`),
	excluded("excludedmethodvalue", "", `
func open(b *box) (*os.File, error) { return create(run(b.check)) }
func run(f func() error) error      { return f() }
`),
	excluded("excludedliteral", "", `
func open(b *box) (*os.File, error) { return create(run(func() error { return b.check() })) }
func run(f func() error) error      { return f() }
`),
	excluded("excludedonce", "", `
func open(b *box) (*os.File, error) {
	b.once.Do(func() { b.err = b.check() })
	return create(b.err)
}
`),
	excluded("excludedaddress", "", `
func open(b *box) (*os.File, error) {
	if !isX(&b.name) {
		return nil, errRefused
	}
	return os.Open(".")
}
func isX(name *string) bool { return *name == "x" }
`),
	excluded("excludedoptions", "", `
type options struct{ name string }

func open(b *box) (*os.File, error) { return openWith(&options{b.name}) }
func openWith(o *options) (*os.File, error) {
	if o.name != "x" {
		return nil, errRefused
	}
	return os.Open(".")
}
`),
	excluded("excludeddefer", "", `
func open(b *box) (*os.File, error) { return create(b.late()) }
func (b *box) late() (err error) {
	defer b.refuse(&err)
	return nil
}
func (b *box) refuse(err *error) {
	if b.name != "x" {
		*err = errRefused
	}
}
`),
	excluded("excludednotneeded", "file", `
func open(b *box) (*os.File, error) {
	f, err := os.Open(".")
	if err != nil {
		return nil, fmt.Errorf("open: %s", err.Error())
	}
	return f, nil
}
`),
	{name: "excludednil", rule: report.RuleResourceLeak, code: `
func demo() {
	Run(nil)
	Run(new(int))
}

func Run(n *int) error {
	if n == nil {
		return errors.New("nil")
	}
	return use(n)
}

func use(n *int) error {
	f, err := open(n)
	if err != nil {
		return err
	}
	if _, err := f.Stat(); err == nil {
		return errors.New("exists")
	}
	return f.Close()
}

func open(n *int) (*os.File, error) {
	if n != nil {
		return nil, errors.New("not nil")
	}
	return os.Open(".")
}
`},
	{name: "excludednilfile", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() {
	name := "."
	Run(&name)
}

func Run(name *string) error {
	if name == nil {
		return errors.New("nil")
	}
	return use(name)
}

func use(name *string) error {
	f, err := os.Open(*name)
	if err != nil {
		return err
	}
	if _, err := f.Stat(); err == nil {
		return errors.New("exists")
	}
	return f.Close()
}
`},
	{name: "excludedresult", rule: report.RuleResourceLeak, code: `
func demo() {
	for _, mode := range []string{"x", "y"} {
		os.Setenv("EXCLUDED_MODE", mode)
		Run()
	}
}

func Run() error {
	mode := os.Getenv("EXCLUDED_MODE")
	if mode == "x" {
		return errors.New("x")
	}
	return use(mode)
}

func use(mode string) error {
	f, err := open(mode)
	if err != nil {
		return err
	}
	if _, err := f.Stat(); err == nil {
		return errors.New("exists")
	}
	return f.Close()
}

func open(mode string) (*os.File, error) {
	if mode != "x" {
		return nil, errors.New("not x")
	}
	return os.Open(".")
}
`},
}
