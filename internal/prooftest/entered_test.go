package prooftest

import (
	"fmt"

	"github.com/ryanfowler/gotcha/internal/report"
)

// enteredCase is a function that opens a file, and returns without a call of Close if a called function gives an error. The values of the call,
// or the state of an object, decide if this function can give one.
type enteredCase struct {
	name string
	// isReal is false if no run gets the error: the finding then has no proof.
	isReal bool
	// noFinding is true if gotcha knows that the called function never fails.
	noFinding    bool
	params, args string // of the function
	declarations string
	statements   string
}

const enteredFile = `
%s
func demo() { Run(%s) }

func Run(%s) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	%s
	return f.Close()
}
`

func (c enteredCase) pathCase() pathCase {
	tc := pathCase{name: c.name, rule: report.RuleResourceLeak, code: fmt.Sprintf(enteredFile, c.declarations, c.args, c.params, c.statements)}
	if c.isReal {
		tc.shows = "file"
	}
	if c.noFinding {
		tc.rule = ""
	}
	return tc
}

func enteredCases() []pathCase {
	cases := make([]pathCase, len(enteredPrograms))
	for i, c := range enteredPrograms {
		cases[i] = c.pathCase()
	}
	return cases
}

var enteredPrograms = []enteredCase{
	{name: "enteredcplain", isReal: true, params: "n int", args: `200`, declarations: `
func check(n int) error { if n > 100 { return errors.New("large") }; return nil }
`, statements: `if err := check(n); err != nil { return err }`},
	{name: "enteredcguard", params: "n int", args: `200`, declarations: `
func check(n int) error { if n > 100 { return errors.New("large") }; return nil }
`, statements: `if n > 50 { return f.Close() }
	if err := check(n); err != nil { return err }`},
	{name: "enteredcguardcopy", params: "n int", args: `200`, declarations: `
func check(n int) error { if n > 100 { return errors.New("large") }; return nil }
`, statements: `m := n
	if m > 50 { return f.Close() }
	if err := check(m); err != nil { return err }`},
	{name: "enteredcguardcalc", params: "n int", args: `200`, declarations: `
func check(n int) error { if n > 100 { return errors.New("large") }; return nil }
`, statements: `if n > 50 { return f.Close() }
	if err := check(n + 1); err != nil { return err }`},
	{name: "enteredcclamp", params: "n int", args: `200`, declarations: `
func check(n int) error { if n > 100 { return errors.New("large") }; return nil }
`, statements: `n = min(n, 50)
	if err := check(n); err != nil { return err }`},
	{name: "enteredcmod", params: "n int", args: `200`, declarations: `
func check(n int) error { if n > 100 { return errors.New("large") }; return nil }
`, statements: `if err := check(n % 10); err != nil { return err }`},
	{name: "enteredcmask", params: "n int", args: `200`, declarations: `
func check(n int) error { if n > 100 { return errors.New("large") }; return nil }
`, statements: `if err := check(n & 15); err != nil { return err }`},
	{name: "enteredcconst", params: "n int", args: `200`, declarations: `
func check(n int) error { if n > 100 { return errors.New("large") }; return nil }
`, statements: `if err := check(5); err != nil { return err }`},
	{name: "enteredcphi", params: "n int", args: `200`, declarations: `
func check(n int) error { if n > 100 { return errors.New("large") }; return nil }
`, statements: `if n > 50 { n = 50 }
	if err := check(n); err != nil { return err }`},
	{name: "enteredcbyte", params: "n int", args: `200`, declarations: `
func check(n int) error { if n > 100 { return errors.New("large") }; return nil }
func small(b int8) error { return check(int(b)/2) }
`, statements: `if err := small(int8(n)); err != nil { return err }`},
	{name: "enteredcuint", params: "n int", args: `200`, declarations: `
func check(n int) error { if n < 0 { return errors.New("large") }; return nil }
`, statements: `if err := check(int(uint8(n))); err != nil { return err }`},
	{name: "enteredcdeep", params: "n int", args: `200`, declarations: `
func check(n int) error { if n > 100 { return errors.New("large") }; return nil }
func a(n int) error { if n > 50 { return nil }; return check(n) }
`, statements: `if err := a(n); err != nil { return err }`},
	{name: "enteredcdeepok", isReal: true, params: "n int", args: `200`, declarations: `
func check(n int) error { if n > 100 { return errors.New("large") }; return nil }
func a(n int) error { if n < 50 { return nil }; return check(n) }
`, statements: `if err := a(n); err != nil { return err }`},
	{name: "enteredfnever", params: "n int", args: `200`, declarations: `
type st struct { size int; on bool }
func (s *st) check() error { if s.size > 100 { return errors.New("large") }; return nil }
`, statements: `s := &st{size: n % 7}
	if err := s.check(); err != nil { return err }`},
	{name: "enteredfset", params: "n int", args: `200`, declarations: `
type st struct { size int; on bool }
func (s *st) check() error { if s.size > 100 { return errors.New("large") }; return nil }
`, statements: `s := &st{}
	s.size = 5
	if err := s.check(); err != nil { return err }`},
	{name: "enteredfgiven", isReal: true, params: "n int", args: `200`, declarations: `
type st struct { size int; on bool }
func (s *st) check() error { if s.size > 100 { return errors.New("large") }; return nil }
`, statements: `s := &st{size: n}
	if err := s.check(); err != nil { return err }`},
	{name: "enteredfguard", params: "n int", args: `200`, declarations: `
type st struct { size int; on bool }
func (s *st) check() error { if s.size > 100 { return errors.New("large") }; return nil }
`, statements: `s := &st{size: n}
	if s.size > 60 { return f.Close() }
	if err := s.check(); err != nil { return err }`},
	{name: "enteredfguardn", params: "n int", args: `200`, declarations: `
type st struct { size int; on bool }
func (s *st) check() error { if s.size > 100 { return errors.New("large") }; return nil }
`, statements: `s := &st{size: n}
	if n > 60 { return f.Close() }
	if err := s.check(); err != nil { return err }`},
	{name: "enteredfother", params: "n int", args: `200`, declarations: `
type st struct { size int; on bool }
func (s *st) check() error { if s.size > 100 { return errors.New("large") }; return nil }
var other = &st{}
func Set(n int) { other.size = n }
`, statements: `s := &st{size: 3}
	if err := s.check(); err != nil { return err }`},
	{name: "enteredfreset", params: "n int", args: `200`, declarations: `
type st struct { size int; on bool }
func (s *st) check() error { if s.size > 100 { return errors.New("large") }; return nil }
func (s *st) reset() { s.size = 0 }
`, statements: `s := &st{size: n}
	s.reset()
	if err := s.check(); err != nil { return err }`},
	{name: "enteredfclosure", params: "n int", args: `200`, declarations: `
type st struct { size int; on bool }
func (s *st) check() error { if s.size > 100 { return errors.New("large") }; return nil }
`, statements: `s := &st{size: n}
	func() { s.size = 1 }()
	if err := s.check(); err != nil { return err }`},
	{name: "enteredfnew", params: "n int", args: `200`, declarations: `
type st struct { size int; on bool }
func (s *st) check() error { if s.size > 100 { return errors.New("large") }; return nil }
func mk(n int) *st { if n > 90 { n = 90 }; return &st{size: n} }
`, statements: `s := mk(n)
	if err := s.check(); err != nil { return err }`},
	{name: "enteredfvalid", params: "n int", args: `200`, declarations: `
type st struct { size int; on bool }
func (s *st) check() error { if s.size > 100 { return errors.New("large") }; return nil }
func mk(n int) (*st, error) { if n > 90 { return nil, errors.New("no") }; return &st{size: n}, nil }
`, statements: `s, err := mk(n)
	if err != nil { return f.Close() }
	if err := s.check(); err != nil { return err }`},
	{name: "enteredxboth", params: "b bool", args: `true`, declarations: `
func check(a, b bool) error { if a && b { return errors.New("x") }; return nil }
`, statements: `if err := check(b, !b); err != nil { return err }`},
	{name: "enteredxnest", params: "n int", args: `200`, declarations: `
func check(n int) error { if n > 10 { if n < 5 { return errors.New("x") } }; return nil }
`, statements: `if err := check(n); err != nil { return err }`},
	{name: "enteredxtwo", params: "n int", args: `200`, declarations: `
func check(a, b int) error { if a > b { return errors.New("x") }; return nil }
`, statements: `if err := check(n, n); err != nil { return err }`},
	{name: "enteredxtwo1", params: "n int", args: `200`, declarations: `
func check(a, b int) error { if a > b { return errors.New("x") }; return nil }
`, statements: `if err := check(n, n+1); err != nil { return err }`},
	{name: "enteredxfields", params: "n int", args: `200`, declarations: `
type p struct{ lo, hi int }
func mk(n int) *p { if n < 0 { n = 0 }; return &p{n, n + 1} }
func (x *p) check() error { if x.lo < 0 { return errors.New("x") }; return nil }
`, statements: `if err := mk(n).check(); err != nil { return err }`},
	{name: "enteredtvalid", params: "s string", args: `"x"`, declarations: `
func ok(s string) bool { for _, c := range s { if c < '0' || c > '9' { return false } }; return s != "" && len(s) < 5 }
func num(s string) error { _, err := strconv.Atoi(s); return err }
`, statements: `if !ok(s) { return f.Close() }
	if err := num(s); err != nil { return err }`},
	{name: "enteredttext", isReal: true, params: "s string", args: `"x"`, declarations: `
func num(s string) error { _, err := strconv.Atoi(s); return err }
`, statements: `if err := num(s); err != nil { return err }`},
	{name: "enteredtfmt", params: "n int", args: `200`, declarations: `
func num(s string) error { _, err := strconv.Atoi(s); return err }
`, statements: `if err := num(fmt.Sprint(n)); err != nil { return err }`},
	{name: "enteredtvalidfield", params: "s string", args: `"x"`, declarations: `
type c struct{ s string }
func num(s string) error { _, err := strconv.Atoi(s); return err }
func (x *c) set(s string) { if _, err := strconv.Atoi(s); err == nil { x.s = s } }
func (x *c) check() error { if x.s == "" { return nil }; return num(x.s) }
`, statements: `x := &c{}
	x.set(s)
	if err := x.check(); err != nil { return err }`},
	{name: "enteredttwice", params: "s string", args: `"x"`, declarations: `
func num(s string) error { _, err := strconv.Atoi(s); return err }
`, statements: `if num(s) != nil { return f.Close() }
	if err := num(s); err != nil { return err }`},
	{name: "enteredtswitch", params: "s string", args: `"x"`, declarations: `
func num(s string) error { _, err := strconv.Atoi(s); return err }
`, statements: `switch s { case "1", "2": default: return f.Close() }
	if err := num(s); err != nil { return err }`},
	{name: "enteredtenum", noFinding: true, params: "s string", args: `"x"`, declarations: `
func kind(s string) error { switch s { case "a", "b": return nil }; return errors.New("kind") }
`, statements: `if s != "a" && s != "b" { return f.Close() }
	if err := kind(s); err != nil { return err }`},
	{name: "enteredtenumreal", isReal: true, params: "s string", args: `"x"`, declarations: `
func kind(s string) error { switch s { case "a", "b": return nil }; return errors.New("kind") }
`, statements: `if err := kind(s); err != nil { return err }`},
	{name: "enteredsinit", declarations: `
type sv struct{ ready bool }
func (s *sv) start() { s.ready = true }
func (s *sv) use() error { if !s.ready { return errors.New("x") }; return nil }
`, statements: `s := &sv{}
	s.start()
	if err := s.use(); err != nil { return err }`},
	{name: "enteredsinitp", params: "s *sv", args: `&sv{}`, declarations: `
type sv struct{ ready bool }
func (s *sv) start() { s.ready = true }
func (s *sv) use() error { if !s.ready { return errors.New("x") }; return nil }
func Use2(s *sv) { s.use() }
`, statements: `s.start()
	if err := s.use(); err != nil { return err }`},
	{name: "enteredsclosed", declarations: `
type sv struct{ closed bool }
func (s *sv) Close() { s.closed = true }
func (s *sv) use() error { if s.closed { return errors.New("x") }; return nil }
`, statements: `s := &sv{}
	defer s.Close()
	if err := s.use(); err != nil { return err }`},
	{name: "enteredsglobal", declarations: `
var ready bool
func setup() { ready = true }
func use() error { if !ready { return errors.New("x") }; return nil }
`, statements: `setup()
	if err := use(); err != nil { return err }`},
	{name: "enteredsonce", declarations: `
var ready bool
func init() { ready = true }
func use() error { if !ready { return errors.New("x") }; return nil }
`, statements: `if err := use(); err != nil { return err }`},
	{name: "enteredsmap", params: "k string", args: `"x"`, declarations: `
type sv struct{ m map[string]int }
func (s *sv) add(k string) { s.m[k] = 1 }
func (s *sv) get(k string) error { if _, ok := s.m[k]; !ok { return errors.New("x") }; return nil }
`, statements: `s := &sv{m: map[string]int{}}
	s.add(k)
	if err := s.get(k); err != nil { return err }`},
	{name: "enteredsmapdef", params: "k string", args: `"x"`, declarations: `
type sv struct{ m map[string]int }
func (s *sv) get(k string) error { if _, ok := s.m[k]; !ok { return errors.New("x") }; return nil }
`, statements: `s := &sv{m: map[string]int{"a": 1}}
	if err := s.get("a"); err != nil { return err }`},
	{name: "enteredslen", params: "l []int", args: `nil`, declarations: `
func pop(l []int) error { if len(l) == 0 { return errors.New("x") }; return nil }
`, statements: `l = append(l, 1)
	if err := pop(l); err != nil { return err }`},
	{name: "enteredslenguard", params: "l []int", args: `nil`, declarations: `
func pop(l []int) error { if len(l) == 0 { return errors.New("x") }; return nil }
`, statements: `if len(l) < 2 { return f.Close() }
	if err := pop(l); err != nil { return err }`},
	{name: "enteredslenreal", isReal: true, params: "l []int", args: `nil`, declarations: `
func pop(l []int) error { if len(l) == 0 { return errors.New("x") }; return nil }
`, statements: `if err := pop(l); err != nil { return err }`},
	{name: "enteredssplit", params: "s string", args: `"x"`, declarations: `
func pop(l []string) error { if len(l) == 0 { return errors.New("x") }; return nil }
`, statements: `if err := pop(strings.Split(s, ",")); err != nil { return err }`},
	{name: "enteredsnil", noFinding: true, declarations: `
type nd struct{ next *nd }
func (n *nd) check() error { if n == nil { return errors.New("x") }; return nil }
`, statements: `if err := (&nd{}).check(); err != nil { return err }`},
	{name: "enteredsloop", declarations: `
func check(i int) error { if i > 5 { return errors.New("x") }; return nil }
`, statements: `for i := range 3 { if err := check(i); err != nil { return err } }`},
	{name: "enteredsdedupe", params: "n int", args: `200`, declarations: `
func check(n int) error { if n > 100 { return errors.New("large") }; return nil }
`, statements: `if err := check(n); err != nil { return f.Close() }
	if err := check(n); err != nil { return err }`},
	{name: "enteredscaller", params: "n int", args: `200`, declarations: `
func check(n int) error { if n > 100 { return errors.New("large") }; return nil }
func helper(n int) error { return check(n) }
func Call(n int) error { if n > 100 { return nil }; return helper(n) }
`, statements: `if err := helper(n - n); err != nil { return err }`},
}
