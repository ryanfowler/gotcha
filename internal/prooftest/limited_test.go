package prooftest

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// limitedCases have a condition about the result of a function of the standard library, about a conversion, or about the content of an object.
var limitedCases = []struct {
	params, before, cond string
	canOccur             bool
}{
	// No run fulfills these conditions.
	{``, `f := float64(n)`, `f == 0.5`, false},
	{`f float64`, ``, `float64(int8(f)) == 0.5`, false},
	{`t time.Time`, ``, `func(n int) bool { return n > 30 }(t.Hour())`, false},
	{`r rune`, ``, `string(r) == ""`, false},
	{`r rune`, ``, `string(r) == "ab"`, false},
	{`b []byte`, `t := base64.StdEncoding.EncodeToString(b)`, `t == "*"`, false},
	{`b []byte`, `t := base64.StdEncoding.EncodeToString(b)`, `len(t) == 3`, false},
	{``, ``, `binary.Size(uint16(1)) == 3`, false},
	{`b []byte`, `t := hex.EncodeToString(b)`, `t == "x"`, false},
	{``, ``, `hex.EncodedLen(4) == 9`, false},
	{`b []byte`, `t := hex.EncodeToString(b)`, `len(t) == 3`, false},
	{``, `f := sync.OnceValue(func() int { return 1 })`, `f() == 2`, false},
	{`r io.Reader`, `b := bufio.NewReader(r)`, `b.Buffered() > 0`, false},
	{`r io.Reader`, `b := bufio.NewReader(r)`, `b.Size() == 0`, false},
	{``, `f := flag.NewFlagSet("x", flag.ContinueOnError)`, `f.NArg() > 0`, false},
	{`r io.Reader`, `b, e := io.ReadAll(io.LimitReader(r, 4)); if e != nil { return nil }`, `len(b) > 4`, false},
	{`r io.Reader`, `b, e := bufio.NewReader(r).Peek(4); if e != nil { return nil }`, `len(b) != 4`, false},
	{``, `r, w := io.Pipe(); w.Close()`, `r == nil`, false},
	{``, `i := net.IPv4(1, 2, 3, 4)`, `i == nil`, false},
	{``, `i := net.IPv4(1, 2, 3, 4)`, `len(i) == 5`, false},
	{``, ``, `net.JoinHostPort(s, "1") == ""`, false},
	{``, `i := net.IPv4(1, 2, 3, 4)`, `i.IsLoopback()`, false},
	{``, `i := net.ParseIP(s)`, `len(i) == 5`, false},
	{``, `h, p, e := net.SplitHostPort(s); if e != nil { return nil }`, `h == "a]" && p == "1"`, false},
	{``, `b, e := strconv.ParseBool(s)`, `e != nil && b`, false},
	{``, `i, e := os.Stat(s); if e != nil { return nil }`, `i.IsDir() && i.Mode().IsRegular()`, false},
	{``, `v, ok := os.LookupEnv("X")`, `!ok && v != ""`, false},
	{``, `f, e := os.Open(s); if e == nil { f.Close(); return nil }`, `f != nil`, false},
	{``, ``, `os.Getpagesize() == 0`, false},
	{``, ``, `os.Getpid() == 0`, false},
	{``, ``, `os.Getpid() < 0`, false},
	{``, `i, e := os.Stat(s); if e != nil { return nil }`, `i.Name() == ""`, false},
	{``, ``, `os.Getuid() < -1`, false},
	{``, `x := rand.Float64()`, `x >= 1`, false},
	{``, `x := rand.Intn(5)`, `x == 5`, false},
	{``, `x := rand.Int()`, `x < 0`, false},
	{``, `x := randv2.IntN(5)`, `x > 5`, false},
	{``, `x := rand.New(rand.NewSource(1)).Intn(5)`, `x == 7`, false},
	{``, `x := rand.Perm(5)`, `len(x) != 5`, false},
	{`d time.Duration`, ``, `d.Abs() < 0`, false},
	{`t time.Time`, ``, `t.Before(t)`, false},
	{`t time.Time`, ``, `func(a, b time.Time) bool { return a.Before(b) }(t, t)`, false},
	{`t time.Time`, `u := t.Add(time.Hour)`, `t.After(u)`, false},
	{`t time.Time`, `u := t`, `!t.Equal(u)`, false},
	{`t, u time.Time`, ``, `t.After(u) && u.After(t)`, false},
	{`t, u time.Time`, `if t.After(u) { return nil }`, `u.Before(t)`, false},
	{`t, u time.Time`, `if !t.Equal(u) { return nil }`, `t.After(u)`, false},
	{`t, u time.Time`, `t = u`, `t.After(u)`, false},
	{`t, u time.Time`, `if t.After(u) { t = u }`, `t.After(u)`, false},
	{``, `t := time.Now()`, `time.Now().Before(t)`, false},
	{``, `t := time.Unix(1, 0)`, `t.After(time.Now())`, false},
	{``, ``, `time.Now().Before(time.Time{})`, false},
	{``, ``, `time.Now().Before(time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC))`, false},
	{``, ``, `time.Now().Before(started)`, false},
	{``, `b := &struct{ t time.Time }{time.Now()}`, `time.Now().Before(b.t)`, false},
	{``, `b := &box{at: time.Now()}`, `b.isEarly()`, false},
	{``, `t := time.Now()`, `isEarly(t)`, false},
	{`t time.Time`, `h, _, _ := t.Clock()`, `h == 24`, false},
	{`ctx context.Context`, `if ctx.Err() == nil { return nil }`, `ctx.Err() == nil`, false},
	{`ctx context.Context`, `if ctx.Err() == nil { return nil }`, `context.Cause(ctx) == nil`, false},
	{`ctx context.Context`, `for ctx.Err() == nil { time.Sleep(1) }`, `ctx.Err() == nil`, false},
	{`ctx context.Context`, `if ctx.Err() == nil { return nil }; child, cancel := context.WithCancel(ctx); defer cancel()`, `child.Err() == nil`, false},
	{`ctx context.Context`, `if !errors.Is(ctx.Err(), context.Canceled) { return nil }`, `ctx.Err() == nil`, false},
	{`ctx context.Context`, `if !hasEnded(ctx) { return nil }`, `ctx.Err() == nil`, false},
	{`ctx context.Context`, `if !isDone(ctx) { return nil }`, `ctx.Err() == nil`, false},
	{`ctx context.Context`, `ctx, cancel := context.WithCancel(ctx); cancel()`, `ctx.Err() == nil`, false},
	{`ctx context.Context`, `if isActive(ctx) { return nil }`, `ctx.Err() == nil`, false},
	{`ctx context.Context`, `select { case <-ctx.Done(): default: return nil }`, `ctx.Err() == nil`, false},
	{`ctx context.Context`, `if ctx.Err() == nil { return nil }; child := context.WithValue(ctx, box{}, 1)`, `child.Err() == nil`, false},
	{`ctx context.Context`, `if ctx.Err() == nil { return nil }; child := wrap(ctx)`, `child.Err() == nil`, false},
	{`a ended`, `if !a.isDone() { return nil }`, `a.ctx.Err() == nil`, false},
	{`ctx context.Context`, ``, `ctx.Err() == nil`, true},
	{`ctx context.Context`, `if hasEnded(ctx) { return nil }`, `ctx.Err() == nil`, true},
	{`ctx context.Context`, `if isDone(ctx) { return nil }`, `ctx.Err() == nil`, true},
	{`ctx context.Context`, `if !isActive(ctx) { return nil }`, `ctx.Err() == nil`, true},
	{`ctx, other context.Context`, `if ctx.Err() == nil { return nil }`, `other.Err() == nil`, true},
	{`ctx, other context.Context`, `if !isDone(ctx) { return nil }`, `other.Err() == nil`, true},
	{`ctx context.Context`, `child, cancel := context.WithTimeout(ctx, 1); defer cancel(); if child.Err() == nil { return nil }`, `ctx.Err() == nil`, true},
	{`ctx context.Context`, `if ctx.Err() == nil { return nil }; ctx = context.WithoutCancel(ctx)`, `ctx.Err() == nil`, true},
	{`ctx context.Context`, `if ctx.Err() == nil { return nil }; ctx = context.Background()`, `ctx.Err() == nil`, true},
	{`ctx context.Context`, `if ctx.Err() != nil { return nil }`, `ctx.Err() == nil`, true},
	{`ctx context.Context`, `if errors.Is(ctx.Err(), context.Canceled) { return nil }`, `ctx.Err() == nil`, true},
	{`ctx context.Context`, `child, cancel := context.WithCancel(ctx); println(child); cancel()`, `ctx.Err() == nil`, true},
	{`t, u time.Time`, ``, `t.Compare(u) == 2`, false},
	{`t time.Time`, `_, m, _ := t.Date()`, `m == 13`, false},
	{`t time.Time`, ``, `t.Format("2006") == ""`, false},
	{``, `h := time.Now().Hour()`, `h == 24`, false},
	{``, `h := time.Now().Hour()`, `h < 0`, false},
	{`t time.Time`, `h := t.Hour()`, `h == 24`, false},
	{``, `m := time.Now().Month()`, `m == 13`, false},
	{``, `m := time.Now().Month()`, `m == 0`, false},
	{``, `d := time.Now().Nanosecond()`, `d >= 1000000000`, false},
	{`t time.Time`, ``, `t.String() == ""`, false},
	{`d time.Duration`, ``, `d.String() == ""`, false},
	{`d time.Duration`, `x := d.Truncate(time.Second)`, `x == 1`, false},
	{`d time.Duration`, `x := d.Round(time.Minute)`, `x == time.Second`, false},
	{``, `d := time.Now().Weekday()`, `d == 7`, false},
	{``, `d := time.Now().YearDay()`, `d == 0`, false},
	{``, `v, ok := os.LookupEnv("X"); if ok { return nil }`, `v == "a"`, false},
	{``, `v, ok := os.LookupEnv("X"); if ok { return nil }`, `len(v) == 3`, false},
	{``, `v, ok := os.LookupEnv("X")`, `v == "a" && !ok`, false},
	{``, `b, e := os.ReadFile(s); if e != nil { return nil }`, `b == nil`, false},
	{``, `b, e := os.ReadFile(s)`, `e != nil && len(b) > 0`, false},
	{``, `x := flag.Int("n", 1, "")`, `x == nil`, false},
	{``, ``, `flag.NArg() < 0`, false},
	{``, `n, e := strconv.Atoi(s)`, `e != nil && n == 7`, false},
	{``, `n, e := strconv.Atoi(s); if e == nil { return nil }`, `n == 7`, false},
	{``, `c := bufio.NewScanner(strings.NewReader("a")); c.Scan()`, `c.Text() == "b"`, false},
	{``, `b, e := io.ReadAll(strings.NewReader("a")); if e != nil { return nil }`, `len(b) == 5`, false},
	{``, ``, `time.Since(time.Now()) < 0`, false},
	// An earlier use of the object tells about its content.
	{`m map[string]int`, `if m != nil { return nil }; _, ok := m[s]`, `ok`, false},
	{`m map[string]int`, `if len(m) > 0 { return nil }; _, ok := m[s]`, `ok`, false},
	{`m map[string]int`, `delete(m, s); _, ok := m[s]`, `ok`, false},
	{`m map[string]int`, `if m == nil { return nil }; m[s] = 1; _, ok := m[s]`, `!ok`, false},
	{`m map[string]int`, `if m == nil { return nil }; m[s] = 1`, `m[s] == 2`, false},
	{`m map[string]int`, `clear(m)`, `len(m) > 0`, false},
	{`m map[string]int`, `func() { delete(m, s) }(); _, ok := m[s]`, `ok`, false},
	{`b *struct{ m map[string]int }`, `delete(b.m, s); _, ok := b.m[s]`, `ok`, false},
	{`b *struct{ m map[string]int }`, `b.m[s] = 1; _, ok := b.m[s]`, `!ok`, false},
	{`b *struct{ m map[string]int }`, `clear(b.m)`, `len(b.m) > 0`, false},
	{``, `c := make(chan int, 1); c <- n; v := <-c`, `v != n`, false},
	{`m map[string]int`, `drop := func() { delete(m, s) }; drop(); _, ok := m[s]`, `ok`, false},
	{`c chan int`, `for len(c) > 0 { <-c }`, `len(c) > 0`, false},
	{``, `var p atomic.Pointer[int]; p.Store(&n)`, `p.Load() == nil`, false},
	{`p *atomic.Int64`, `p.Store(1)`, `p.Load() == 2`, false},
	{`v any`, `_, ok := v.(int); _, ok2 := v.(string)`, `ok && ok2`, false},
	{`v any`, `if v != nil { return nil }; _, ok := v.(int)`, `ok`, false},

	// An earlier condition decides this one.
	{`m map[string]int`, `if _, ok := m[s]; !ok { return nil }`, `m == nil`, false},
	{`on bool`, `var flag atomic.Bool; flag.Store(on); if !flag.Load() { return nil }`, `!on`, false},
	{``, ``, `strings.Split(s, ",") == nil`, false},

	// Two fields hold values from the same data.
	{`a int`, `r := ints{a, a + 1}`, `r.from == r.to`, false},
	{`a uint8`, `r := ints{int(a), int(a) + 1}`, `r.from > r.to`, false},
	{`a uint8`, `r := &ints{int(a), int(a) + 1}`, `r.from > r.to`, false},
	{`a uint8`, `r := makeInts(int(a))`, `r.from > r.to`, false},
	{`a uint8`, `r := ints{int(a), int(a) + 1}`, `r.isWrong()`, false},
	{`a uint8`, `var r ints; r.set(int(a))`, `r.from > r.to`, false},
	{`a uint8`, `q := ints{int(a), int(a) + 1}; r := q`, `r.from > r.to`, false},
	{`a uint8`, `r := ints{int(a), int(a) + 1}`, `func(a, b int) bool { return a > b }(r.from, r.to)`, false},
	{`a time.Time`, `r := times{a, a.Add(time.Hour)}`, `r.from.After(r.to)`, false},
	{`a time.Time`, `r := times{a, a}`, `r.from.After(r.to)`, false},
	{`a time.Time`, `r := &times{a, a.Add(time.Hour)}`, `r.from.After(r.to)`, false},
	{`a time.Time`, `var r times; r.from = a; r.to = r.from.Add(time.Hour)`, `r.from.After(r.to)`, false},
	{`a time.Time`, `r := times{from: a}`, `r.from.After(a.Add(time.Hour))`, false},
	{`a time.Time`, `r := makeTimes(a)`, `r.from.After(r.to)`, false},
	{`a int`, `r := &ints{a, a + 1}`, `r.low() == r.high()`, false},
	{`a int`, `r := &ints{a, a + 1}`, `r.low() == r.to`, false},
	{`a int`, `r := ints{a, a + 1}`, `r.low() == a+1`, false},
	{`a int`, `r := &ints{a, a + 1}; low := r.low`, `low() == r.high()`, false},
	{`a int`, `r := &ints{a, a + 1}`, `r.lowAgain() == r.high()`, false},
	{`a time.Time`, `r := &times{a, a.Add(time.Hour)}`, `r.low().After(r.high())`, false},
	{`a time.Time`, `r := &times{a, a.Add(time.Hour)}`, `r.low().After(r.to)`, false},

	// The other package selects the value of the field, because the code of this package makes the object.
	{``, `t := time.NewTimer(time.Second)`, `t.C == nil`, false},
	{``, `t := time.NewTicker(time.Second)`, `t.C == nil`, false},
	{``, `c := exec.Command("a")`, `c.Path == ""`, false},
	{``, ``, `http.DefaultClient.Timeout == 5`, false},
	// The value comes from outside of the program, and some run fulfills the condition.
	{``, ``, `os.Getenv("X") == "a"`, true},
	{``, `v, ok := os.LookupEnv("X"); if !ok { return nil }`, `v == "a"`, true},
	{``, `_, ok := os.LookupEnv("X")`, `!ok`, true},
	{``, `b, e := os.ReadFile(s); if e != nil { return nil }`, `len(b) != 0`, true},
	{``, `x := flag.Int("a", 1, ""); flag.Parse()`, `*x == 5`, true},
	{``, `x := flag.String("b", "", ""); flag.Parse()`, `*x == "a"`, true},
	{``, `x := flag.Bool("c", false, ""); flag.Parse()`, `*x`, true},
	{``, `x := flag.Duration("d", 1, ""); flag.Parse()`, `*x > time.Hour`, true},
	{``, `flag.Parse()`, `flag.Arg(0) == "a"`, true},
	{``, `n, e := strconv.Atoi(s); if e != nil { return nil }`, `n == 7`, true},
	{`t, u time.Time`, ``, `t.After(u)`, true},
	{`t, u time.Time`, ``, `!t.Before(u)`, true},
	{`t, u time.Time`, ``, `t.Equal(u)`, true},
	{`t time.Time`, ``, `t.After(time.Now())`, true},
	{`m map[string]int`, ``, `m == nil`, true},
	{`on, quiet bool`, `var flag atomic.Bool; flag.Store(on); if !flag.Load() { return nil }`, `quiet`, true},
	{``, ``, `len(strings.Split(s, ",")) == 2`, true},
	// Two fields hold independent values.
	{`a, b int`, `r := ints{a, b}`, `r.from > r.to`, true},
	{`a, b int`, `r := &ints{a, b}`, `r.from == r.to`, true},
	{`a, b int`, `r := ints{a, b}`, `r.isWrong()`, true},
	{`a, b time.Time`, `r := times{a, b}`, `r.from.After(r.to)`, true},
	{`a, b time.Time`, `r := &times{a, b}`, `r.from.Before(r.to)`, true},
	{`a, b int`, `r := &ints{a, b}`, `r.low() == r.high()`, true},
	{`a, b int`, `r := &ints{a, b}`, `r.lowAgain() == r.high()`, true},
	{`a, b time.Time`, `r := &times{a, b}`, `r.low().After(r.high())`, true},
	// This is the first use of the object.
	{`m map[string]int`, `_, ok := m[s]`, `ok`, true},
	{`m map[string]int`, `_, ok := m[s]`, `!ok`, true},
	{`m map[string]int`, ``, `len(m) > 3`, true},
	{`m map[string]int`, `v := m[s]; delete(m, s)`, `v == 2`, true},
	{`m map[string]int`, `defer delete(m, s); _, ok := m[s]`, `ok`, true},
	{`c chan int`, ``, `<-c == 2`, true},
	{`v any`, `_, ok := v.(int)`, `ok`, true},
	{`c *http.Client`, ``, `c.Timeout == 5`, true},
	{`c http.Client`, ``, `c.Timeout == 5`, true},
}

// TestLimitedResults checks that a finding is proven only if some run fulfills the condition for the error. All cases are functions of one
// package, so that one run of gotcha is sufficient.
func TestLimitedResults(t *testing.T) {
	var code strings.Builder
	code.WriteString(limitedStart)
	for i, c := range limitedCases {
		params := "s string, n int"
		if c.params != "" {
			params += ", " + c.params
		}
		fmt.Fprintf(&code, `
func Case%d(%s) (err error) {
	defer done(err)
	%s
	if %s {
		return errors.New("x")
	}
	_, err = os.ReadFile("missing")
	return nil
}
`, i, params, c.before, c.cond)
	}
	clitest.Module(t, map[string]string{"limited.go": code.String()})
	confidence := make(map[string]string)
	for _, f := range clitest.JSONReport(t, "./...").Findings {
		if f.Rule == report.RuleDeferredNilError {
			confidence[f.Symbol] = string(f.Confidence)
		}
	}
	for i, c := range limitedCases {
		want := string(report.ConfidenceLikely)
		if c.canOccur {
			want = string(report.ConfidenceProven)
		}
		if got := confidence[fmt.Sprintf("Case%d", i)]; got != want {
			t.Errorf("%s; %s: got %q, want %q", c.before, c.cond, got, want)
		}
	}
}

const limitedStart = `package limited

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"go/ast"
	"io"
	"math/rand"
	randv2 "math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var started = time.Now()

type box struct{ at time.Time }

func (b *box) isEarly() bool { return time.Now().Before(b.at) }

func isEarly(t time.Time) bool { return time.Now().Before(t) }

type ints struct{ from, to int }

func makeInts(a int) *ints { return &ints{a, a + 1} }

func (r *ints) set(a int) { r.from, r.to = a, a+1 }

func (r *ints) low() int { return r.from }

func (r *ints) lowAgain() int { return r.low() }

func (r *ints) high() int { return r.to }

func (r ints) isWrong() bool { return r.from > r.to }

type times struct{ from, to time.Time }

func (r *times) low() time.Time { return r.from }

func (r *times) high() time.Time { return r.to }

func makeTimes(a time.Time) times { return times{a, a.Add(time.Hour)} }

func hasEnded(ctx context.Context) bool { return ctx.Err() != nil }

func isActive(ctx context.Context) bool { return ctx.Err() == nil }

type ended struct{ ctx context.Context }

func (e ended) isDone() bool { return e.ctx.Err() != nil }

func wrap(ctx context.Context) context.Context { return ctx }

func isDone(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return true
	default:
		return false
	}
}

func done(err error) {
	if err == nil {
		println("no error")
	}
}

// Walk calls a function that gives itself a field of its object. The search must end.
func Walk(s *ast.Scope) error { return walk(s) }

func walk(s *ast.Scope) (err error) {
	defer done(err)
	if s.Objects == nil {
		return errors.New("x")
	}
	walk(s.Outer)
	_, err = os.ReadFile("missing")
	return nil
}
`
