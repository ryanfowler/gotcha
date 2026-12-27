package prooftest

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// limitedCases have a condition about the result of a function of the standard library, or about a conversion.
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
	{`t time.Time`, `h, _, _ := t.Clock()`, `h == 24`, false},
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
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"io"
	"math/rand"
	randv2 "math/rand/v2"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

func done(err error) {
	if err == nil {
		println("no error")
	}
}
`
