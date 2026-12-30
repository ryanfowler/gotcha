package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestSelfCall(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleEndlessMarshal, `package p

import (
	"bufio"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type base struct{ items map[string]string }

func (b *base) Update(id string) error { b.items[id] = "x"; return nil }

type store struct {
	*base
	on    bool
	tries int
}

func (s *store) Update(id string) error {
	if err := s.Update(id); err != nil { // want "this calls Update again"
		return fmt.Errorf("update: %w", err)
	}
	return nil
}

type logger struct{ *log.Logger }

func (l logger) Print(v ...any)                 { l.Print(fmt.Sprint(v...)) } // want "this calls Print again"
func (l logger) Printf(format string, v ...any) { l.Logger.Printf(format, v...) }

type list[T any] struct{ items []T }

func (l *list[T]) Len() int { return l.Len() } // want "this calls Len again"

// The other way needs a state that no call changes.
func (s *store) Name(id string) string {
	if s.on {
		return "on"
	}
	return s.Name(id) // want "this calls Name again"
}

func (b base) Get(id string) string {
	id = strings.TrimSpace(id)
	if v, ok := b.items[id]; ok {
		return v
	}
	return b.Get(id)
}

func Fetch(id string) string {
	if strings.HasPrefix(id, "x") {
		return "x"
	}
	return Fetch(id) // want "this calls Fetch again"
}

func (s *store) Retry(id string) error {
	if s.tries > 3 {
		return errors.New("failed")
	}
	s.tries++
	return s.Retry(id)
}

func Wait(name string) {
	if _, err := os.Stat(name); err == nil {
		return
	}
	Wait(name)
}

func Poll(s *store) {
	log.Println(s.on)
	time.Sleep(time.Second)
	Poll(s)
}

func Read(in *bufio.Reader) string {
	line, _ := in.ReadString('\n')
	if line != "" {
		return line
	}
	return Read(in)
}

func Menu() {
	var choice int
	fmt.Scan(&choice)
	Menu()
}

func New(used map[int]bool) int {
	n := rand.Int()
	if used[n] {
		return New(used)
	}
	return n
}

func Serve(jobs chan func()) {
	for {
		job := <-jobs
		if job == nil {
			Serve(jobs)
		}
		job()
	}
}

func Sum(items []int) int {
	if len(items) == 0 {
		return 0
	}
	return items[0] + Sum(items[1:])
}

type node struct{ next *node }

func (n *node) Last() *node {
	if n.next == nil {
		return n
	}
	return n.next.Last()
}

func Later() { go Later() }

// The address of this function is a mark.
func mark() { mark() }

var Marks = []func(){mark}

func Spin(on bool) {
	if on {
		Spin(false)
		return
	}
	for {
	}
}

func Decrease(n int) int {
	if n == 0 {
		return 0
	}
	n--
	return Decrease(n)
}

func Any(items map[string]bool) string {
	for name, ok := range items {
		if ok {
			return name
		}
		return Any(items)
	}
	return ""
}

func Join(id string) string {
	log.Println("join", id, len(id))
	if len(id) > 3 {
		id += "."
	}
	return Join(id + "x") // want "this calls Join again"
}

// These functions stop with a panic or an exit before the stack overflows.

type item struct {
	val  int
	next *item
}

func Walk(n *item) {
	fmt.Println(n.val)
	Walk(n.next)
}

func (n *item) Visit() {
	log.Println(n.val)
	n.next.Visit()
}

func check(n int) {
	if n < 0 {
		panic("negative")
	}
}

func Checked(n int) {
	check(n)
	Checked(n - 1)
}

func checkExit(n int) {
	if n < 0 {
		os.Exit(1)
	}
}

func Exits(n int) {
	checkExit(n)
	Exits(n - 1)
}

func checkFatal(n int) {
	if n < 0 {
		log.Fatal("negative")
	}
}

func Fatal(n int) {
	checkFatal(n)
	Fatal(n - 1)
}

func First(s []int) {
	log.Println(s[0])
	First(s[1:])
}

func Rest(s string) { Rest(s[1:]) }

func Divide(n int) { fmt.Println(10 / n); Divide(n - 1) }

func Shift(n int) { fmt.Println(1 << n); Shift(n - 1) }

func Repeat(n int) { fmt.Println(strings.Repeat("x", n)); Repeat(n - 1) }

func Fields(v any) { Fields(v.(error).Error()) }

func Array(v []int) { fmt.Println([2]int(v)); Array(append(v[:0:0], v[2:]...)) }

func Fill(m map[int]int, n int) { m[n] = n; Fill(nil, n) }

func Exit(n int) { go checkExit(n); Exit(n - 1) }

func Callback(f func(int), n int) { f(n); Callback(f, n-1) }

func Loop(n int) {
	for i := n; i != 0; i-- {
	}
	Loop(n - 1)
}

func fail() { panic("not ready") }

func Fails(n int) {
	fail()
	Fails(n)
}

// The rule does not examine the function check.
func Same(n int) {
	check(n)
	Same(n)
}

func (n *item) Count(id int) int {
	fmt.Println(n.val)
	return n.Count(id + 1)
}

func At(s []int, i int) { _ = s[i]; At(s, i+1) }

func Compile(s string) { regexp.MustCompile(s); Compile(s + "(") }

func Parse(s string) { netip.MustParseAddr(s); Parse(s + "x") }

func Map(s string) { strings.Map(func(r rune) rune { panic(r) }, s); Map(s + "x") }

func After(n int) { <-time.After(time.Hour); After(n) }

func Room(n int) { time.After(time.Hour); Room(n) }

func Append(s []int) {
	if len(s[:cap(s)]) > 0 && s[:1][0] == 1 {
		return
	}
	_ = append(s, 1)
	Append(s)
}

func AppendInt(s []byte) {
	if string(s[:1]) == "1" {
		return
	}
	strconv.AppendInt(s, 1, 10)
	AppendInt(s)
}

type counter struct{ n int }

func (c *counter) String() string { c.n++; return "counter" }

func Print(c *counter) string {
	if c.n > 9 {
		return "done"
	}
	log.Print(fmt.Sprint(c))
	return Print(c)
}

func Full(ch chan int) {
	if len(ch) > 0 {
		return
	}
	Full(ch)
}

type box struct{ v any }

func Compare(a, b box) bool {
	isSame := a == b
	return Compare(b, box{[]int{}}) != isSame
}

func Until(n int) {
	for n != 0 {
	}
	Until(n)
}

func UntilOn(s *store) {
	for !s.on {
	}
	UntilOn(s)
}

func Never(on bool) int {
	if on {
		return 1
	}
	if on {
		return Never(on)
	}
	return 2
}
`)
}

func TestEndlessPrint(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleEndlessMarshal, `package p

import (
	"bytes"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
)

type level int

func (l level) String() string {
	if l == 1 {
		return "low"
	}
	return fmt.Sprintf("level(%v)", l) // want "calls String for this value"
}

type fullLevel int

func (l fullLevel) String() string {
	if l == 1 {
		return "low"
	}
	panic("unknown level " + l.String())
}

type goodLevel int

func (l goodLevel) String() string { return fmt.Sprintf("level(%d) %T", l, l) }

type plainLevel int

func (l plainLevel) String() string { return fmt.Sprint(int(l)) }

type goLevel struct{ N int }

func (l goLevel) String() string { return fmt.Sprintf("%#v", l) }

type failure struct{ Code int }

func (f *failure) Error() string { return "failed: " + fmt.Sprint(f) } // want "calls Error for this value"

type wrapped struct{ err error }

func (w wrapped) Error() string { return fmt.Sprintf("wrapped: %v", w.err) }

// The package fmt calls Error, and not String.
type both struct{ Code int }

func (b both) Error() string  { return "both" }
func (b both) String() string { return fmt.Sprint(b) }

// This method does not implement the interface error.
type reader struct{ err error }

func (r *reader) Error() error { return fmt.Errorf("reading %v: %w", r, r.err) }

type kind struct{ Code int }

func (k kind) Error() string        { return "kind" }
func (k kind) Is(target error) bool { return errors.Is(k, target) } // want "calls Is for this value"

type goodKind struct{ Code int }

func (k goodKind) Error() string { return "kind" }
func (k goodKind) Is(target error) bool { return errors.Is(target, errors.ErrUnsupported) }

type text struct{ A int }

func (t text) MarshalText() ([]byte, error) { return json.Marshal(t) } // want "calls MarshalText for this value"

type otherText struct{ A int }

func (t otherText) MarshalText() ([]byte, error) { return json.Marshal(t) }
func (t otherText) MarshalJSON() ([]byte, error) { return []byte("1"), nil }

type stream struct{ A int }

func (s stream) GobEncode() ([]byte, error) {
	var b bytes.Buffer
	err := gob.NewEncoder(&b).Encode(s) // want "calls GobEncode for this value"
	return b.Bytes(), err
}

type encoded struct{ A int }

func (e encoded) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	err := json.NewEncoder(&b).Encode(e) // want "calls MarshalJSON for this value"
	return b.Bytes(), err
}
`)
}
