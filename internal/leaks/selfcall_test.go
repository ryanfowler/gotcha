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
	"os"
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

func (s *store) isOn() bool { return s.on }

// The other way needs a state that no call changes.
func (s *store) Name(id string) string {
	if s.isOn() {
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
