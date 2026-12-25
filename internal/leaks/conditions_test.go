package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestAlwaysTrueCheck(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleAlwaysTrueCheck, `package p

import (
	"errors"
	"io"
)

type kind int

const (
	one kind = iota
	two
	alsoTwo = two
)

func Bad(err error, k kind, s string) {
	if err != io.EOF || err != io.ErrUnexpectedEOF { // want "err cannot be equal to io.EOF and to io.ErrUnexpectedEOF at the same time, so this condition is always true; use &&"
		return
	}
	if err != nil || err != io.EOF { // want "always true"
		return
	}
	if errors.Is(err, io.EOF) && errors.Is(err, io.ErrClosedPipe) { // correct for errors.Join
		return
	}
	if !errors.Is(err, io.EOF) || !errors.Is(err, io.ErrClosedPipe) { // want "always true"
		return
	}
	if k == one && len(s) > 0 && k == two { // want "this condition is always false; use"
		return
	}
	if s == "" && (s != "a" || s != "b") { // want "always true"
		return
	}
}

func Good(err, other error, k kind, s string) {
	if err != io.EOF && err != io.ErrUnexpectedEOF {
		return
	}
	if err == nil || err == io.EOF || other == nil {
		return
	}
	if err != io.EOF || other != io.EOF {
		return
	}
	if k != two || k != alsoTwo {
		return
	}
	if err != nil && err != io.EOF || s != "" {
		return
	}
}
`)
}

func TestInvertedGuard(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleInvertedGuard, `package p

type user struct {
	name string
	next *user
}

func (u *user) Empty() bool { return u == nil }

func Bad(u *user, args []string, err error, text string) {
	if u == nil && u.name == "" { // want "Go evaluates this part of the condition only if u is nil, and then it panics; use .. instead of &&"
		return
	}
	if u.next != nil || u.next.name == "" { // want "only if u.next is nil"
		return
	}
	if len(args) == 0 && args[0] == "-h" { // want "only if args is empty"
		return
	}
	if len(text) > 0 || text[0] == '-' { // want "only if text is empty"
		return
	}
	if text == "" || err == nil && err.Error() == "x" { // want "only if err is nil"
		return
	}
}

func Good(u *user, args []string, err error, m map[string]int) {
	if u == nil || u.name == "" {
		return
	}
	if u != nil && u.name == "" {
		return
	}
	if u == nil && u.Empty() {
		return
	}
	if len(args) == 0 || args[0] == "-h" {
		return
	}
	if len(args) > 1 || len(args) == 1 && args[0] == "-h" {
		return
	}
	if m == nil && m["a"] == 0 {
		return
	}
	if u == nil && (u != nil && u.name == "") {
		return
	}
}
`)
}

func TestIndexPastCheck(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleIndexPastCheck, `package p

import (
	"os"
	"regexp"
)

func Bad(args []string) (string, string) {
	if len(args) < 2 {
		return "", ""
	}
	return args[1], args[2] // want "the check at p.go:9 shows only that the length is at least 2, so the index 2 can be out of range, and the code then panics; examine if the length is at least 3"
}

func BadGreater(text string) byte {
	if len(text) > 1 {
		return text[2] // want "at least 2, so the index 2 can be out of range"
	}
	return 0
}

func BadArgs() string {
	if len(os.Args) > 1 && os.Args[1] == "-f" {
		return os.Args[2] // want "at least 2, so the index 2 can be out of range"
	}
	return ""
}

func Good(args []string, valid func([]string) bool) string {
	if len(args) < 3 {
		return ""
	}
	return args[2]
}

func GoodOther(args []string, valid func([]string) bool) string {
	if len(args) > 1 && valid(args) {
		return args[2]
	}
	if len(args) > 0 && len(args)%2 == 0 {
		return args[1]
	}
	if n := len(args) / 2; len(args) > 0 && n > 3 {
		return args[4]
	}
	return args[0]
}

func GoodLater(args []string) string {
	if len(args) < 1 {
		return ""
	}
	if args[0] == "a" && len(args) > 1 {
		return args[1]
	}
	return args[0]
}

func BadOnce(args []string) string {
	if len(args) == 0 {
		return ""
	}
	if args[1] == "" { // want "at least 1, so the index 1 can be out of range"
		return args[1] + args[2]
	}
	return ""
}

func BadExcluded(args []string) string {
	if len(args) == 0 || len(args) == 1 {
		return ""
	}
	return args[2] // want "at least 2, so the index 2 can be out of range"
}

func GoodExcluded(args []string) string {
	if len(args) == 0 {
		return ""
	}
	if len(args) == 1 {
		return args[0]
	}
	return args[1]
}

var version = regexp.MustCompile("(a)(b)")

func GoodMatch(s string) string {
	m := version.FindStringSubmatch(s)
	if len(m) == 0 {
		return ""
	}
	return m[2]
}

func BadMatch(s string) string {
	m := version.FindStringSubmatch(s)
	if len(m) != 2 {
		return ""
	}
	return m[2] // want "at least 2, so the index 2 can be out of range"
}

func GoodPairs(list []string, use func(a, b string)) {
	for len(list) > 0 {
		use(list[0], list[1])
		list = list[2:]
	}
}

func GoodSwitch(args []string) (find, limit string) {
	if len(args) == 0 {
		return
	}
	switch len(args) {
	case 3:
		limit = args[2]
		fallthrough
	case 2:
		find = args[1]
	}
	return
}

func GoodWanted(args []string, want int, off bool) string {
	if len(args) == 0 {
		return ""
	}
	if len(args) != want && !(off && len(args) == want-1) {
		return ""
	}
	return args[1]
}

func GoodZeroInitAppend(fill func(*[]int)) int {
	var s []int
	fill(&s)
	if len(s) < 1 {
		return 0
	}
	s = append(s, 42)
	return s[1]
}

func GoodMutateViaCall(fill func(*[]int)) int {
	s := []int{1}
	if len(s) < 1 {
		return 0
	}
	fill(&s)
	return s[1]
}

func GoodClosureMutate() int {
	s := []int{1}
	grow := func() { s = append(s, 42) }
	if len(s) < 1 {
		return 0
	}
	grow()
	return s[1]
}

func BadAllocUnmutated(fill func(*[]int)) int {
	var s []int
	fill(&s)
	if len(s) < 1 {
		return 0
	}
	return s[1] // want "at least 1, so the index 1 can be out of range"
}

func BadAllocReadOnlyClosure(fill func(*[]int)) int {
	var s []int
	fill(&s)
	peek := func() int { return len(s) }
	if len(s) < 1 {
		return 0
	}
	_ = peek()
	return s[1] // want "at least 1, so the index 1 can be out of range"
}
`)
}
