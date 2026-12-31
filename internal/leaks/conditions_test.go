package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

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

var versionOrName = regexp.MustCompile("(a)|(b)")

func GoodFirstMatch(s string) string {
	m := version.FindStringSubmatch(s)
	if len(m) == 0 {
		m = versionOrName.FindStringSubmatch(s)
	}
	if len(m) > 0 {
		return m[2]
	}
	return ""
}

func BadMatchOrOther(s string, m []string) string {
	if s != "" {
		m = version.FindStringSubmatch(s)
	}
	if len(m) == 0 {
		return ""
	}
	return m[2] // want "at least 1, so the index 2 can be out of range"
}

func GoodMatchIndex(s string) string {
	at := version.FindStringIndex(s)
	if len(at) > 0 {
		return s[at[1]:]
	}
	return ""
}

// BadMatches can find only one match.
func BadMatches(s string) string {
	all := version.FindAllString(s, -1)
	if len(all) > 0 {
		return all[1] // want "at least 1, so the index 1 can be out of range"
	}
	return ""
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
