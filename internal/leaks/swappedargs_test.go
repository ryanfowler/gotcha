package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestSwappedArguments checks the calls with two text arguments in the wrong order.
func TestSwappedArguments(t *testing.T) {
	runRule(t, report.RuleSwappedArguments, `package p

import (
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

func Bad(text string) {
	strings.Split(",", text)                 // want "expects first the text and then the separator"
	strings.TrimPrefix("/", text)            // want "expects first the text and then the prefix"
	regexp.MatchString(text, "^[a-z]+$")     // want "expects first the pattern and then the text"
	time.Parse(text, "2006-01-02")           // want "expects first the layout and then the text"
	filepath.Match(text, "*.go")             // want "expects first the pattern and then the name"
}

func Good(text, sep string) {
	strings.Split(text, ",")
	strings.Split("a b c", sep)
	strings.TrimPrefix(text, "/")
	strings.TrimPrefix("interactive", text)
	regexp.MatchString("^[a-z]+$", text)
	regexp.MatchString(text, "example")
	regexp.MatchString(text, "price: $")
	regexp.MatchString(text, "[info] started")
	time.Parse("2006-01-02", text)
	time.Parse(text, "yesterday")
	filepath.Match("*.go", text)
	strings.Split(text, sep)
}
`)
}
