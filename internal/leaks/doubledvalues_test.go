package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestDoubledValues has functions that use each value two times for the next one. Each test is for one search of package outcome.
func TestDoubledValues(t *testing.T) {
	t.Parallel()
	for name, code := range map[string]string{
		"terms of numbers": `
import "os"

func Close(name string, n int) error {
	f, err := os.Open(name) // want "is not closed"
	if err != nil {
		return err
	}
	n += n // 30 times
	if n == 5 {
		return nil
	}
	return f.Close()
}`,
		"text with a constant part": `
import (
	"os"
	"strconv"
)

func Close(name, text string) error {
	text = "x" + text
	text += text // 30 times
	f, err := os.Open(name) // want "is not closed"
	if err != nil {
		return err
	}
	if n, err := strconv.Atoi(text); err == nil {
		println(n)
		return nil
	}
	return f.Close()
}`,
		"equal expressions": `
import (
	"os"
	"strings"
)

func Close(name, text string) error {
	f, err := os.Open(name) // want "is not closed"
	if err != nil {
		return err
	}
	a, b := text, text
	a = strings.TrimPrefix(a, a) // 30 times
	b = strings.TrimPrefix(b, b) // 30 times
	if a == "" {
		println(1)
	}
	if b == "" {
		return nil
	}
	return f.Close()
}`,
		"condition between two values of a field": `
import (
	"errors"
	"os"
)

type step struct{ run func() error }

func bad() error  { return errors.New("bad") }
func good() error { return os.Chdir("/") }

func Close(name string) error {
	f, err := os.Open(name) // want "is not closed"
	if err != nil {
		return err
	}
	s := &step{}
	s.run = bad
	n := len(name)
	n += n // 30 times
	if n > 5 {
		println(n)
	}
	s.run = good
	if err := s.run(); err != nil {
		return err
	}
	return f.Close()
}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			runRule(t, report.RuleResourceLeak, analyzertest.RepeatLines("package p\n"+code+"\n"))
		})
	}
}
