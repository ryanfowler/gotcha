package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

const holderCode = `
type holder struct{ fn func() error }

func succeed() error { return nil }

func newHolder(flag bool) *holder {
	h := &holder{}
	if flag {
		h.fn = succeed
	}
	return h
}
`

// fieldStartCases call a function in a field. The field is nil before the first store, and a call then panics.
var fieldStartCases = []pathCase{
	{name: "fieldstartbranch", rule: report.RuleResourceLeak, code: holderCode + `
func demo() { run(len(os.Args) < 9) }

func run(flag bool) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	var h holder
	if flag {
		h.fn = succeed
	}
	if !flag {
		if err := h.fn(); err == nil {
			return nil
		}
	}
	return f.Close()
}
`},
	{name: "fieldstartfailure", rule: report.RuleResourceLeak, code: holderCode + `
func demo() { run(len(os.Args) > 9) }

func run(flag bool) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	var h holder
	if flag {
		if err := h.fn(); err != nil {
			return err
		}
	}
	return f.Close()
}

func refuse() error { return os.ErrInvalid }

func refusing() *holder { return &holder{refuse} }
`},
	{name: "fieldstartnever", rule: report.RuleResourceLeak, code: holderCode + `
func demo() { run(len(os.Args) > 9) }

func run(flag bool) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	var h holder
	if flag {
		if err := h.fn(); err == nil {
			return nil
		}
	}
	return f.Close()
}
`},
	{name: "fieldstartconstructor", rule: report.RuleResourceLeak, code: holderCode + `
func demo() { run(len(os.Args) < 9) }

func run(flag bool) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	h := newHolder(flag)
	if !flag {
		if err := h.fn(); err == nil {
			return nil
		}
	}
	return f.Close()
}
`},
	{name: "fieldstartset", rule: report.RuleResourceLeak, shows: "file", code: holderCode + `
func demo() { run(true) }

func run(flag bool) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	var h holder
	h.fn = succeed
	if err := h.fn(); err == nil {
		return nil
	}
	return f.Close()
}
`},
	{name: "fieldstartbothbranches", rule: report.RuleResourceLeak, shows: "file", code: holderCode + `
func demo() { run(true) }

func run(flag bool) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	var h holder
	if flag {
		h.fn = succeed
	} else {
		h.fn = func() error { return nil }
	}
	if err := h.fn(); err == nil {
		return nil
	}
	return f.Close()
}
`},
	{name: "fieldstartsamecondition", rule: report.RuleResourceLeak, shows: "file", code: holderCode + `
func demo() { run(true) }

func run(flag bool) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	var h holder
	if flag {
		h.fn = succeed
	}
	println(f.Name())
	if flag {
		if err := h.fn(); err == nil {
			return nil
		}
	}
	return f.Close()
}
`},
	{name: "fieldstartcompared", rule: report.RuleResourceLeak, shows: "file", code: holderCode + `
func demo() { run(true) }

func run(flag bool) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	var h holder
	if flag {
		h.fn = succeed
	}
	if h.fn != nil {
		if err := h.fn(); err == nil {
			return nil
		}
	}
	return f.Close()
}
`},
	{name: "fieldstartcomparedconstructor", rule: report.RuleResourceLeak, shows: "file", code: holderCode + `
func demo() { run(true) }

func run(flag bool) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	h := newHolder(flag)
	if h.fn != nil {
		if err := h.fn(); err == nil {
			return nil
		}
	}
	return f.Close()
}
`},
	{name: "fieldstartafterconstructor", rule: report.RuleResourceLeak, shows: "file", code: holderCode + `
func demo() { run(true) }

func run(flag bool) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	h := newHolder(false)
	h.fn = succeed
	if err := h.fn(); err == nil {
		return nil
	}
	return f.Close()
}
`},
}

// TestFieldStarts is TestPathsOccur for fieldStartCases.
func TestFieldStarts(t *testing.T) {
	t.Parallel()
	checkPaths(t, fieldStartCases)
}
