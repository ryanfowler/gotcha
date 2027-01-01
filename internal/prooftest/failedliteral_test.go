package prooftest

import (
	"strings"

	"github.com/ryanfowler/gotcha/internal/report"
)

// failedLiteralCases returns cases in which a deferred function literal uses the nil result of a failed call. Each case has the literal
// before the check of the error, and after a check that only logs the error.
func failedLiteralCases() (cases []pathCase) {
	const start = `
type file struct{ data []byte }

func (f *file) close() { f.data = nil }

func open(name string) (*file, error) {
	data, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	return &file{data}, nil
}

func must(err error) {
	if err != nil {
		println(err.Error())
		os.Exit(0)
	}
}

// This function sometimes ends the program.
func noteStrict(err error) {
	if err != nil {
		println(err.Error())
		if len(os.Args) > 99 {
			os.Exit(0)
		}
	}
}

func mustPanic(err error) {
	if err != nil {
		panic("first")
	}
}

func checked(err error) { must(err) }

func mustFile(f *file) {
	if f == nil {
		os.Exit(0)
	}
}

func note(err error) {
	if err != nil {
		println(err.Error())
	}
}

var last error

func mustLast() {
	if last != nil {
		os.Exit(0)
	}
}

func work() error { return os.Chdir(".") }
`
	for _, tc := range []struct {
		name, before, body, after string
		shows                     string
		missed                    bool // accepted limit: there is no finding
	}{
		{name: "must", body: "must(err); f.close()"},
		{name: "mustvalue", body: "mustFile(f); f.close()"},
		{name: "mustwrapped", body: `must(fmt.Errorf("open: %w", err)); f.close()`},
		{name: "mustinside", body: "checked(err); f.close()"},
		{name: "mustliteral", before: "check := func() { if err != nil { os.Exit(0) } }", body: "check(); f.close()"},
		{name: "notestrict", body: "noteStrict(err); f.close()", shows: "panic", missed: true},
		{name: "mustcopy", before: "other := err", body: "must(other); f.close()"},
		{name: "mustclosure", before: "check := func() { must(err) }", body: "check(); f.close()"},
		{name: "mustnested", body: "defer func() { f.close() }(); must(err)"},
		{name: "mustlaterdefer", body: "defer f.close(); defer must(err)"},
		{name: "exit", body: "os.Exit(0); f.close()"},
		{name: "mustglobal", before: "last = err", body: "mustLast(); f.close()"},
		{name: "note", body: "note(err); f.close()", shows: "panic"},
		{name: "print", body: "println(f, err != nil); f.close()", shows: "panic"},
		{name: "mustafter", body: "f.close(); must(err)", shows: "panic"},
		{name: "mustother", before: "other := work()", body: "must(other); f.close()", shows: "panic", missed: true},
		{name: "usebetween", body: "defer f.close(); println(len(f.data)); must(err)", shows: "panic"},
		{name: "panicnested", body: "defer f.close(); mustPanic(err)", shows: "panic"},
		{name: "notenested", body: "defer f.close(); note(err)", shows: "panic"},
	} {
		literal := tc.before + "\n\tdefer func() { " + tc.body + " }()\n"
		rule := ""
		if tc.shows != "" && !tc.missed {
			rule = report.RuleEarlyUse
		}
		cases = append(cases,
			pathCase{name: "early" + tc.name, rule: rule, shows: tc.shows, code: start + `
func demo() { use("/no/such/file") }

func use(name string) error {
	f, err := open(name)
	` + literal + `	if err != nil {
		return err
	}
	return nil
}
`},
			pathCase{name: "after" + tc.name, rule: strings.ReplaceAll(rule, report.RuleEarlyUse, report.RuleUseAfterError), shows: tc.shows, code: start + `
func demo() { use("/no/such/file") }

func use(name string) {
	f, err := open(name)
	if err != nil {
		println(err.Error())
	}
	` + literal + `}
`})
	}
	// A call after the defer statement ends the process, or it does not prevent the deferred call.
	for _, tc := range []struct{ name, after, shows string }{
		{"must", "must(err)", ""},
		{"mustdeferred", "defer must(err)", ""},
		{"note", "note(err)", "panic"},
		{"panic", "mustPanic(err)", "panic"},
		{"goexit", "if err != nil { done := make(chan bool); go func() { done <- true }(); <-done; runtime.Goexit() }", "panic"},
	} {
		for form, statement := range map[string]string{"direct": "defer f.close()", "literal": "defer func() { f.close() }()"} {
			cases = append(cases, pathCase{name: "later" + tc.name + form, rule: report.RuleUseAfterError, shows: tc.shows, code: start + `
func demo() { use("/no/such/file") }

func use(name string) {
	f, err := open(name)
	if err != nil {
		println(err.Error())
	}
	` + statement + `
	` + tc.after + `
}
`})
		}
	}
	return append(cases, pathCase{name: "earlymustresult", code: start + `
func demo() { use("/no/such/file") }

func use(name string) (err error) {
	f, err := open(name)
	defer func() { must(err); f.close() }()
	if err != nil {
		return err
	}
	return work()
}
`})
}
