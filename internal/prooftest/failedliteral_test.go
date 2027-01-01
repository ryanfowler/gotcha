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
		likely                    bool // the finding has an assumption
	}{
		{name: "must", body: "must(err); f.close()"},
		{name: "mustvalue", body: "mustFile(f); f.close()"},
		{name: "mustwrapped", body: `must(fmt.Errorf("open: %w", err)); f.close()`},
		{name: "mustinside", body: "checked(err); f.close()"},
		{name: "mustliteral", before: "check := func() { if err != nil { os.Exit(0) } }", body: "check(); f.close()"},
		{name: "notestrict", body: "noteStrict(err); f.close()", shows: "panic", likely: true},
		{name: "mustcopy", before: "other := err", body: "must(other); f.close()"},
		{name: "mustclosure", before: "check := func() { must(err) }", body: "check(); f.close()"},
		{name: "mustnested", body: "defer func() { f.close() }(); must(err)"},
		{name: "mustlaterdefer", body: "defer f.close(); defer must(err)"},
		{name: "exit", body: "os.Exit(0); f.close()"},
		{name: "mustglobal", before: "last = err", body: "mustLast(); f.close()", likely: true},
		{name: "note", body: "note(err); f.close()", shows: "panic"},
		{name: "print", body: "println(f, err != nil); f.close()", shows: "panic"},
		{name: "mustafter", body: "f.close(); must(err)", shows: "panic"},
		{name: "mustother", before: "other := work()", body: "must(other); f.close()", shows: "panic"},
		{name: "panicnested", body: "defer f.close(); mustPanic(err)", shows: "panic"},
		{name: "notenested", body: "defer f.close(); note(err)", shows: "panic"},
	} {
		literal := tc.before + "\n\tdefer func() { " + tc.body + " }()\n"
		rule := ""
		if tc.shows != "" || tc.likely {
			rule = report.RuleEarlyUse
		}
		isUnproven := tc.shows != "" && tc.likely
		cases = append(cases,
			pathCase{name: "early" + tc.name, rule: rule, shows: tc.shows, unproven: isUnproven, code: start + `
func demo() { use("/no/such/file") }

func use(name string) error {
	f, err := open(name)
	` + literal + `	if err != nil {
		return err
	}
	return nil
}
`},
			pathCase{name: "after" + tc.name, rule: strings.ReplaceAll(rule, report.RuleEarlyUse, report.RuleUseAfterError), shows: tc.shows, unproven: isUnproven, code: start + `
func demo() { use("/no/such/file") }

func use(name string) {
	f, err := open(name)
	if err != nil {
		println(err.Error())
	}
	` + literal + `}
`})
	}
	// The variable of the error has a different value when the literal runs. gotcha does not show that the new value is nil in some run.
	return append(cases, unproven(pathCase{name: "aftermustreplaced", rule: report.RuleUseAfterError, shows: "panic", code: start + `
func demo() { use("/no/such/file") }

func use(name string) (err error) {
	f, err := open(name)
	if err != nil {
		println(err.Error())
	}
	defer func() { must(err); f.close() }()
	return work()
}
`}), pathCase{name: "earlymustresult", code: start + `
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
