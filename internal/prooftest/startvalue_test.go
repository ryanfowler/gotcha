package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// startCase returns a case that opens a file, and forgets it, if condition is true after assign. The code of assign has a function literal
// that possibly changes the variable of the condition. shows is "file" if the condition is true in the real run.
func startCase(name, shows, assign, condition string) pathCase {
	return pathCase{name: name, rule: report.RuleResourceLeak, shows: shows, code: `
var isOther bool

var errRefused = errors.New("refused")

func demo() { _ = Run(".") }

func Run(name string) (result error) {
	` + assign + `
	if ` + condition + ` {
		os.Open(name)
	}
	return nil
}

func each(name string, visit func(rune)) {
	for _, r := range name {
		if r == '/' {
			visit(r)
		}
	}
}

func with(f func()) { f() }

func around(f func()) { with(f) }

// Set shows that other code gives the variable its value.
func Set(other bool) { isOther = other }
`}
}

// startValueCases have a condition that needs the value of a variable from before a function literal that assigns it. The finding goes away if the
// literal surely runs before, and has an assumption if gotcha does not know this.
var startValueCases = []pathCase{
	// The literal always runs before the condition.
	noRun(startCase("startdirect", "", `var found bool
	func() { found = true }()`, "!found")),
	noRun(startCase("startfalse", "", `found := false
	func() { found = true }()`, "!found")),
	noRun(startCase("starterror", "", `var err error
	func() { err = errRefused }()`, "err == nil")),
	noRun(startCase("startnumber", "", `var count int
	set := func() { count = 5 }
	set()`, "count == 0")),
	noRun(startCase("startonce", "", `var found bool
	var once sync.Once
	once.Do(func() { found = true })`, "!found")),
	noRun(startCase("startwith", "", `var found bool
	with(func() { found = true })`, "!found")),
	noRun(startCase("startinner", "", `var found bool
	func() { func() { found = true }() }()`, "!found")),
	noRun(startCase("startreader", "", `var err error
	isNil := func() bool {
		if err == nil {
			os.Open(name)
		}
		return false
	}
	err = errRefused`, "isNil()")),
	// The same, but gotcha does not know that the literal always runs.
	startCase("startwalk", "", `var found bool
	_ = filepath.WalkDir(name, func(string, os.DirEntry, error) error { found = true; return filepath.SkipAll })`, "!found"),
	startCase("startwalkerror", "", `var err error
	_ = filepath.WalkDir(name, func(string, os.DirEntry, error) error { err = errRefused; return filepath.SkipAll })`, "err == nil"),
	startCase("startwrapper", "", `var found bool
	around(func() { found = true })`, "!found"),
	startCase("startgroup", "", `var found bool
	var group sync.WaitGroup
	group.Add(1)
	go func() { defer group.Done(); found = true }()
	group.Wait()`, "!found"),
	startCase("startchannel", "", `found := false
	done := make(chan struct{})
	go func() { defer close(done); found = true }()
	<-done`, "!found"),
	startCase("startloop", "", `var found bool
	for range 2 {
		func() { found = true }()
	}`, "!found"),
	startCase("startlastdefer", "", `var found bool
	defer func() {
		if !found {
			os.Open(name)
		}
	}()
	defer func() { found = true }()`, "len(name) < 0"),
	startCase("startdefer", "", `var found bool
	func() { defer func() { found = true }() }()`, "!found"),
	// The literal does not run, but gotcha does not know this.
	unproven(startCase("starteach", "file", `var found bool
	each(name, func(rune) { found = true })`, "!found")),
	unproven(startCase("starteacherror", "file", `var err error
	each(name, func(rune) { err = errRefused })`, "err == nil")),
	// The code shows a run in which the literal does not assign the variable, or does not run before.
	startCase("startway", "file", `var found bool
	func() {
		if isOther {
			found = true
		}
	}()`, "!found"),
	startCase("startcondition", "file", `found := false
	set := func() { found = true }
	if isOther {
		set()
	}`, "!found"),
	startCase("startbefore", "file", `var err error
	defer func() { err = errRefused }()`, "err == nil"),
	// The literal gives the necessary value.
	startCase("startresult", "file", `var err error
	with(func() { _, err = os.Stat(name) })`, "err == nil"),
	startCase("startnamed", "file", `defer func() {
		if result == nil {
			os.Open(name)
		}
	}()
	if _, result = os.Stat(name); result != nil {
		return result
	}`, "len(name) < 0"),
}

// TestStartValue checks the findings that need the value of a variable from before a function literal that assigns it.
func TestStartValue(t *testing.T) {
	t.Parallel()
	checkPaths(t, startValueCases)
}
