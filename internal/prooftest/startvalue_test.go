package prooftest

import (
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// startCase returns a case that opens a file, and forgets it, if condition is true after assign. The code of assign has a function literal
// that possibly changes the variable of the condition. shows is "file" if the condition is true in the real run.
func startCase(name, shows, assign, condition string) pathCase {
	return pathCase{name: name, rule: report.RuleResourceLeak, shows: shows, code: `
var isOther bool

var errRefused = errors.New("refused")

func demo() {
	used.Do(func() {})
	_ = Run(".")
}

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

func safe(f func()) {
	defer func() { recover() }()
	f()
}

var used sync.Once

func setTrue(p *bool) { *p = true }

func setFalse(p *bool) { *p = false }

func setAgain(p *bool) { setTrue(p) }

func setLong(p *bool, name string) {
	if len(name) < 10 {
		return
	}
	*p = true
}

func setError(p *error) { *p = errRefused }

type mark bool

func (m *mark) set() { *m = true }

// Set shows that other code gives the variable its value.
func Set(other bool) { isOther = other }
`}
}

// startValueCases have a condition that needs the value of a variable from before a function literal that assigns it. The finding goes away if
// the literal surely runs before, and has an assumption if it possibly does.
var startValueCases = []pathCase{
	// The literal always runs before the condition, and always assigns the variable.
	noRun(startCase("startdirect", "", `var found bool
	func() { found = true }()`, "!found")),
	noRun(startCase("startfalse", "", `found := false
	func() { found = true }()`, "!found")),
	noRun(startCase("starterror", "", `var err error
	func() { err = errRefused }()`, "err == nil")),
	noRun(startCase("startresult", "", `func() { result = io.EOF }()`, "result == nil")),
	noRun(startCase("startnumber", "", `var count int
	set := func() { count = 5 }
	set()`, "count == 0")),
	noRun(startCase("startonce", "", `var found bool
	var once sync.Once
	once.Do(func() { found = true })`, "!found")),
	noRun(startCase("startwith", "", `var found bool
	with(func() { found = true })`, "!found")),
	// The same, but gotcha does not know this.
	startCase("startwalk", "", `var found bool
	_ = filepath.WalkDir(name, func(string, os.DirEntry, error) error { found = true; return filepath.SkipAll })`, "!found"),
	startCase("startwalkerror", "", `var err error
	_ = filepath.WalkDir(name, func(string, os.DirEntry, error) error { err = errRefused; return filepath.SkipAll })`, "err == nil"),
	startCase("startwrapper", "", `var found bool
	around(func() { found = true })`, "!found"),
	startCase("startinner", "", `var found bool
	func() { func() { found = true }() }()`, "!found"),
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
	startCase("startdefer", "", `var found bool
	func() { defer func() { found = true }() }()`, "!found"),
	startCase("startsame", "", `var ok bool
	if isOther {
		func() { ok = true }()
	}`, "isOther && !ok"),
	startCase("startmany", "", "var found bool\n"+strings.Repeat("\tdefer func() { found = true }()\n", 16)+"\tfunc() { found = true }()", "!found"),
	startCase("startreader", "", `var ok bool
	show := func() bool {
		if !ok {
			os.Open(name)
		}
		return false
	}
	ok = true`, "show()"),
	// The literal does not run before the condition, or not to its end.
	unproven(startCase("starteach", "file", `var found bool
	each(name, func(rune) { found = true })`, "!found")),
	unproven(startCase("starteacherror", "file", `var err error
	each(name, func(rune) { err = errRefused })`, "err == nil")),
	unproven(startCase("startway", "file", `var found bool
	func() {
		if isOther {
			found = true
		}
	}()`, "!found")),
	unproven(startCase("startcondition", "file", `found := false
	set := func() { found = true }
	if isOther {
		set()
	}`, "!found")),
	unproven(startCase("startpanic", "file", `var found bool
	defer func() {
		recover()
		if !found {
			os.Open(name)
		}
	}()
	func() {
		if name == "." {
			panic("stop")
		}
		found = true
	}()`, "len(name) < 0")),
	unproven(startCase("startsafe", "file", `var found bool
	safe(func() {
		if name == "." {
			panic("stop")
		}
		found = true
	})`, "!found")),
	unproven(startCase("startindex", "file", `var found bool
	var list []int
	safe(func() { _ = list[len(name)]; found = true })`, "!found")),
	unproven(startCase("startusedonce", "file", `var found bool
	used.Do(func() { found = true })`, "!found")),
	unproven(startCase("startonceloop", "file", `var once sync.Once
	for i := range 2 {
		var found bool
		once.Do(func() { found = true })
		if !found && i == 1 {
			os.Open(name)
		}
	}`, "len(name) < 0")),
	// No literal assigns the variable before the condition, or the literal gives the necessary value.
	startCase("startbefore", "file", `var err error
	defer func() { err = errRefused }()`, "err == nil"),
	startCase("startagain", "file", `var found bool
	func() { found = true }()
	found = false`, "!found"),
	startCase("startsuccess", "file", `var err error
	with(func() { _, err = os.Stat(name) })`, "err == nil"),
	startCase("startnamed", "file", `defer func() {
		if result == nil {
			os.Open(name)
		}
	}()
	if _, result = os.Stat(name); result != nil {
		return result
	}`, "len(name) < 0"),
	// A function that gets the address surely changes the value before the condition.
	startCase("pointerset", "", `found := false
	setTrue(&found)`, "!found"),
	startCase("pointernested", "", `var found bool
	setAgain(&found)`, "!found"),
	startCase("pointererror", "", `var err error
	setError(&err)`, "err == nil"),
	startCase("pointermethod", "", `var found mark
	found.set()`, "!found"),
	startCase("pointerboth", "", `var found bool
	if isOther {
		setTrue(&found)
	} else {
		setAgain(&found)
	}`, "!found"),
	startCase("pointerloop", "", `found := false
	for i := 0; ; i++ {
		found = false
		setTrue(&found)
		if i == 1 {
			break
		}
	}`, "!found"),
	// It does not, or the variable gets the value again, or other code possibly gives it each value.
	startCase("pointerlong", "file", `var found bool
	setLong(&found, name)`, "!found"),
	startCase("pointercondition", "file", `var found bool
	if isOther {
		setTrue(&found)
	}`, "!found"),
	startCase("pointerfalse", "file", `var found bool
	setTrue(&found)
	setFalse(&found)`, "!found"),
	startCase("pointerassign", "file", `var found bool
	setTrue(&found)
	found = false`, "!found"),
	startCase("pointerdefer", "file", `var found bool
	defer setTrue(&found)`, "!found"),
	startCase("pointerscan", "file", `var found bool
	fmt.Sscan("false", &found)`, "!found"),
}

// TestStartValue checks the findings that need the value of a variable from before a function literal that assigns it.
func TestStartValue(t *testing.T) {
	t.Parallel()
	checkPaths(t, startValueCases)
}
