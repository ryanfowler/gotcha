package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// afterCheck returns a case that opens a file, and forgets it, only if check gives no error. condition is around the call of the function.
func afterCheck(name, shows, value, condition, check string) pathCase {
	return pathCase{name: name, rule: report.RuleResourceLeak, shows: shows, code: `
var file, mode, level = ` + value + `, "", 0

var errRefused = errors.New("refused")

func demo() { Run() }

func Run() {
	if ` + condition + ` {
		add(file)
	}
}

func add(name string) error {
	if err := check(name); err != nil {
		return err
	}
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := f.Stat(); err == nil {
		return errors.New("exists")
	}
	return f.Close()
}

// Set shows that other code gives the variables their values.
func Set(newFile, newMode string, newLevel int) { file, mode, level = newFile, newMode, newLevel }
` + check}
}

// noRun returns the case without a finding: no run gets to the code after the call of check.
func noRun(tc pathCase) pathCase {
	tc.rule = ""
	return tc
}

// failingCallCases have a function that gives an error in each run, or that only seems to do this.
var failingCallCases = []pathCase{
	noRun(afterCheck("failsalways", "", `"."`, `file != ""`, `
func check(string) error { return errRefused }
`)),
	noRun(afterCheck("failsnew", "", `"."`, `file != ""`, `
func check(name string) error {
	if name == "x" {
		return errors.New("x")
	}
	return fmt.Errorf("refused: %s", name)
}
`)),
	noRun(afterCheck("failsthrough", "", `"."`, `file != ""`, `
func check(name string) error {
	if err := refuse(name); err != nil {
		return err
	}
	return nil
}

func refuse(string) error { return errRefused }
`)),
	noRun(afterCheck("failsconditions", "", `"."`, `file != ""`, `
func check(name string) error {
	if name == "x" {
		return errors.New("x")
	}
	if name != "x" {
		return errRefused
	}
	return nil
}
`)),
	noRun(afterCheck("failsbool", "", `"."`, `isSupported()`, `
func isSupported() bool { return false }

func check(string) error { return nil }
`)),
	afterCheck("failsvariable", "file", `"."`, `level == 0`, `
var check = func(string) error { return errRefused }

func init() { check = func(string) error { return nil } }
`),
	afterCheck("failssentinel", "file", `"."`, `level == 0`, `
func init() { errRefused = nil }

func check(string) error { return errRefused }
`),
	afterCheck("failspointer", "file", `"."`, `level == 0`, `
func init() { clear(&errRefused) }

func clear(err *error) { *err = nil }

func check(string) error { return errRefused }
`),
	afterCheck("failsdefer", "file", `"."`, `level == 0`, `
func check(string) (err error) {
	defer func() { err = nil }()
	return errRefused
}
`),
	afterCheck("failsrecover", "file", `"."`, `level == 0`, `
func check(name string) error {
	defer func() { _ = recover() }()
	if name == "." {
		panic("a directory")
	}
	return errRefused
}
`),
	afterCheck("failslater", "file", `"."`, `level == 0`, `
func check(name string) error {
	for i := range 3 {
		if i == len(name) {
			return nil
		}
	}
	return errRefused
}
`),
	afterCheck("failsfield", "file", `"."`, `level == 0`, `
type checker struct{ err error }

func (c *checker) set(err error) { c.err = err }

func check(string) error {
	c := &checker{err: errRefused}
	c.set(nil)
	return c.err
}
`),
	afterCheck("failsliteral", "file", `"."`, `level == 0`, `
func check(name string) error {
	var err error
	each(name, func(r rune) {
		if err == nil && r == '/' {
			err = errRefused
		}
	})
	return err
}

func each(name string, visit func(rune)) {
	for _, r := range name {
		visit(r)
	}
}
`),
	afterCheck("failsownliteral", "file", `"."`, `level == 0`, `
func check(name string) (err error) {
	refuse := func() { err = errRefused }
	if name == "" {
		refuse()
	}
	return err
}
`),
	afterCheck("failsinnerliteral", "file", `"."`, `level == 0`, `
func check(name string) error {
	var err error
	result := func() error {
		if err != nil {
			return err
		}
		return nil
	}
	if name == "" {
		err = errRefused
	}
	return result()
}
`),
	afterCheck("failsflag", "file", `"."`, `level == 0`, `
func check(name string) error {
	found := false
	each(name, func(r rune) { found = true })
	if !found {
		return nil
	}
	return errRefused
}

func each(name string, visit func(rune)) {
	for _, r := range name {
		if r == '/' {
			visit(r)
		}
	}
}
`),
	afterCheck("failsflagset", "file", `"."`, `level == 0`, `
func check(name string) error {
	var found bool
	each(name, func(r rune) { found = true })
	if !found {
		return nil
	}
	return errRefused
}

func each(name string, visit func(rune)) {
	for _, r := range name {
		if r == '/' {
			visit(r)
		}
	}
}
`),
	afterCheck("failsloop", "file", `"."`, `level == 0`, `
func check(name string) error {
	for i, r := range name {
		if r == '/' {
			continue
		}
		if i == 0 {
			break
		}
		return errRefused
	}
	return nil
}
`),
	afterCheck("failsswitch", "file", `"."`, `level == 0`, `
func check(name string) error {
	for {
		switch name {
		case "":
			return errRefused
		case ".":
			return nil
		default:
			name = name[1:]
		}
	}
}
`),
	afterCheck("failsmutual", "file", `"."`, `level == 0`, `
func check(name string) error {
	if name == "" {
		return errRefused
	}
	return checkRest(name[1:])
}

func checkRest(name string) error {
	if name == "" {
		return nil
	}
	return check(name[1:])
}
`),
	afterCheck("failsonce", "file", `"."`, `level == 0`, `
func check(name string) error {
	err := try(name, 0)
	if err != nil {
		err = try(name, 1)
	}
	return err
}

func try(name string, count int) error {
	if count == 0 {
		return errRefused
	}
	return nil
}
`),
	afterCheck("failspanic", "file", `"."`, `level == 0`, `
func check(name string) (err error) {
	defer func() {
		if recover() != nil {
			err = nil
		}
	}()
	mustBeEmpty(name)
	return errRefused
}

func mustBeEmpty(name string) {
	if name != "" {
		panic("not empty")
	}
}
`),
	afterCheck("failsnamed", "file", `"."`, `level == 0`, `
func check(name string) (err error) {
	err = errRefused
	if name == "." {
		err = nil
	}
	return
}
`),
	{name: "failsnotfound", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { Run(".") }

func Run(name string) {
	var found bool
	each(name, func(rune) { found = true })
	if !found {
		os.Open(name)
	}
}

func each(name string, visit func(rune)) {
	for _, r := range name {
		if r == '/' {
			visit(r)
		}
	}
}
`},
	{name: "failsnoerror", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { Run(".") }

func Run(name string) {
	var err error
	each(name, func(rune) { err = errors.New("a slash") })
	if err == nil {
		os.Open(name)
	}
}

func each(name string, visit func(rune)) {
	for _, r := range name {
		if r == '/' {
			visit(r)
		}
	}
}
`},
	{name: "failsuntil", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { Run(".") }

func Run(name string) {
	var done bool
	for !done {
		each(name, func(rune) { done = true })
	}
	os.Open(name)
}

func each(name string, visit func(rune)) {
	for _, r := range name {
		visit(r)
	}
}
`},
}

// TestFailingCall checks that there is no finding in code that no run gets to, because an earlier call always gives an error.
func TestFailingCall(t *testing.T) {
	t.Parallel()
	checkPaths(t, failingCallCases)
}
