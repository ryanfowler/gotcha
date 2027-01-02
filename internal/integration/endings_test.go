package integration

import (
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// endingRules has code for one rule each. The code has a bug if STOP returns. The form of the call that is STOP must not change what the
// rules find.
var endingRules = []struct{ rule, code string }{
	{report.RuleUseAfterError, `
	u, err := find(name)
	if err != nil {
		STOP
	}
	fmt.Println(u.name)`},
	{report.RuleResourceLeak, `
	f, err := os.Open(name)
	if err != nil {
		return
	}
	if name == "a" {
		STOP
		return
	}
	f.Close()`},
	{report.RuleHTTPBodyLeak, `
	resp, err := http.Get(name)
	if err != nil {
		return
	}
	if resp.StatusCode != 200 {
		STOP
		return
	}
	resp.Body.Close()`},
	{report.RuleGoroutineLeak, `
	ch := make(chan int)
	go func() { ch <- 1 }()
	if name == "a" {
		STOP
		return
	}
	<-ch`},
	{report.RuleSelfDeadlock, `
	mu.Lock()
	if name == "a" {
		STOP
		mu.Lock()
	}
	mu.Unlock()`},
	{report.RuleGoroutineRace, `
	n := 0
	done := make(chan bool)
	go func() { n++; close(done) }()
	if name == "a" {
		STOP
	} else {
		<-done
	}
	n++`},
}

// missedForms has forms that do not end the run, but for which the rule has no finding. It is not sure enough about these calls.
var missedForms = map[string]bool{
	report.RuleUseAfterError + `: none{}.Fatal("x")`:                        true,
	report.RuleUseAfterError + `: var n logx.Logger = none{}; n.Fatal("x")`: true,
	report.RuleUseAfterError + `: if s.strict { l.Fatal("x") }`:             true,
	report.RuleUseAfterError + `: defer l.Fatal("x")`:                       true,
	report.RuleGoroutineRace + `: logx.Try(l)`:                              true,
}

const endingLibrary = `package logx

import "log"

type Logger interface {
	Fatal(...any)
	Warn(...any)
}

type logger struct{}

func (logger) Fatal(args ...any) { log.Fatal(args...) }
func (logger) Warn(args ...any)  { log.Print(args...) }

func New() Logger { return logger{} }

func Die(l Logger, msg string) { l.Fatal(msg) }

func DieIf(l Logger, quit bool) {
	if quit {
		l.Fatal("quit")
	}
}

// Try continues after the panic.
func Try(l Logger) {
	defer func() { _ = recover() }()
	l.Warn("try")
	panic("no data")
}
`

// TestEndOfRun tests that all rules know the calls that end the run.
func TestEndOfRun(t *testing.T) {
	t.Parallel()
	checkForms(t, endingLibrary, []string{
		`log.Fatal("x")`,
		`l.Fatal("x")`,
		`s.log.Fatal("x")`,
		`t.Fatal("x")`,
		`tb.Fatal("x")`,
		`logx.New().Fatal("x")`,
		`logx.Die(l, "x")`,
		`s.die()`,
		`die := l.Fatal; die("x")`,
		`die := log.Fatal; die("x")`,
	}, []string{
		`l.Warn("x")`,
		`warn := l.Warn; warn("x")`,
		`logx.Try(l)`,
		`none{}.Fatal("x")`,
		`var n logx.Logger = none{}; n.Fatal("x")`,
		`if s.strict { l.Fatal("x") }`,
		`logx.DieIf(l, s.strict)`,
		`_ = l.Fatal`,
		`defer l.Fatal("x")`,
	})
}

// endingPackage is the start of each package with the code of a rule.
const endingPackage = `package p

import (
	"errors"

	"example.com/demo/logx"
)

type server struct {
	log    logx.Logger
	strict bool
}

func (s *server) die() { s.log.Fatal("x") }

type user struct{ name string }

func find(name string) (*user, error) {
	if name == "" {
		return nil, errors.New("no name")
	}
	return &user{name}, nil
}
`

// checkForms tests each code of endingRules with each form of STOP. ending has the forms that end the run.
func checkForms(t *testing.T, library string, ending, returning []string) {
	t.Helper()
	files := map[string]string{"go.mod": "module example.com/demo\n\ngo 1.24\n", "logx/logx.go": library}
	want := make(map[string]bool)
	names := make(map[string]string) // the rule and the form for each file
	// The two groups are in different packages, so that a type of one package does not change the other.
	for group, forms := range map[string][]string{"ending": ending, "returning": returning} {
		for _, rule := range endingRules {
			dir := group + "/" + rule.rule
			files[dir+"/p.go"] = endingPackage
			if group == "returning" {
				files[dir+"/none.go"] = "package p\n\ntype none struct{}\n\nfunc (none) Fatal(...any) {}\nfunc (none) Warn(...any)  {}\n"
			}
			for i, form := range forms {
				file := fmt.Sprintf("%s/form%d.go", dir, i)
				files[file] = fmt.Sprintf(`package p

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"sync"
	"testing"

	"example.com/demo/logx"
)

var (
	_ = fmt.Sprint
	_ = log.Print
	_ = http.Get
	_ = os.Open
	_ = logx.New
)

func F%d(s *server, l logx.Logger, t *testing.T, tb testing.TB, mu *sync.Mutex, name string) {%s
}
`, i, strings.ReplaceAll(rule.code, "STOP", form))
				names[file] = rule.rule + ": " + form
				want[file] = group == "returning" && !missedForms[names[file]]
			}
		}
	}
	rep := clitest.JSONReportIn(t, clitest.WriteModule(t, files), "--enable=all", "--confidence=likely", "--include-tests", "./...")
	got := make(map[string]bool)
	for _, f := range rep.Findings {
		parts := strings.Split(filepath.ToSlash(f.File), "/")
		file := strings.Join(parts[max(0, len(parts)-3):], "/")
		if strings.HasPrefix(names[file], f.Rule+": ") {
			got[file] = true
		}
	}
	for _, file := range slices.Sorted(maps.Keys(names)) {
		if got[file] != want[file] {
			t.Errorf("%s: finding %t, want %t", names[file], got[file], want[file])
		}
	}
}
