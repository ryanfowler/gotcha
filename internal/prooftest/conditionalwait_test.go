package prooftest

import (
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// conditionalWaitCases have a goroutine that waits only in some runs. It can return before the wait.
var conditionalWaitCases = []pathCase{
	{name: "sendafterreturn", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() { run(context.Background(), ".") }

func run(ctx context.Context, name string) error {
	ctx, cancel := context.WithTimeout(ctx, time.Millisecond)
	defer cancel()
	out := make(chan string)
	go func() {
		time.Sleep(20 * time.Millisecond)
		info, err := os.Stat(name)
		if err != nil {
			return
		}
		out <- info.Name()
	}()
	select {
	case <-out:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
`},
	{name: "sendoneachway", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() { run(false) }

func run(ok bool) error {
	out := make(chan error)
	go func() {
		if _, err := os.Stat("."); err != nil {
			out <- err
			return
		}
		out <- nil
	}()
	if !ok {
		return nil
	}
	return <-out
}
`},
	{name: "receiveafterreturn", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() { run(false) }

func run(ok bool) {
	in := make(chan int)
	go func() {
		if _, err := os.Stat("."); err != nil {
			return
		}
		<-in
	}()
	if !ok {
		return
	}
	close(in)
}
`},
	{name: "workerwithreturn", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() { run(false) }

func run(ok bool) {
	in := make(chan int)
	go func() {
		for v := range in {
			if v == 3 {
				return
			}
		}
	}()
	if !ok {
		return
	}
	close(in)
}
`},
	// The caller waits for the goroutine that sends an error, but a different goroutine also sends one.
	{name: "errorofother", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() {
	for range 40 {
		run()
	}
}

func run() error {
	out, errs := make(chan string), make(chan error, 1)
	go func() {
		info, err := os.Stat(".")
		if err != nil {
			return
		}
		out <- info.Name()
	}()
	go func() { errs <- errors.New("stopped") }()
	time.Sleep(20 * time.Millisecond) // both goroutines are ready
	select {
	case err := <-errs:
		return err
	case <-out:
		return <-errs
	}
}
`},
	// The goroutine sends an error and does not get to the wait.
	{name: "errorofsender", code: `
func demo() { run("."); run("none") }

func run(name string) error {
	out, errs := make(chan string), make(chan error)
	go func() {
		info, err := os.Stat(name)
		if err != nil {
			errs <- err
			return
		}
		out <- info.Name()
	}()
	select {
	case <-out:
		return nil
	case err := <-errs:
		return err
	}
}
`},
	{name: "errorofreceiver", code: `
func demo() { run("."); run("none") }

func run(name string) error {
	held, release, errs := make(chan bool), make(chan bool), make(chan error, 1)
	go func() {
		if _, err := os.Stat(name); err != nil {
			errs <- err
			return
		}
		close(held)
		<-release
	}()
	select {
	case <-held:
	case err := <-errs:
		return err
	}
	close(release)
	return nil
}
`},
	// The goroutine waits only after its caller gives it a job.
	{name: "worker", code: `
func demo() { run(nil); run([]int{1}) }

func run(list []int) int {
	jobs, results := make(chan int), make(chan int)
	defer close(jobs)
	go func() {
		for job := range jobs {
			results <- job + 1
		}
	}()
	if len(list) == 0 {
		return 0
	}
	jobs <- list[0]
	return <-results
}
`},
	// The goroutine and its caller examine the same value.
	{name: "samecondition", code: `
func demo() { run(false); run(true) }

func run(ok bool) {
	out := make(chan int)
	go func() {
		if ok {
			out <- 1
		}
	}()
	if ok {
		<-out
	}
}
`},
	{name: "samefield", rule: report.RuleGoroutineLeak, code: `
type server struct{ on bool }

func demo() { run(&server{}); run(&server{on: true}) }

func run(s *server) {
	out := make(chan int)
	go func() {
		if s.on {
			out <- 1
		}
	}()
	if s.on {
		<-out
	}
}
`},
	{name: "sameargument", code: `
func demo() { run(0); run(1) }

func run(n int) {
	out := make(chan int)
	go sendIf(n > 0, out)
	if n > 0 {
		<-out
	}
}

func sendIf(ok bool, out chan int) {
	if ok {
		out <- 1
	}
}
`},
	{name: "samenumber", rule: report.RuleGoroutineLeak, code: `
func demo() { run(0); run(1) }

func run(n int) {
	out := make(chan int)
	go sendCount(n, out)
	if n >= 1 {
		<-out
	}
}

func sendCount(n int, out chan int) {
	if n > 0 {
		out <- n
	}
}
`},
	// The number 0 fulfills the condition of the goroutine, and the conditions on the way to the return.
	{name: "returnif", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() { Run(0) }

func work(n int, ch chan int) {
	if n < 5 {
		ch <- n
	}
}

func Run(a int) int {
	ch := make(chan int)
	go work(a, ch)
	if a < 3 {
		return 0
	}
	if a < 5 {
		return <-ch
	}
	return 1
}
`},
	{name: "returnelse", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() { Run(0) }

func work(n int, ch chan int) {
	if n < 5 {
		ch <- n
	}
}

func Run(a int) int {
	ch := make(chan int)
	go work(a, ch)
	if a >= 3 {
		if a < 5 {
			return <-ch
		}
	} else {
		return 0
	}
	return 1
}
`},
	{name: "returnlast", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() { Run(0) }

func work(n int, ch chan int) {
	if n < 5 {
		ch <- n
	}
}

func Run(a int) int {
	ch := make(chan int)
	go work(a, ch)
	if a >= 3 {
		return <-ch
	}
	if a > 1 {
		return <-ch
	}
	return 0
}
`},
}

func TestConditionalWaitPaths(t *testing.T) {
	t.Parallel()
	checkPaths(t, conditionalWaitCases)
}

// TestConditionalWaitAssumptions checks that a finding names the conditions on the way to its return, and no other ones. The goroutine compares
// two parameters, so it is not clear if its condition excludes the ones of the caller.
func TestConditionalWaitAssumptions(t *testing.T) {
	t.Parallel()
	const start = `package demo

func work(n, limit int, ch chan int) {
	if n < limit {
		ch <- n
	}
}

func Run(a, limit int) int {
	ch := make(chan int)
	go work(a, limit, ch)
`
	for _, tc := range []struct{ name, code, says, open string }{
		{"return in the if side", `	if a < 3 {
		return 0
	}
	if a < 5 {
		return <-ch
	}
	return 1
}
`, "returns at demo.go:13", "The condition at demo.go:12 can be true at this time."},
		{"return in the else side", `	if a >= 3 {
		if a < 5 {
			return <-ch
		}
	} else {
		return 0
	}
	return 1
}
`, "returns at demo.go:17", "The condition at demo.go:12 can be false at this time."},
		{"two conditions", `	if a >= 3 {
		return <-ch
	}
	if a > 1 {
		return <-ch
	}
	return 0
}
`, "returns at demo.go:18", "The condition at demo.go:12 can be false at this time. The condition at demo.go:15 can be false at this time."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := clitest.WriteModule(t, map[string]string{"demo.go": start + tc.code})
			findings := clitest.JSONReportIn(t, dir, "--enable=goroutine-leak", "./...").Findings
			if len(findings) != 1 {
				t.Fatalf("%d findings, want 1: %+v", len(findings), findings)
			}
			if f := findings[0]; !strings.Contains(f.Message, tc.says) || strings.Join(f.Assumptions, " ") != tc.open {
				t.Errorf("%q with the assumptions %q, want %q and %q", f.Message, f.Assumptions, tc.says, tc.open)
			}
		})
	}
}
