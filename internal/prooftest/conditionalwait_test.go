package prooftest

import (
	"testing"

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
}

func TestConditionalWaitPaths(t *testing.T) {
	t.Parallel()
	checkPaths(t, conditionalWaitCases)
}
