package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// runCommandRule checks the functions of code, which can use the functions of the package run.
func runCommandRule(t *testing.T, code string) {
	t.Helper()
	runFiles(t, report.RuleResourceLeak, map[string]string{
		"example.com/run/run.go": `package run

import (
	"errors"
	"io"
	"os/exec"
)

func Output(c *exec.Cmd) (io.ReadCloser, error) { return c.StdoutPipe() }

func Begin(c *exec.Cmd) (io.ReadCloser, error) {
	out, err := c.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := c.Start(); err != nil {
		return nil, err
	}
	return out, nil
}

func BeginIf(c *exec.Cmd, start bool) (io.ReadCloser, error) {
	out, err := c.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if start {
		if err := c.Start(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func StartIf(c *exec.Cmd, start bool) error {
	if !start {
		return nil
	}
	return c.Start()
}

// StartChecked gives an error before the start, and the pipe is then open.
func StartChecked(c *exec.Cmd) error {
	if c.Dir == "" {
		return errors.New("no directory")
	}
	return c.Start()
}

func WaitThenStart(c *exec.Cmd) error {
	c.Wait()
	return c.Start()
}

func StartThenWait(c *exec.Cmd) error {
	if err := c.Start(); err != nil {
		return err
	}
	return c.Wait()
}

// StartOrWait does only one of the two.
func StartOrWait(c *exec.Cmd) {
	if c.Process == nil {
		c.Start()
		return
	}
	c.Wait()
}

func Look(c *exec.Cmd) { println(c.Path) }

func Start(c *exec.Cmd) error { return c.Start() }

// StartTwice always gives the error of the second call, and the pipe is then open.
func StartTwice(c *exec.Cmd) error {
	if err := c.Start(); err != nil {
		return err
	}
	return c.Start()
}

func StartAsync(c *exec.Cmd) { go c.Start() }

func WaitFunc(c *exec.Cmd) func() error { return c.Wait }

// StartMaybe removes the error that tells that the command did not start.
func StartMaybe(c *exec.Cmd, start bool) (err error) {
	defer func() { err = nil }()
	if !start {
		return errors.New("skipped")
	}
	return c.Start()
}

// StartNewError makes an error after the start.
func StartNewError(c *exec.Cmd) (err error) {
	defer func() { err = errors.Join(err, c.Process.Release()) }()
	return c.Start()
}

// StartRecovers gives no error after a panic.
func StartRecovers(c *exec.Cmd, prepare func()) error {
	defer func() { recover() }()
	prepare()
	return c.Start()
}

func WaitRecovers(c *exec.Cmd, prepare func()) {
	defer func() { recover() }()
	prepare()
	c.Wait()
}

func WaitDeferred(c *exec.Cmd, read func()) {
	defer c.Wait()
	read()
}

// StartTwoErrors gives the error of the start as its last result.
func StartTwoErrors(c *exec.Cmd, start bool) (other, err error) {
	if !start {
		return nil, errors.New("skipped")
	}
	return nil, c.Start()
}

func RunThenStart(a, b *exec.Cmd) error {
	if err := b.Start(); err != nil {
		return err
	}
	return a.Run()
}

// TryStart gives no sign of a start.
func TryStart(c *exec.Cmd, start bool) {
	if start {
		c.Start()
	}
}

func TryStartRecovers(c *exec.Cmd, prepare func()) {
	defer func() { recover() }()
	prepare()
	c.Start()
}

// StartLoop gives the error of its second start, and the pipe is then open.
func StartLoop(c *exec.Cmd) error {
	for range 2 {
		if err := c.Start(); err != nil {
			return err
		}
	}
	return nil
}

func LookTwice(a, b *exec.Cmd) { println(a.Path, b.Path) }

// TryDown and TryUp call each other, and only TryDown starts the command.
func TryDown(c *exec.Cmd, n int) {
	if n == 0 {
		c.Start()
		return
	}
	TryUp(c, n-1)
}

func TryUp(c *exec.Cmd, n int) {
	if n > 0 {
		TryDown(c, n-1)
	}
}

// PassUp comes before the function that starts the command.
func PassUp(c *exec.Cmd, n int) {
	if n > 0 {
		PassDown(c, n-1)
	}
}

func PassDown(c *exec.Cmd, n int) {
	if n == 0 {
		c.Start()
		return
	}
	PassUp(c, n-1)
}

// StartAgain possibly gives the error of a second start, because StartBack calls it.
func StartAgain(c *exec.Cmd, n int) error {
	if n > 0 {
		StartBack(c, n-1)
	}
	return c.Start()
}

func StartBack(c *exec.Cmd, n int) {
	if n > 0 {
		StartAgain(c, n-1)
	}
}

func LookDown(c *exec.Cmd, n int) {
	if n > 0 {
		LookUp(c, n-1)
	}
}

func LookUp(c *exec.Cmd, n int) { LookDown(c, n-1) }

func Keep(f func() error) {}
`,
		"example.com/p/p.go": `package p

import (
	"errors"
	"fmt"
	"os/exec"
	"sync"
	"testing"

	"example.com/run"
)

var (
	_    sync.WaitGroup
	_    fmt.Stringer
	_    = errors.As
	_    testing.TB
	kept func() error
	last struct{ cmd *exec.Cmd }
)
` + code,
	}, "example.com/p")
}

// TestCommandFunctionCycles has variables that get their own value. The search for the calls of a function must end.
func TestCommandFunctionCycles(t *testing.T) {
	t.Parallel()
	runCommandRule(t, `
func BadOneVariable(cmd *exec.Cmd) error {
	out, err := run.Begin(cmd) // want "the reader from Begin is not closed"
	if err != nil {
		return err
	}
	w := cmd.Wait
	p := &w
	*p = *p
	_ = func() { _ = w }
	out.Read(nil)
	return nil
}

func BadTwoVariables(cmd *exec.Cmd) error {
	out, err := run.Begin(cmd) // want "the reader from Begin is not closed"
	if err != nil {
		return err
	}
	a := cmd.Wait
	b := a
	_ = func() { a, b = b, a }
	a = b
	b = a
	out.Read(nil)
	return nil
}

func BadCallsItself(cmd *exec.Cmd, n int) error {
	out, err := run.Begin(cmd) // want "the reader from Begin is not closed"
	if err != nil {
		return err
	}
	var again func(n int)
	again = func(n int) {
		if n > 0 {
			again(n - 1)
			return
		}
		cmd.String()
	}
	again(n)
	out.Read(nil)
	return nil
}
`)
}

// TestCommandWaitIsCalled checks that only a call of a function that waits is a wait.
func TestCommandWaitIsCalled(t *testing.T) {
	t.Parallel()
	runCommandRule(t, `
func BadUnused(cmd *exec.Cmd) error {
	out, err := run.Begin(cmd) // want "the reader from Begin is not closed"
	if err != nil {
		return err
	}
	_ = cmd.Wait
	out.Read(nil)
	return nil
}

func BadCompared(cmd *exec.Cmd) bool {
	out, err := run.Begin(cmd) // want "the reader from Begin is not closed"
	if err != nil {
		return false
	}
	wait := cmd.Wait
	out.Read(nil)
	return wait != nil
}

func BadStored(cmd *exec.Cmd) error {
	out, err := run.Begin(cmd) // want "the reader from Begin is not closed"
	if err != nil {
		return err
	}
	kept = cmd.Wait
	out.Read(nil)
	return nil
}

func BadPassed(cmd *exec.Cmd) error {
	out, err := run.Begin(cmd) // want "the reader from Begin is not closed"
	if err != nil {
		return err
	}
	run.Keep(cmd.Wait)
	out.Read(nil)
	return nil
}

func BadReplaced(cmd, other *exec.Cmd) error {
	out, err := run.Begin(cmd) // want "the reader from Begin is not closed"
	if err != nil {
		return err
	}
	wait := cmd.Wait
	p := &wait
	*p = other.Wait
	out.Read(nil)
	return (*p)()
}

// WaitFunc only gives the function.
func BadFuncOfHelper(cmd *exec.Cmd) error {
	out, err := run.Begin(cmd) // want "the reader from Begin is not closed"
	if err != nil {
		return err
	}
	_ = run.WaitFunc(cmd)
	out.Read(nil)
	return nil
}

func GoodCaptured(cmd *exec.Cmd) error {
	out, err := run.Begin(cmd)
	if err != nil {
		return err
	}
	wait := func() error { return cmd.Wait() }
	defer func() { wait() }()
	out.Read(nil)
	return nil
}

func GoodCleanup(t *testing.T, cmd *exec.Cmd) {
	out, err := run.Begin(cmd)
	if err != nil {
		return
	}
	t.Cleanup(func() { cmd.Wait() })
	out.Read(nil)
}

func GoodWaitGroup(wg *sync.WaitGroup, cmd *exec.Cmd) {
	out, err := run.Begin(cmd)
	if err != nil {
		return
	}
	wg.Go(func() { cmd.Wait() })
	out.Read(nil)
}

// The caller gets the function that waits.
func GoodReturned(cmd *exec.Cmd) (func() error, error) {
	out, err := run.Begin(cmd)
	if err != nil {
		return nil, err
	}
	out.Read(nil)
	return cmd.Wait, nil
}
`)
}

// TestCommandOrder checks that a wait counts only after a start, on each path.
func TestCommandOrder(t *testing.T) {
	t.Parallel()
	runCommandRule(t, `
func BadStartIf(cmd *exec.Cmd, start bool) error {
	out, err := run.Output(cmd) // want "the reader from Output is not closed"
	if err != nil {
		return err
	}
	if start {
		if err := cmd.Start(); err != nil {
			return err
		}
	}
	out.Read(nil)
	return cmd.Wait()
}

func GoodStartIf(cmd *exec.Cmd, start bool) error {
	out, err := run.Output(cmd)
	if err != nil {
		return err
	}
	if start {
		if err := cmd.Start(); err != nil {
			return err
		}
	} else {
		return out.Close()
	}
	out.Read(nil)
	return cmd.Wait()
}

func GoodSameCondition(cmd *exec.Cmd, start bool) error {
	out, err := run.Output(cmd)
	if err != nil {
		return err
	}
	if start {
		if err := cmd.Start(); err != nil {
			return err
		}
	}
	out.Read(nil)
	if start {
		return cmd.Wait()
	}
	return out.Close()
}

func BadDeferredStartIf(cmd *exec.Cmd, start bool) error {
	out, err := run.Output(cmd) // want "the reader from Output is not closed"
	if err != nil {
		return err
	}
	defer cmd.Wait()
	if start {
		if err := cmd.Start(); err != nil {
			return err
		}
	}
	out.Read(nil)
	return nil
}

func BadStartIfHelper(cmd *exec.Cmd, start bool) error {
	out, err := run.Output(cmd) // want "the reader from Output is not closed"
	if err != nil {
		return err
	}
	if err := run.StartIf(cmd, start); err != nil {
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func BadBeginIf(cmd *exec.Cmd, start bool) error {
	out, err := run.BeginIf(cmd, start) // want "the reader from BeginIf is not closed"
	if err != nil {
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func BadStartChecked(cmd *exec.Cmd) error {
	out, err := run.Output(cmd) // want "the reader from Output is not closed"
	if err != nil {
		return err
	}
	if err := run.StartChecked(cmd); err != nil {
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func GoodStartChecked(cmd *exec.Cmd) error {
	out, err := run.Output(cmd)
	if err != nil {
		return err
	}
	if err := run.StartChecked(cmd); err != nil {
		out.Close()
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func BadWaitThenStart(cmd *exec.Cmd) error {
	out, err := run.Output(cmd) // want "the reader from Output is not closed"
	if err != nil {
		return err
	}
	cmd.Wait()
	if err := cmd.Start(); err != nil {
		return err
	}
	out.Read(nil)
	return nil
}

func BadWaitThenStartHelper(cmd *exec.Cmd) error {
	out, err := run.Output(cmd) // want "the reader from Output is not closed"
	if err != nil {
		return err
	}
	if err := run.WaitThenStart(cmd); err != nil {
		return err
	}
	out.Read(nil)
	return nil
}

func GoodStartThenWaitHelper(cmd *exec.Cmd) error {
	out, err := run.Output(cmd)
	if err != nil {
		return err
	}
	err = run.StartThenWait(cmd)
	out.Read(nil)
	return err
}

// A command that the code prints, stores, or gives away did not start.
func BadPrinted(cmd *exec.Cmd) error {
	out, err := run.Output(cmd) // want "the reader from Output is not closed"
	if err != nil {
		return err
	}
	defer cmd.Wait()
	fmt.Println(cmd)
	out.Read(nil)
	return nil
}

func BadKept(cmd *exec.Cmd) error {
	out, err := run.Output(cmd) // want "the reader from Output is not closed"
	if err != nil {
		return err
	}
	defer cmd.Wait()
	last.cmd = cmd
	out.Read(nil)
	return nil
}

func BadLook(cmd *exec.Cmd) error {
	out, err := run.Output(cmd) // want "the reader from Output is not closed"
	if err != nil {
		return err
	}
	defer cmd.Wait()
	run.Look(cmd)
	out.Read(nil)
	return nil
}

func BadUnknown(cmd *exec.Cmd, use func(*exec.Cmd)) error {
	out, err := run.Output(cmd) // want "the reader from Output is not closed"
	if err != nil {
		return err
	}
	defer cmd.Wait()
	use(cmd)
	out.Read(nil)
	return nil
}

func BadDeferredBeginIf(cmd *exec.Cmd, start bool) error {
	out, err := run.BeginIf(cmd, start) // want "the reader from BeginIf is not closed"
	if err != nil {
		return err
	}
	defer cmd.Wait()
	out.Read(nil)
	return nil
}

func GoodDeferredBegin(cmd *exec.Cmd) error {
	out, err := run.Begin(cmd)
	if err != nil {
		return err
	}
	defer cmd.Wait()
	out.Read(nil)
	return nil
}

func BadStartOrWait(cmd *exec.Cmd) error {
	out, err := run.Output(cmd) // want "the reader from Output is not closed"
	if err != nil {
		return err
	}
	run.StartOrWait(cmd)
	out.Read(nil)
	return nil
}

func GoodStartOrWait(cmd *exec.Cmd) error {
	out, err := run.Output(cmd)
	if err != nil {
		return err
	}
	run.StartOrWait(cmd)
	out.Read(nil)
	run.StartOrWait(cmd)
	return nil
}

// The error of StartChecked does not tell that the command started.
func BadIgnoredError(cmd *exec.Cmd) error {
	out, err := run.Output(cmd) // want "the reader from Output is not closed"
	if err != nil {
		return err
	}
	run.StartChecked(cmd)
	out.Read(nil)
	return cmd.Wait()
}

func BadSecondStart(cmd *exec.Cmd) error {
	out, err := run.Begin(cmd) // want "the reader from Begin is not closed"
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func BadSecondStartHelper(cmd *exec.Cmd) error {
	out, err := run.Begin(cmd) // want "the reader from Begin is not closed"
	if err != nil {
		return err
	}
	if err := run.Start(cmd); err != nil {
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func BadSecondRun(cmd *exec.Cmd) error {
	out, err := run.Begin(cmd) // want "the reader from Begin is not closed"
	if err != nil {
		return err
	}
	if err := cmd.Run(); err != nil {
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func BadRunHelperAfterStart(cmd *exec.Cmd) error {
	out, err := run.Begin(cmd) // want "the reader from Begin is not closed"
	if err != nil {
		return err
	}
	if err := run.StartThenWait(cmd); err != nil {
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func BadStartTwice(cmd *exec.Cmd) error {
	out, err := run.Output(cmd) // want "the reader from Output is not closed"
	if err != nil {
		return err
	}
	if err := run.StartTwice(cmd); err != nil {
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func GoodSecondStart(cmd *exec.Cmd) error {
	out, err := run.Output(cmd)
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		cmd.Wait()
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

// The first error tells that the pipe is closed, also after the second call.
func GoodFirstError(cmd *exec.Cmd) error {
	out, err := run.Output(cmd)
	if err != nil {
		return err
	}
	first := cmd.Start()
	cmd.Start()
	if first != nil {
		return first
	}
	out.Read(nil)
	return cmd.Wait()
}

func GoodGoRun(cmd *exec.Cmd) error {
	out, err := run.Output(cmd)
	if err != nil {
		return err
	}
	go cmd.Run()
	out.Read(nil)
	return nil
}

func BadGoStart(cmd *exec.Cmd) error {
	out, err := run.Output(cmd) // want "the reader from Output is not closed"
	if err != nil {
		return err
	}
	go cmd.Start()
	out.Read(nil)
	return cmd.Wait()
}

func BadGoStartLiteral(cmd *exec.Cmd) error {
	out, err := run.Output(cmd) // want "the reader from Output is not closed"
	if err != nil {
		return err
	}
	go func() { cmd.Start() }()
	out.Read(nil)
	return cmd.Wait()
}

func BadGoStartHelper(cmd *exec.Cmd) error {
	out, err := run.Output(cmd) // want "the reader from Output is not closed"
	if err != nil {
		return err
	}
	run.StartAsync(cmd)
	out.Read(nil)
	return cmd.Wait()
}

func BadWaitGroupStart(cmd *exec.Cmd) error {
	out, err := run.Output(cmd) // want "the reader from Output is not closed"
	if err != nil {
		return err
	}
	new(sync.WaitGroup).Go(func() { cmd.Start() })
	out.Read(nil)
	return cmd.Wait()
}

func BadGoStartDeferred(cmd *exec.Cmd) error {
	out, err := run.Output(cmd) // want "the reader from Output is not closed"
	if err != nil {
		return err
	}
	defer cmd.Wait()
	go cmd.Start()
	out.Read(nil)
	return nil
}

func GoodReturnedLiteral(cmd *exec.Cmd) (func(), error) {
	out, err := run.Begin(cmd)
	if err != nil {
		return nil, err
	}
	out.Read(nil)
	return func() { cmd.Wait() }, nil
}

func BadReturnedLiteral(cmd *exec.Cmd) (func(), error) {
	out, err := run.Begin(cmd) // want "the reader from Begin is not closed"
	if err != nil {
		return nil, err
	}
	out.Read(nil)
	return func() { cmd.String() }, nil
}

// Only one of the returns gives the function that waits.
func BadReturnedIf(cmd *exec.Cmd, give bool) (func() error, error) {
	out, err := run.Begin(cmd) // want "the reader from Begin is not closed"
	if err != nil {
		return nil, err
	}
	out.Read(nil)
	if give {
		return cmd.Wait, nil
	}
	return nil, nil
}

func BadRemovedError(cmd *exec.Cmd, start bool) error {
	out, err := run.Output(cmd) // want "the reader from Output is not closed"
	if err != nil {
		return err
	}
	if err := run.StartMaybe(cmd, start); err != nil {
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func BadNewError(cmd *exec.Cmd) error {
	out, err := run.Output(cmd) // want "the reader from Output is not closed"
	if err != nil {
		return err
	}
	if err := run.StartNewError(cmd); err != nil {
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func BadStartRecovers(cmd *exec.Cmd, f func()) error {
	out, err := run.Output(cmd) // want "the reader from Output is not closed"
	if err != nil {
		return err
	}
	if err := run.StartRecovers(cmd, f); err != nil {
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func BadFirstOfTwoErrors(cmd *exec.Cmd, start bool) error {
	out, err := run.Output(cmd) // want "the reader from Output is not closed"
	if err != nil {
		return err
	}
	if other, _ := run.StartTwoErrors(cmd, start); other != nil {
		return other
	}
	out.Read(nil)
	return cmd.Wait()
}

func BadLastOfTwoErrors(cmd *exec.Cmd, start bool) error {
	out, err := run.Output(cmd) // want "the reader from Output is not closed"
	if err != nil {
		return err
	}
	if _, err := run.StartTwoErrors(cmd, start); err != nil {
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func GoodLastOfTwoErrors(cmd *exec.Cmd, start bool) error {
	out, err := run.Output(cmd)
	if err != nil {
		return err
	}
	if _, err := run.StartTwoErrors(cmd, start); err != nil {
		out.Close()
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func BadWaitRecovers(cmd *exec.Cmd, f func()) error {
	out, err := run.Begin(cmd) // want "the reader from Begin is not closed"
	if err != nil {
		return err
	}
	out.Read(nil)
	run.WaitRecovers(cmd, f)
	return nil
}

func GoodWaitDeferred(cmd *exec.Cmd, f func()) error {
	out, err := run.Begin(cmd)
	if err != nil {
		return err
	}
	out.Read(nil)
	run.WaitDeferred(cmd, f)
	return nil
}

// RunThenStart has two names for one command.
func BadSameTwice(cmd *exec.Cmd) error {
	out, err := run.Output(cmd) // want "the reader from Output is not closed"
	if err != nil {
		return err
	}
	err = run.RunThenStart(cmd, cmd)
	out.Read(nil)
	return err
}

func GoodCleanupFirst(t *testing.T, cmd *exec.Cmd) {
	t.Cleanup(func() { cmd.Wait() })
	out, err := run.Begin(cmd)
	if err != nil {
		return
	}
	out.Read(nil)
}

func BadCleanupFirst(t *testing.T, cmd *exec.Cmd, start bool) {
	t.Cleanup(func() { cmd.Wait() })
	out, err := run.BeginIf(cmd, start) // want "the reader from BeginIf is not closed"
	if err != nil {
		return
	}
	out.Read(nil)
}

func GoodLoop(names []string) error {
	for _, name := range names {
		cmd := exec.Command(name)
		out, err := run.Output(cmd)
		if err != nil {
			return err
		}
		if err := cmd.Start(); err != nil {
			return err
		}
		out.Read(nil)
		if err := cmd.Wait(); err != nil {
			return err
		}
	}
	return nil
}

// The wait in the last iteration is for a different command.
func BadLoop(next func() string) error {
	for {
		cmd := exec.Command(next())
		out, err := run.Begin(cmd) // want "the reader from Begin is not closed"
		if err != nil {
			continue
		}
		if n, _ := out.Read(nil); n == 0 {
			continue
		}
		return cmd.Wait()
	}
}

func BadStartIfTwice(cmd *exec.Cmd, a, b bool) error {
	out, err := run.Output(cmd) // want "is not closed"
	if err != nil {
		return err
	}
	if err := run.StartIf(cmd, a); err != nil {
		return err
	}
	if err := run.StartIf(cmd, b); err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func BadStartIfThenStart(cmd *exec.Cmd, a, b bool) error {
	out, err := run.Output(cmd) // want "is not closed"
	if err != nil {
		return err
	}
	if err := run.StartIf(cmd, a); err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func BadTryStartThenStart(cmd *exec.Cmd, a, b bool) error {
	out, err := run.Output(cmd) // want "is not closed"
	if err != nil {
		return err
	}
	run.TryStart(cmd, a)
	if err := cmd.Start(); err != nil {
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func BadTryStartRecoversThenStart(cmd *exec.Cmd, f func()) error {
	out, err := run.Output(cmd) // want "is not closed"
	if err != nil {
		return err
	}
	run.TryStartRecovers(cmd, f)
	if err := cmd.Start(); err != nil {
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func BadStartIfThenRun(cmd *exec.Cmd, a, b bool) error {
	out, err := run.Output(cmd) // want "is not closed"
	if err != nil {
		return err
	}
	if err := run.StartIf(cmd, a); err != nil {
		return err
	}
	if err := cmd.Run(); err != nil {
		return err
	}
	out.Read(nil)
	return nil
}

func BadBeginIfThenStart(cmd *exec.Cmd, start bool) error {
	out, err := run.BeginIf(cmd, start) // want "is not closed"
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func BadGoStartThenStart(cmd *exec.Cmd) error {
	out, err := run.Output(cmd) // want "is not closed"
	if err != nil {
		return err
	}
	go cmd.Start()
	if err := cmd.Start(); err != nil {
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func BadStartInLoop(cmd *exec.Cmd) error {
	out, err := run.Output(cmd) // want "is not closed"
	if err != nil {
		return err
	}
	for range 2 {
	if err := cmd.Start(); err != nil {
		return err
	}
	}
	out.Read(nil)
	return cmd.Wait()
}

func BadStartLoopHelper(cmd *exec.Cmd) error {
	out, err := run.Output(cmd) // want "is not closed"
	if err != nil {
		return err
	}
	if err := run.StartLoop(cmd); err != nil {
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func BadSharedTarget(cmd *exec.Cmd) error {
	out, err := run.Output(cmd) // want "is not closed"
	if err != nil {
		return err
	}
	var target *exec.Error
	first := cmd.Start()
	errors.As(first, &target)
	second := cmd.Start()
	errors.As(second, &target)
	if target != nil {
		return target
	}
	out.Read(nil)
	return cmd.Wait()
}

func GoodStartIfChecked(cmd *exec.Cmd, a, b bool) error {
	out, err := run.Output(cmd)
	if err != nil {
		return err
	}
	if err := run.StartIf(cmd, a); err != nil {
		return err
	}
	if cmd.Process == nil {
	if err := cmd.Start(); err != nil {
		return err
	}
	}
	out.Read(nil)
	return cmd.Wait()
}

func GoodStartIfThenStart(cmd *exec.Cmd, a, b bool) error {
	out, err := run.Output(cmd)
	if err != nil {
		return err
	}
	if err := run.StartIf(cmd, a); err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		out.Close()
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func GoodStartUntilSuccess(cmd *exec.Cmd, a, b bool) error {
	out, err := run.Output(cmd)
	if err != nil {
		return err
	}
	for {
		err := cmd.Start()
		if err == nil {
			break
		}
		if a {
			return err
		}
	}
	out.Read(nil)
	return cmd.Wait()
}

func GoodLookThenStart(cmd *exec.Cmd) error {
	out, err := run.Output(cmd)
	if err != nil {
		return err
	}
	run.Look(cmd)
	fmt.Println(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func GoodLookTwice(cmd *exec.Cmd) error {
	out, err := run.Output(cmd)
	if err != nil {
		return err
	}
	run.LookTwice(cmd, cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func GoodLiteralWithTwoNames(cmd *exec.Cmd) error {
	out, err := run.Output(cmd)
	if err != nil {
		return err
	}
	func(c *exec.Cmd) { println(c.Path); cmd.Wait() }(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func BadLiteralWithTwoNames(cmd *exec.Cmd) error {
	out, err := run.Output(cmd) // want "is not closed"
	if err != nil {
		return err
	}
	func(c *exec.Cmd) { println(c.Path); cmd.Start() }(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func BadStartTwoNames(cmd *exec.Cmd) error {
	out, err := run.Output(cmd) // want "is not closed"
	if err != nil {
		return err
	}
	run.RunThenStart(cmd, cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func BadTryDown(cmd *exec.Cmd) error {
	out, err := run.Output(cmd) // want "is not closed"
	if err != nil {
		return err
	}
	run.TryDown(cmd, 2)
	if err := cmd.Start(); err != nil {
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func BadTryUp(cmd *exec.Cmd) error {
	out, err := run.Output(cmd) // want "is not closed"
	if err != nil {
		return err
	}
	run.TryUp(cmd, 2)
	if err := cmd.Start(); err != nil {
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func BadPassDown(cmd *exec.Cmd) error {
	out, err := run.Output(cmd) // want "is not closed"
	if err != nil {
		return err
	}
	run.PassDown(cmd, 2)
	if err := cmd.Start(); err != nil {
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func BadPassUp(cmd *exec.Cmd) error {
	out, err := run.Output(cmd) // want "is not closed"
	if err != nil {
		return err
	}
	run.PassUp(cmd, 2)
	if err := cmd.Start(); err != nil {
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func BadStartAgain(cmd *exec.Cmd) error {
	out, err := run.Output(cmd) // want "is not closed"
	if err != nil {
		return err
	}
	if err := run.StartAgain(cmd, 2); err != nil {
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func GoodLookDown(cmd *exec.Cmd) error {
	out, err := run.Output(cmd)
	if err != nil {
		return err
	}
	run.LookDown(cmd, 2)
	if err := cmd.Start(); err != nil {
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func BadLiteralsCallEachOther(cmd *exec.Cmd) error {
	out, err := run.Output(cmd) // want "is not closed"
	if err != nil {
		return err
	}
	var down, up func(n int)
	down = func(n int) {
		if n == 0 {
			cmd.Start()
			return
		}
		up(n - 1)
	}
	up = func(n int) {
		if n > 0 {
			down(n - 1)
		}
	}
	down(0)
	up(2)
	if err := cmd.Start(); err != nil {
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

func BadLiteralAfterOther(cmd *exec.Cmd) error {
	out, err := run.Output(cmd) // want "is not closed"
	if err != nil {
		return err
	}
	var down, up func(n int)
	down = func(n int) {
		if n == 0 {
			cmd.Start()
			return
		}
		up(n - 1)
	}
	up = func(n int) {
		if n > 0 {
			down(n - 1)
		}
	}
	if out == nil {
		down(0)
		return nil
	}
	up(2)
	if err := cmd.Start(); err != nil {
		return err
	}
	out.Read(nil)
	return cmd.Wait()
}

// Run of a command that runs gives only an error.
func BadRunAfterStart(cmd *exec.Cmd) error {
	out, err := run.Begin(cmd) // want "the reader from Begin is not closed"
	if err != nil {
		return err
	}
	cmd.Run()
	out.Read(nil)
	return nil
}
`)
}
