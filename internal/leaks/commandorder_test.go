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

func WaitFunc(c *exec.Cmd) func() error { return c.Wait }

func Keep(f func() error) {}
`,
		"example.com/p/p.go": `package p

import (
	"fmt"
	"os/exec"
	"sync"
	"testing"

	"example.com/run"
)

var (
	_    sync.WaitGroup
	_    fmt.Stringer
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
