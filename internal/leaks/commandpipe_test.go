package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestCommandPipes checks a function of a different package that gives the output pipe of a command. Wait and a failure of Start close the
// pipe. Each correct function has a partner that does not close it on some path.
func TestCommandPipes(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleResourceLeak, map[string]string{
		"example.com/run/run.go": `package run

import (
	"fmt"
	"io"
	"os/exec"
)

func Output(c *exec.Cmd) (io.ReadCloser, error) { return c.StdoutPipe() }

func Errors(c *exec.Cmd) (io.ReadCloser, error) {
	out, err := c.StderrPipe()
	if err != nil {
		return nil, fmt.Errorf("pipe: %w", err)
	}
	return out, nil
}

func Begin(c *exec.Cmd) (io.ReadCloser, error) {
	out, err := Output(c)
	if err != nil {
		return nil, err
	}
	if err := c.Start(); err != nil {
		return nil, err
	}
	return out, nil
}

// New gives a pipe of a command that the caller does not get.
func New(name string) (io.ReadCloser, error) { return exec.Command(name).StdoutPipe() }

func Start(c *exec.Cmd) error {
	if err := c.Start(); err != nil {
		return fmt.Errorf("start: %w", err)
	}
	return nil
}

// StartNamed can fail after the start.
func StartNamed(c *exec.Cmd, w io.Writer) error {
	if err := c.Start(); err != nil {
		return err
	}
	_, err := fmt.Fprintln(w, c.Path)
	return err
}

func Wait(c *exec.Cmd) error { return c.Wait() }

func Stop(c *exec.Cmd) {
	if c.Process == nil {
		return
	}
	c.Process.Kill()
	c.Wait()
}

func WaitIf(c *exec.Cmd, wait bool) {
	if wait {
		c.Wait()
	}
}

func Describe(c *exec.Cmd) string { return c.String() }
`,
		"example.com/p/p.go": `package p

import (
	"errors"
	"io"
	"os"
	"os/exec"

	"example.com/run"
)

func GoodWait(cmd *exec.Cmd) error {
	out, err := run.Output(cmd)
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	io.Copy(os.Stdout, out)
	return cmd.Wait()
}

func BadNoWait(cmd *exec.Cmd) error {
	out, err := run.Output(cmd) // want "the reader from Output is not closed"
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	_, err = io.Copy(os.Stdout, out)
	return err
}

func BadOtherWait(cmd, other *exec.Cmd) error {
	out, err := run.Output(cmd) // want "the reader from Output is not closed"
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	io.Copy(os.Stdout, out)
	return other.Wait()
}

func BadEarlyReturn(cmd *exec.Cmd) error {
	out, err := run.Output(cmd) // want "the reader from Output is not closed"
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	if _, err := io.Copy(os.Stdout, out); err != nil {
		return err
	}
	return cmd.Wait()
}

// All the calls are in a different package.
func GoodHelpers(name string) error {
	cmd := exec.Command(name)
	out, err := run.Errors(cmd)
	if err != nil {
		return err
	}
	if err := run.Start(cmd); err != nil {
		return err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		io.Copy(os.Stdout, out)
	}()
	<-done
	return run.Wait(cmd)
}

func BadLateFailure(cmd *exec.Cmd) error {
	out, err := run.Output(cmd) // want "the reader from Output is not closed"
	if err != nil {
		return err
	}
	if err := run.StartNamed(cmd, os.Stdout); err != nil {
		return err
	}
	io.Copy(os.Stdout, out)
	return cmd.Wait()
}

func GoodBegin(cmd *exec.Cmd) error {
	out, err := run.Begin(cmd)
	if err != nil {
		return err
	}
	defer run.Stop(cmd)
	_, err = io.Copy(os.Stdout, out)
	return err
}

func BadBegin(cmd *exec.Cmd, wait bool) error {
	out, err := run.Begin(cmd) // want "the reader from Begin is not closed"
	if err != nil {
		return err
	}
	defer run.WaitIf(cmd, wait)
	_, err = io.Copy(os.Stdout, out)
	return err
}

func GoodDeferredFirst(cmd *exec.Cmd) error {
	defer cmd.Wait()
	out, err := run.Output(cmd)
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	_, err = io.Copy(os.Stdout, out)
	return err
}

// Wait closes nothing if the command did not start.
func BadNotStarted(cmd *exec.Cmd, dry bool) error {
	out, err := run.Output(cmd) // want "the reader from Output is not closed"
	if err != nil {
		return err
	}
	defer cmd.Wait()
	if dry {
		return errors.New(run.Describe(cmd))
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	_, err = io.Copy(os.Stdout, out)
	return err
}

func GoodLiteral(name string) error {
	cmd := exec.Command(name)
	out, err := run.Output(cmd)
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() {
		cmd.Process.Kill()
		cmd.Wait()
	}()
	_, err = io.Copy(os.Stdout, out)
	return err
}

func BadLiteral(name string, wait bool) error {
	cmd := exec.Command(name)
	out, err := run.Output(cmd) // want "the reader from Output is not closed"
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() {
		if wait {
			cmd.Wait()
		}
	}()
	_, err = io.Copy(os.Stdout, out)
	return err
}

func GoodGoroutine(cmd *exec.Cmd) (string, error) {
	out, err := run.Begin(cmd)
	if err != nil {
		return "", err
	}
	line := make([]byte, 80)
	n, err := out.Read(line)
	go func(c *exec.Cmd) { c.Wait() }(cmd)
	return string(line[:n]), err
}

func GoodMethodValue(cmd *exec.Cmd) error {
	out, err := run.Begin(cmd)
	if err != nil {
		return err
	}
	wait := cmd.Wait
	io.Copy(os.Stdout, out)
	return wait()
}

func BadMethodValue(cmd *exec.Cmd) error {
	out, err := run.Begin(cmd) // want "the reader from Begin is not closed"
	if err != nil {
		return err
	}
	wait := cmd.Wait
	if _, err := io.Copy(os.Stdout, out); err != nil {
		return err
	}
	return wait()
}

func GoodRun(cmd *exec.Cmd) error {
	out, err := run.Errors(cmd)
	if err != nil {
		return err
	}
	err = cmd.Run()
	out.Read(nil)
	return err
}

func BadNew(name string) error {
	out, err := run.New(name) // want "the reader from New is not closed"
	if err != nil {
		return err
	}
	_, err = io.Copy(os.Stdout, out)
	return err
}

// A function of this package gives the pipe of a different package.
func output(cmd *exec.Cmd) (io.ReadCloser, error) { return run.Output(cmd) }

func GoodLocal(cmd *exec.Cmd) error {
	out, err := output(cmd)
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	io.Copy(os.Stdout, out)
	return cmd.Wait()
}

func BadLocal(cmd *exec.Cmd) error {
	out, err := output(cmd) // want "the reader from output is not closed"
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	_, err = io.Copy(os.Stdout, out)
	return err
}
`,
	}, "example.com/p")
}
