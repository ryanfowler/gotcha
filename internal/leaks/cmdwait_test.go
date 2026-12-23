package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestWaitBeforeRead checks a wait for a command while a goroutine reads its output.
func TestWaitBeforeRead(t *testing.T) {
	runRule(t, report.RuleWaitBeforeRead, `package p

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
)

func BadCopy(cmd *exec.Cmd) error {
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go io.Copy(os.Stdout, out)
	return cmd.Wait() // want "Wait closes the pipe of StdoutPipe when the command ends, but the goroutine that starts at p.go:20 possibly did not read all the output yet"
}

func print(r io.Reader) {
	for s := bufio.NewScanner(r); s.Scan(); {
		fmt.Println(s.Text())
	}
}

func BadFunction(name string) error {
	cmd := exec.Command(name)
	out, _ := cmd.StdoutPipe()
	failed, _ := cmd.StderrPipe()
	go print(out)
	go print(failed)
	return cmd.Run() // want "Run closes the pipe"
}

func BadScanner(name string) error {
	cmd := exec.Command(name)
	out, _ := cmd.StdoutPipe()
	s := bufio.NewScanner(out)
	go func() {
		for s.Scan() {
			fmt.Println(s.Text())
		}
	}()
	cmd.Start()
	return cmd.Wait() // want "Wait closes the pipe"
}

func BadLateGroup(cmd *exec.Cmd) {
	var wg sync.WaitGroup
	out, _ := cmd.StdoutPipe()
	cmd.Start()
	wg.Add(1)
	go func() {
		defer wg.Done()
		print(out)
	}()
	cmd.Wait() // want "Wait closes the pipe"
	wg.Wait()
}

func BadDeferredGroup(cmd *exec.Cmd) error {
	var wg sync.WaitGroup
	out, _ := cmd.StdoutPipe()
	cmd.Start()
	wg.Add(1)
	go func() {
		defer wg.Done()
		print(out)
	}()
	defer wg.Wait()
	return cmd.Wait() // want "Wait closes the pipe"
}

type process struct {
	cmd *exec.Cmd
}

func (p *process) BadField() error {
	out, err := p.cmd.StdoutPipe()
	if err != nil {
		return err
	}
	go print(out)
	if err := p.cmd.Start(); err != nil {
		return err
	}
	return p.cmd.Wait() // want "Wait closes the pipe"
}

func GoodGroup(cmd *exec.Cmd) error {
	var wg sync.WaitGroup
	out, _ := cmd.StdoutPipe()
	cmd.Start()
	wg.Add(1)
	go func() {
		defer wg.Done()
		print(out)
	}()
	wg.Wait()
	return cmd.Wait()
}

func GoodChannel(cmd *exec.Cmd) error {
	done := make(chan bool)
	out, _ := cmd.StdoutPipe()
	cmd.Start()
	go func() {
		print(out)
		close(done)
	}()
	<-done
	return cmd.Wait()
}

func GoodRead(cmd *exec.Cmd) error {
	out, _ := cmd.StdoutPipe()
	cmd.Start()
	print(out)
	return cmd.Wait()
}

func GoodSameGoroutine(cmd *exec.Cmd) {
	out, _ := cmd.StdoutPipe()
	cmd.Start()
	go func() {
		print(out)
		cmd.Wait()
	}()
}

func GoodOther(a, b *exec.Cmd) error {
	out, _ := a.StdoutPipe()
	a.Start()
	go print(out)
	return b.Run()
}

func GoodKill(cmd *exec.Cmd) error {
	out, _ := cmd.StdoutPipe()
	cmd.Start()
	go print(out)
	fmt.Scanln()
	cmd.Process.Kill()
	return cmd.Wait()
}
`)
}
