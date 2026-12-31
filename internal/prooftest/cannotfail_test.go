package prooftest

import "github.com/ryanfowler/gotcha/internal/report"

// cannotFailCases have a return statement that needs a failure or an end that practically cannot occur.
var cannotFailCases = []pathCase{
	{name: "seekstart", rule: report.RuleResourceLeak, code: `
func demo() { openAt(os.Args[0], 1) }

func openAt(name string, offset int64) (*os.File, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, err
	}
	f.Close()
	return f, nil
}
`},
	// The position before the start of the file is negative.
	{name: "seekend", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { openAt(os.Args[0], 1<<50) }

func openAt(name string, size int64) (*os.File, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	if _, err := f.Seek(-size, io.SeekEnd); err != nil {
		return nil, err
	}
	f.Close()
	return f, nil
}
`},
	// The function cancels the context only after the select statement.
	{name: "cancellater", code: `
func demo() { run(func(context.Context) error { return nil }) }

func run(f func(context.Context) error) (err error) {
	result := make(chan error)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { result <- f(ctx) }()
	select {
	case err = <-result:
	case <-ctx.Done():
	}
	cancel()
	return err
}
`},
	{name: "cancelbefore", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() { run(func(context.Context) error { time.Sleep(time.Millisecond); return nil }) }

func run(f func(context.Context) error) (err error) {
	result := make(chan error)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { result <- f(ctx) }()
	cancel()
	select {
	case err = <-result:
	case <-ctx.Done():
	}
	return err
}
`},
	// The text fits in the empty buffer, so no return statement runs without a call of Close.
	{name: "littletext", rule: report.RuleResourceLeak, code: `
func demo() { saveTo("/dev/full") }

func saveTo(name string) error {
	f, err := os.OpenFile(name, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	if _, err := w.WriteString("name"); err != nil {
		return err
	}
	if err := w.WriteByte('\n'); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "size", 1); err != nil {
		return err
	}
	err = w.Flush()
	f.Close()
	return err
}
`},
	{name: "littletextflush", rule: report.RuleResourceLeak, shows: "file", says: "returns at case.go:27", code: `
func demo() { saveTo("/dev/full") }

func saveTo(name string) error {
	f, err := os.OpenFile(name, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	if _, err := w.WriteString("name"); err != nil {
		return err
	}
	if err := w.Flush(); err != nil {
		return err
	}
	return f.Close()
}
`},
	{name: "longtext", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { saveTo("/dev/full", strings.Repeat("a", 1<<16)) }

func saveTo(name, text string) error {
	f, err := os.OpenFile(name, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	if _, err := w.WriteString(text); err != nil {
		return err
	}
	err = w.Flush()
	f.Close()
	return err
}
`},
}
