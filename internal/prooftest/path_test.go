package prooftest

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// pathCase is a function whose defect does not need two runs of the program. The function is demo, with the imports of
// pathImports. The test runs it.
type pathCase struct {
	name string
	code string
	// shows is what occurs: "file" (a file stays open), "goroutine" (a goroutine never ends), "race", "deadlock", "panic",
	// "continues" (a test function runs after a call of Fatal), "early" (Wait does not wait), or "".
	shows string
	// rule has a proven finding, or a finding with an assumption if nothing occurs; see also unproven. It is "" if there is no finding.
	rule string
	// says is a part of the message of the finding, or "".
	says string
	// unproven tells that the defect occurs, but that the finding has an assumption.
	unproven bool
}

// isProven reports whether the case must have a proven finding.
func (tc pathCase) isProven() bool { return tc.shows != "" && !tc.unproven }

// unproven returns the case for a defect that occurs, and that has a finding with an assumption.
func unproven(tc pathCase) pathCase {
	tc.unproven = true
	return tc
}

var pathCases = []pathCase{
	// A function gets the writer as an io.Writer, and closes it with a type assertion.
	{name: "helpercloseswriter", code: `
func demo() {
	data, err := compress([]byte("text"))
	if err != nil {
		panic(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		panic(err)
	}
	if _, err := io.ReadAll(zr); err != nil {
		panic(err)
	}
}

func compress(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if err := write(gw, data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func write(w io.Writer, data []byte) error {
	if _, err := w.Write(data); err != nil {
		return err
	}
	if c, ok := w.(io.Closer); ok {
		return c.Close()
	}
	return nil
}
`},
	// A type assertion for a method that only writes.
	{name: "helperwritestext", rule: report.RuleUnflushedWriter, shows: "panic", code: `
func demo() {
	data, err := compress([]byte("text"))
	if err != nil {
		panic(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		panic(err)
	}
	if _, err := io.ReadAll(zr); err != nil {
		panic(err)
	}
}

func compress(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if err := write(gw, data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func write(w io.Writer, data []byte) error {
	if s, ok := w.(io.StringWriter); ok {
		_, err := s.WriteString(string(data))
		return err
	}
	_, err := w.Write(data)
	return err
}
`},
	// A statement that ignores the file and the error.
	{name: "ignoredfile", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { os.Open(".") }
`},
	{name: "ignoredfileonpath", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { check(".") }

func check(name string) bool {
	if name == "" {
		return false
	}
	os.Open(name)
	return true
}
`},
	// The function of the call gives only an error.
	{name: "ignoredfailure", code: `
func demo() { open(".") }

func open(name string) (*os.File, error) { return nil, os.ErrPermission }
`},
	{name: "ignoredclosed", code: `
func demo() { open(".") }

func open(name string) (*os.File, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	return f, f.Close()
}
`},
	// A slice of the function keeps the files.
	{name: "slicekeeps", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { open([]string{".", "."}) }

func open(names []string) error {
	var files []*os.File
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		files = append(files, f)
	}
	for _, f := range files {
		println(f.Name())
	}
	return nil
}
`},
	{name: "slicecloses", code: `
func demo() { open([]string{".", "."}) }

func open(names []string) error {
	var files []*os.File
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		files = append(files, f)
	}
	for _, f := range files {
		f.Close()
	}
	return nil
}
`},
	{name: "sliceclosesdefer", code: `
func demo() { open([]string{".", "."}) }

func open(names []string) error {
	var files []*os.File
	defer func() {
		for _, f := range files {
			f.Close()
		}
	}()
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		files = append(files, f)
	}
	return nil
}
`},
	{name: "slicegiven", code: `
func demo() { open([]string{".", "."}) }

func closeAll(files []*os.File) {
	for _, f := range files {
		f.Close()
	}
}

func open(names []string) error {
	var files []*os.File
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		files = append(files, f)
	}
	closeAll(files)
	return nil
}
`},
	{name: "sliceelementgiven", code: `
func demo() { open([]string{".", "."}) }

func end(f *os.File) { f.Close() }

func open(names []string) error {
	var files []*os.File
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		files = append(files, f)
	}
	for len(files) > 0 {
		last := files[len(files)-1]
		files = files[:len(files)-1]
		end(last)
	}
	return nil
}
`},
	{name: "sliceinterface", code: `
func demo() { open([]string{".", "."}) }

func open(names []string) error {
	var closers []io.Closer
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		closers = append(closers, f)
	}
	for i := range closers {
		defer closers[i].Close()
	}
	return nil
}
`},
	{name: "slicecopied", code: `
func demo() { open([]string{".", "."}) }

func open(names []string) error {
	var files []*os.File
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		files = append(files, f)
	}
	all := append([]*os.File{nil}, files...)
	for _, f := range all[1:] {
		f.Close()
	}
	return nil
}
`},
	{name: "sliceshared", code: `
func demo() { open([]string{".", "."}) }

func open(names []string) error {
	all := make([]*os.File, 0, len(names))
	files := all
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		files = append(files, f)
	}
	for _, f := range all[:len(names)] { // the array has the elements
		f.Close()
	}
	return nil
}
`},
	{name: "slicereadded", code: `
func demo() { open([]string{".", "."}) }

func open(names []string) error {
	var files []*os.File
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		files = append(files, f)
	}
	var again []*os.File
	for _, f := range files {
		again = append(again, f)
	}
	for _, f := range again {
		f.Close()
	}
	return nil
}
`},
	{name: "slicecalled", code: `
func demo() { open([]string{".", "."}) }

func open(names []string) error {
	var files []*os.File
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		files = append(files, f)
	}
	func(list ...*os.File) {
		for _, f := range list {
			f.Close()
		}
	}(files...)
	return nil
}
`},
	{name: "sliceindex", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { open([]string{".", "."}) }

func open(names []string) error {
	files := make([]*os.File, len(names))
	for i, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		files[i] = f
	}
	println(len(files), files[0].Name())
	return nil
}
`},
	{name: "sliceindexcloses", code: `
func demo() { open([]string{".", "."}) }

func open(names []string) error {
	files := make([]*os.File, len(names))
	for i, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		files[i] = f
	}
	for i := range files {
		files[i].Close()
	}
	return nil
}
`},
	{name: "slicefield", code: `
func demo() { open([]string{".", "."}) }

type set struct{ files []*os.File }

func (s *set) close() {
	for _, f := range s.files {
		f.Close()
	}
}

func open(names []string) error {
	s := new(set)
	defer s.close()
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		s.files = append(s.files, f)
	}
	return nil
}
`},
	{name: "sliceparameter", rule: report.RuleLostResult, code: `
func demo() { open([]string{".", "."}) }

func open(names []string) error {
	files := make([]*os.File, 0, len(names))
	fill(files, names)
	for _, f := range files[:len(names)] {
		f.Close()
	}
	return nil
}

func fill(files []*os.File, names []string) error {
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		files = append(files, f)
	}
	return nil
}
`},
	// A dialer gives no connection for a context that has ended. A listener does.
	{name: "dialended", code: `
func demo() {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer ln.Close()
	dial(ln.Addr().String())
}

func dial(addr string) error {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	conn, err := new(net.Dialer).DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	if _, err := os.Stat("missing"); err != nil {
		return err
	}
	return conn.Close()
}
`},
	{name: "dialcanceledlater", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer ln.Close()
	dial(ln.Addr().String())
}

func dial(addr string) error {
	ctx, cancel := context.WithCancel(context.Background())
	conn, err := new(net.Dialer).DialContext(ctx, "tcp", addr)
	cancel()
	if err != nil {
		return err
	}
	if _, err := os.Stat("missing"); err != nil {
		return err
	}
	return conn.Close()
}
`},
	{name: "listenended", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { listen() }

func listen() error {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ln, err := new(net.ListenConfig).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	if _, err := os.Stat("missing"); err != nil {
		return err
	}
	return ln.Close()
}
`},
	// The read of a folder fails.
	{name: "failedread", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read(".") }

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if _, err := io.ReadAll(f); err != nil {
		return err
	}
	return f.Close()
}
`},
	{name: "failedhelper", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read(".") }

func size(f *os.File) (int, error) {
	data, err := io.ReadAll(f)
	if err != nil {
		return 0, fmt.Errorf("read: %w", err)
	}
	return len(data), nil
}

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if _, err := size(f); err != nil {
		return err
	}
	return f.Close()
}
`},
	// The environment always accepts this name. Only a wrong name gives an error.
	{name: "setenv", rule: report.RuleResourceLeak, code: `
func demo() { set("case.go") }

func set(name string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if err := os.Setenv("DEMO", "1"); err != nil {
		return err
	}
	return f.Close()
}
`},
	// This argument excludes the only call that can fail.
	{name: "failconstant", rule: report.RuleResourceLeak, code: `
func demo() { read(".") }

func maybe(remove bool) error {
	if remove {
		return os.Remove("missing")
	}
	return nil
}

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if err := maybe(false); err != nil {
		return err
	}
	return f.Close()
}
`},
	{name: "failconstanttrue", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read(".") }

func maybe(remove bool) error {
	if remove {
		return os.Remove("missing")
	}
	return nil
}

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if err := maybe(true); err != nil {
		return err
	}
	return f.Close()
}
`},
	{name: "failmode", rule: report.RuleResourceLeak, code: `
func demo() { read(".") }

func clean(mode string, n int) error {
	switch mode {
	case "none", "":
		return nil
	case "one":
		if n == 0 {
			return nil
		}
	}
	return os.Remove("missing")
}

func again(mode string) error { return clean(mode, 0) }

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if err := again("none"); err != nil {
		return err
	}
	if err := again("one"); err != nil {
		return err
	}
	return f.Close()
}
`},
	{name: "failmodeother", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read(".") }

func clean(mode string, n int) error {
	switch mode {
	case "none", "":
		return nil
	case "one":
		if n == 0 {
			return nil
		}
	}
	return os.Remove("missing")
}

func again(mode string) error { return clean(mode, 0) }

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if err := again("all"); err != nil {
		return err
	}
	return f.Close()
}
`},
	// The caller sets the field that prevents the failure.
	{name: "failfield", rule: report.RuleResourceLeak, code: `
type store struct{ dry bool }

func demo() { read(".") }

func (s *store) remove() error {
	if s.dry {
		return nil
	}
	return os.Remove("missing")
}

func newStore(dry bool) *store { return &store{dry: dry} }

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	s := &store{dry: true}
	if err := s.remove(); err != nil {
		return err
	}
	if err := newStore(true).remove(); err != nil {
		return err
	}
	return f.Close()
}
`},
	// The error of the last call is in a variable that the other branch also sets.
	{name: "failnamed", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read(".") }

func remove(names []string) (err error) {
	if len(names) > 1 {
		defer func() {
			if err == nil {
				err = os.Remove("missing")
			}
		}()
		for _, name := range names {
			if err = os.Remove(name); err != nil {
				return
			}
		}
		err = nil
	} else {
		err = os.Remove("missing")
	}
	return
}

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if err := remove([]string{name}); err != nil {
		return err
	}
	return f.Close()
}
`},
	// The function opens something only for the argument nil.
	{name: "failnil", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read(".") }

func load(data *bytes.Buffer) error {
	if data == nil {
		return os.Remove("missing")
	}
	return nil
}

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if err := load(nil); err != nil {
		return err
	}
	return f.Close()
}
`},
	{name: "failnotnil", code: `
func demo() { read(".") }

func load(data *bytes.Buffer) error {
	if data == nil {
		return os.Remove("missing")
	}
	return nil
}

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if err := load(new(bytes.Buffer)); err != nil {
		return err
	}
	return f.Close()
}
`},
	// The loop does nothing for this argument.
	{name: "failempty", rule: report.RuleResourceLeak, code: `
func demo() { read(".") }

func each(names []string, do func(string) error) error {
	for _, name := range names {
		if err := do(name); err != nil {
			return err
		}
	}
	return nil
}

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if err := each(nil, os.Remove); err != nil {
		return err
	}
	return f.Close()
}
`},
	// Two functions call each other, and one of them reaches the operating system.
	{name: "failcycle", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read(".") }

func remove(n int) error {
	if err := os.Remove("missing"); err != nil {
		return err
	}
	return next(n)
}

func next(n int) error {
	if n == 0 {
		return nil
	}
	return remove(n - 1)
}

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if err := next(2); err != nil {
		return err
	}
	return f.Close()
}
`},
	{name: "cyclewithoutfail", rule: report.RuleResourceLeak, code: `
func demo() { read(".") }

func even(n int) error {
	if n == 0 {
		return nil
	}
	return odd(n - 1)
}

func odd(n int) error {
	if n == 0 {
		return nil
	}
	return even(n - 1)
}

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if err := even(2); err != nil {
		return err
	}
	return f.Close()
}
`},
	// The only object of the interface never fails.
	{name: "failinterface", rule: report.RuleResourceLeak, code: `
type sink interface{ put(s string) error }

type list struct{ all []string }

func (l *list) put(s string) error { l.all = append(l.all, s); return nil }

func demo() { read(".", &list{}) }

func read(name string, s sink) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if err := s.put(name); err != nil {
		return err
	}
	return f.Close()
}
`},
	{name: "failtypeparameter", rule: report.RuleResourceLeak, code: `
type list struct{ all []string }

func (l *list) Put(s string) error { l.all = append(l.all, s); return nil }

func demo() { read(".", &list{}) }

func read[T interface{ Put(string) error }](name string, s T) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if err := s.Put(name); err != nil {
		return err
	}
	return f.Close()
}
`},
	{name: "failwriterparameter", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() {
	r, w, _ := os.Pipe()
	r.Close()
	w.Close()
	read(".", w)
}

func read(name string, w io.Writer) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, name); err != nil {
		return err
	}
	return f.Close()
}
`},
	// A writer in memory never fails, also behind other writers.
	{name: "failrecorder", rule: report.RuleResourceLeak, code: `
type counter struct{ n int }

func (c *counter) Write(p []byte) (int, error) { c.n += len(p); return len(p), nil }

type page struct{ out io.Writer }

func (p *page) show(s string) error { _, err := io.WriteString(p.out, s); return err }

func demo() { read(".") }

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	var w http.ResponseWriter = httptest.NewRecorder()
	if _, err := io.WriteString(w, name); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(io.MultiWriter(&buf, &counter{}), name); err != nil {
		return err
	}
	if _, err := io.Copy(io.Discard, io.MultiReader(strings.NewReader(name), &buf)); err != nil {
		return err
	}
	p := &page{out: &buf}
	if err := p.show(name); err != nil {
		return err
	}
	return f.Close()
}
`},
	{name: "failmultipart", rule: report.RuleResourceLeak, code: `
func demo() { read(".") }

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	m := multipart.NewWriter(&buf)
	if err := m.WriteField("name", name); err != nil {
		return err
	}
	if err := m.Close(); err != nil {
		return err
	}
	b := bufio.NewWriter(&buf)
	b.WriteString(name)
	if err := b.Flush(); err != nil {
		return err
	}
	return f.Close()
}
`},
	{name: "failflush", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read(".") }

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	out, err := os.Open(name)
	if err != nil {
		f.Close()
		return err
	}
	defer out.Close()
	b := bufio.NewWriter(out)
	b.WriteString(name)
	if err := b.Flush(); err != nil {
		return err
	}
	return f.Close()
}
`},
	// These contexts never end.
	{name: "failcontext", rule: report.RuleResourceLeak, code: `
func demo() { read(".") }

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := context.Cause(context.WithoutCancel(ctx)); err != nil {
		return err
	}
	return f.Close()
}
`},
	{name: "failcontextparameter", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	read(ctx, ".")
}

func read(ctx context.Context, name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return f.Close()
}
`},
	// The standard library fails only for other arguments.
	{name: "failarguments", rule: report.RuleResourceLeak, code: `
func demo() { read(".") }

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if _, err := time.LoadLocation("UTC"); err != nil {
		return err
	}
	if _, err := http.NewRequest("GET", "http://localhost", nil); err != nil {
		return err
	}
	if _, err := net.LookupHost("127.0.0.1"); err != nil {
		return err
	}
	if _, err := net.ResolveTCPAddr("tcp", "127.0.0.1:80"); err != nil {
		return err
	}
	return f.Close()
}
`},
	{name: "faillisten", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() {
	ln, err := net.Listen("tcp", "127.0.0.1:39417")
	if err == nil {
		defer ln.Close()
	}
	read(".")
}

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:39417")
	if err != nil {
		return err
	}
	ln.Close()
	return f.Close()
}
`},
	// The function in the argument never fails.
	{name: "failcallback", code: `
func demo() { read(".") }

func retry(work func() error) error {
	if err := work(); err != nil {
		return work()
	}
	return nil
}

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	n := 0
	if err := retry(func() error { n++; return nil }); err != nil {
		return err
	}
	return f.Close()
}
`},
	{name: "failcallbackreal", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read(".") }

func retry(work func() error) error {
	for range 3 {
		if err := work(); err == nil {
			return nil
		}
	}
	return work()
}

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if err := retry(func() error { return os.Remove("missing") }); err != nil {
		return err
	}
	return f.Close()
}
`},
	// The function adds text only to an error, and hides an expected one.
	{name: "failhidden", code: `
func demo() { read(".") }

func remove(name string) error {
	if err := os.Remove(name); err != nil {
		return nil
	}
	return nil
}

func wrap(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("remove: %w", err)
}

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if err := wrap(remove("missing")); err != nil {
		return err
	}
	return f.Close()
}
`},
	{name: "failnothidden", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read(".") }

func remove(name string) error {
	if err := os.Remove(name); err != nil {
		return err
	}
	return nil
}

func wrap(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("remove: %w", err)
}

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if err := wrap(remove("missing")); err != nil {
		return err
	}
	return f.Close()
}
`},
	{name: "failwrapped", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read(".") }

func remove(name string) error { return wrap(os.Remove(name)) }

func wrap(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("remove: %w", err)
}

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if err := remove("missing"); err != nil {
		return err
	}
	return f.Close()
}
`},
	// The caller excluded the text for which the function gives an error.
	{name: "parsechecked", rule: report.RuleUseAfterError, code: `
type config struct{ n int }

func parse(s string) (*config, error) {
	if s == "" {
		return nil, errors.New("empty")
	}
	return &config{len(s)}, nil
}

func demo() {
	size("")
	size("a")
}

func size(s string) int {
	if s == "" {
		return 0
	}
	c, err := parse(s)
	if err != nil {
		fmt.Println(err)
	}
	return c.n
}
`},
	// NewRequest never fails for these constant texts.
	{name: "parseconstant", code: `
func demo() { fmt.Println(request().Method) }

func request() *http.Request {
	req, err := http.NewRequest("GET", "http://localhost", nil)
	if err != nil {
		fmt.Println(err)
	}
	req.Header.Set("Accept", "text/plain")
	return req
}
`},
	{name: "parsegiven", rule: report.RuleUseAfterError, code: `
func demo() { fmt.Println(request("http://localhost").Method) }

func request(url string) *http.Request {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		fmt.Println(err)
	}
	req.Header.Set("Accept", "text/plain")
	return req
}
`},
	{name: "parseearly", code: `
func demo() { request() }

func request() error {
	req, err := http.NewRequest("GET", "http://localhost", nil)
	req.Header.Set("Accept", "text/plain")
	if err != nil {
		return err
	}
	return nil
}
`},
	{name: "parseearlygiven", rule: report.RuleEarlyUse, code: `
func demo() { request("http://localhost") }

func request(url string) error {
	req, err := http.NewRequest("GET", url, nil)
	req.Header.Set("Accept", "text/plain")
	if err != nil {
		return err
	}
	return nil
}
`},
	{name: "statafter", rule: report.RuleUseAfterError, shows: "panic", code: `
func demo() { size("missing") }

func size(name string) int64 {
	info, err := os.Stat(name)
	if err != nil {
		fmt.Println(err)
	}
	return info.Size()
}
`},
	// Stat never gives io.EOF, so the use of the information needs a different error.
	{name: "stateof", rule: report.RuleUseAfterError, code: `
func demo() { name(".") }

func name(path string) string {
	info, err := os.Stat(path)
	if err != nil && !errors.Is(err, io.EOF) {
		return ""
	}
	return info.Name()
}
`},
	{name: "statnotexist", rule: report.RuleUseAfterError, shows: "panic", unproven: true, code: `
func demo() { name("missing") }

func name(path string) string {
	info, err := os.Stat(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return ""
	}
	return info.Name()
}
`},
	// NewRequestWithContext always fails if the context is nil.
	{name: "nilcontext", rule: report.RuleUseAfterError, shows: "panic", code: `
func demo() { method() }

func method() string {
	req, err := http.NewRequestWithContext(nil, "GET", "http://localhost", nil)
	if err != nil {
		fmt.Println(err)
	}
	return req.Method
}
`},
	{name: "givencontext", code: `
func demo() { method(context.Background()) }

func method(ctx context.Context) string {
	req, err := http.NewRequestWithContext(ctx, "GET", "http://localhost", nil)
	if err != nil {
		fmt.Println(err)
	}
	return req.Method
}
`},
	{name: "givencontextandtext", rule: report.RuleUseAfterError, code: `
func demo() { method(context.Background(), "http://localhost") }

func method(ctx context.Context, url string) string {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		fmt.Println(err)
	}
	return req.Method
}
`},
	{name: "loadafter", rule: report.RuleUseAfterError, shows: "panic", code: `
type config struct{ n int }

func load(name string) (*config, error) {
	data, err := os.ReadFile(name)
	if err != nil {
		return nil, fmt.Errorf("load: %w", err)
	}
	return &config{len(data)}, nil
}

func demo() { size("missing") }

func size(name string) int {
	c, err := load(name)
	if err != nil {
		fmt.Println(err)
	}
	return c.n
}
`},
	// These calls always give an error. Thus the function never gets to its last statement.
	{name: "alwaysserve", rule: report.RuleResourceLeak, code: `
func demo() {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	ln.Close()
	serve(ln, ".")
}

func serve(ln net.Listener, name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if err := (&http.Server{}).Serve(ln); err != nil {
		f.Close()
		return err
	}
	return nil
}
`},
	{name: "alwaysloop", rule: report.RuleResourceLeak, code: `
func demo() {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	ln.Close()
	serve(ln, ".")
}

func accept(ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		c.Close()
	}
}

func run(ln net.Listener) error { return accept(ln) }

func serve(ln net.Listener, name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if err := run(ln); err != nil {
		f.Close()
		return err
	}
	return nil
}
`},
	{name: "alwaysdone", rule: report.RuleResourceLeak, code: `
func demo() {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	read(ctx, ".")
	choose(ctx, ".", make(chan int))
}

func wait(ctx context.Context) error {
	<-ctx.Done()
	return ctx.Err()
}

func read(ctx context.Context, name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if err := wait(ctx); err != nil {
		f.Close()
		return err
	}
	return nil
}

func choose(ctx context.Context, name string, stop chan int) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		if err := context.Cause(ctx); err != nil {
			f.Close()
			return err
		}
		return nil
	case <-stop:
		return f.Close()
	}
}
`},
	{name: "alwaysvariable", rule: report.RuleResourceLeak, code: `
var errNotReady = errors.New("not ready")

func ready() error { return errNotReady }

func demo() { read(".") }

func wrap(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("read: %w", err)
}

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if err := ready(); err != nil {
		if err := wrap(err); err != nil {
			f.Close()
			return err
		}
		return nil
	}
	return nil
}
`},
	// Other code can assign nil to the variable, so that the function continues.
	{name: "changedvariable", rule: report.RuleResourceLeak, shows: "file", code: `
var errNotReady = errors.New("not ready")

func ready() error { return errNotReady }

func demo() {
	errNotReady = nil
	read(".")
}

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if err := ready(); err != nil {
		f.Close()
		return err
	}
	return nil
}
`},
	// ReadAll never gives this error.
	{name: "nevereof", rule: report.RuleResourceLeak, code: `
func demo() { read(".") }

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	_, err = io.ReadAll(f)
	if err == io.EOF {
		return nil
	}
	f.Close()
	return err
}
`},
	{name: "neverunexpected", rule: report.RuleResourceLeak, code: `
func demo() { read(".") }

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	_, err = os.Stat("missing")
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return nil
	}
	f.Close()
	return err
}
`},
	{name: "eofreal", rule: report.RuleResourceLeak, shows: "file", unproven: true, code: `
func demo() { read("/dev/null") }

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	_, err = f.Read(make([]byte, 1))
	if err == io.EOF {
		return nil
	}
	f.Close()
	return err
}
`},
	{name: "notexistreal", rule: report.RuleResourceLeak, shows: "file", unproven: true, code: `
func demo() { read(".") }

func stat(name string) error {
	if _, err := os.Stat(name); err != nil {
		return fmt.Errorf("stat: %w", err)
	}
	return nil
}

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if err := stat("missing"); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return f.Close()
}
`},
	// The reader keeps the error of the file until a method returns it.
	{name: "failreader", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read(".") }

func read(name string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	data, err := os.Open(name)
	if err != nil {
		f.Close()
		return err
	}
	defer data.Close()
	if _, err := bufio.NewReader(data).ReadString('\n'); err != nil {
		return err
	}
	return f.Close()
}
`},
	{name: "failscanner", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read(".") }

func read(name string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	data, err := os.Open(name)
	if err != nil {
		f.Close()
		return err
	}
	defer data.Close()
	lines := bufio.NewScanner(data)
	for lines.Scan() {
	}
	if err := lines.Err(); err != nil {
		return err
	}
	return f.Close()
}
`},
	{name: "failscannermemory", rule: report.RuleResourceLeak, code: `
func demo() { read(".") }

func read(name string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	lines := bufio.NewScanner(strings.NewReader(name))
	for lines.Scan() {
	}
	if err := lines.Err(); err != nil {
		return err
	}
	return f.Close()
}
`},
	{name: "failbuffer", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read(".") }

func read(name string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	data, err := os.Open(name)
	if err != nil {
		f.Close()
		return err
	}
	defer data.Close()
	if _, err := io.ReadFull(data, make([]byte, 4)); err != nil {
		return err
	}
	return f.Close()
}
`},
	{name: "faillog", rule: report.RuleResourceLeak, code: `
func demo() { read(".") }

func read(name string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	if err := log.New(&buf, "", 0).Output(1, name); err != nil {
		return err
	}
	return f.Close()
}
`},
	{name: "failping", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read(sql.OpenDB(broken{})) }

type broken struct{}

func (broken) Connect(context.Context) (driver.Conn, error) { return nil, errors.New("broken") }
func (broken) Driver() driver.Driver                        { return nil }

func read(db *sql.DB) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if err := db.Ping(); err != nil {
		return err
	}
	return f.Close()
}
`},
	{name: "failget", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read(".") }

func read(name string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	resp, err := http.Get("http://127.0.0.1:1/" + name)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return f.Close()
}
`},
	// The program continues only if the call failed.
	{name: "expectederror", code: `
func demo() { read("missing") }

func isMissing(err error) bool { return err != nil && errors.Is(err, os.ErrNotExist) }

func read(name string) {
	_, err := os.Open(name)
	if !isMissing(err) {
		panic("the file exists")
	}
	func() { fmt.Println(err) }()
}
`},
	{name: "expectedfalse", code: `
func demo() { read("missing", false) }

func isMissing(err error) bool { return err != nil && errors.Is(err, os.ErrNotExist) }

func read(name string, again bool) {
	_, err := os.Open(name)
	if isMissing(err) == false {
		panic("the file exists")
	}
}
`},
	{name: "expectedfile", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read(".") }

func isMissing(err error) bool { return err != nil && errors.Is(err, os.ErrNotExist) }

func read(name string) {
	_, err := os.Open(name)
	if isMissing(err) {
		panic("the file does not exist")
	}
}
`},
	{name: "expectedvariable", rule: report.RuleResourceLeak, code: `
func demo() { read("missing", false) }

func isMissing(err error) bool { return err != nil && errors.Is(err, os.ErrNotExist) }

func read(name string, again bool) {
	_, err := os.Open(name)
	ok := isMissing(err)
	if again {
		ok = isMissing(err)
	}
	if !ok {
		panic("the file exists")
	}
}
`},
	{name: "expectedmissing", code: `
func demo() { read("missing", false) }

func isMissing(err error) bool { return err != nil && errors.Is(err, os.ErrNotExist) }

func read(name string, again bool) {
	_, err := os.Open(name)
	if !os.IsNotExist(err) {
		panic("the file exists")
	}
}
`},
	{name: "expectedmissingfalse", code: `
func demo() { read("missing", false) }

func isMissing(err error) bool { return err != nil && errors.Is(err, os.ErrNotExist) }

func read(name string, again bool) {
	_, err := os.Open(name)
	if os.IsNotExist(err) == false {
		panic("the file exists")
	}
}
`},
	{name: "expectedmissingleft", code: `
func demo() { read("missing", false) }

func isMissing(err error) bool { return err != nil && errors.Is(err, os.ErrNotExist) }

func read(name string, again bool) {
	_, err := os.Open(name)
	if false == os.IsNotExist(err) {
		panic("the file exists")
	}
}
`},
	// Each side of the condition has the defect.
	{name: "eachside", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read(".", false) }

func read(name string, verbose bool) string {
	f, err := os.Open(name)
	if err != nil {
		return ""
	}
	if verbose {
		fmt.Println("open")
	}
	return f.Name()
}
`},
	// The level tells that the call returns.
	{name: "loglevel", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read(".") }

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if _, err := io.ReadAll(f); err != nil {
		logf(3, err)
		return err
	}
	return f.Close()
}

func logf(level int, err error) { write(level, err.Error()) }

func write(level int, text string) {
	fmt.Println(text)
	if level <= 1 {
		os.Exit(0)
	}
}
`},
	// The level tells that the call ends the program.
	{name: "fatallevel", rule: report.RuleResourceLeak, code: `
func demo() { read(".") }

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if _, err := io.ReadAll(f); err != nil {
		logf(1, err)
		return err
	}
	return f.Close()
}

func logf(level int, err error) { write(level, err.Error()) }

func write(level int, text string) {
	fmt.Println(text)
	if level <= 1 {
		os.Exit(0)
	}
}
`},
	// The conditions on a way relate to each other: a later condition can always have the same result.
	{name: "bothresults", code: `
func demo() {
	var a account
	for _, name := range []string{".", "missing", ".", "missing"} {
		a.read(name)
	}
}

type account struct{ mu sync.Mutex }

func work(name string) error {
	_, err := os.Stat(name)
	return err
}

func (a *account) read(name string) error {
	a.mu.Lock()
	err := work(name)
	switch {
	case err == nil:
		a.mu.Unlock()
		return nil
	case err != nil:
		a.mu.Unlock()
		return err
	}
	return nil
}
`},
	{name: "resultflag", code: `
func demo() {
	var a account
	for _, name := range []string{".", "missing", ".", "missing"} {
		a.read(name)
	}
}

type account struct{ mu sync.Mutex }

func work(name string) error {
	_, err := os.Stat(name)
	return err
}

func (a *account) read(name string) error {
	a.mu.Lock()
	err := work(name)
	ok := err == nil
	if ok {
		a.mu.Unlock()
		return nil
	}
	if err != nil {
		a.mu.Unlock()
		return err
	}
	return nil
}
`},
	{name: "resultflaglost", rule: report.RuleMissingUnlock, shows: "deadlock", code: `
func demo() {
	var a account
	for _, name := range []string{".", "missing", ".", "missing"} {
		a.read(name)
	}
}

type account struct{ mu sync.Mutex }

func work(name string) error {
	_, err := os.Stat(name)
	return err
}

func (a *account) read(name string) error {
	a.mu.Lock()
	err := work(name)
	ok := err == nil
	if ok {
		a.mu.Unlock()
		return nil
	}
	return err
}
`},
	{name: "twocomparisons", code: `
func demo() {
	var a account
	for _, name := range []string{".", "missing", ".", "missing"} {
		a.read(name)
	}
}

type account struct{ mu sync.Mutex }

func work(name string) error {
	_, err := os.Stat(name)
	return err
}

func (a *account) read(name string) error {
	a.mu.Lock()
	err := work(name)
	if err != nil && err != io.EOF {
		a.mu.Unlock()
		return err
	}
	if err != nil && err != io.EOF {
		return err
	}
	a.mu.Unlock()
	return nil
}
`},
	{name: "missingbetween", code: `
func demo() {
	var a account
	for _, name := range []string{".", "missing", ".", "missing"} {
		a.read(name)
	}
}

type account struct{ mu sync.Mutex }

func work(name string) error {
	_, err := os.Stat(name)
	return err
}

func (a *account) read(name string) error {
	a.mu.Lock()
	err := work(name)
	switch {
	case err == nil:
		a.mu.Unlock()
		return nil
	case errors.Is(err, os.ErrNotExist):
		a.mu.Unlock()
		return nil
	case err != nil:
		a.mu.Unlock()
		return err
	}
	return nil
}
`},
	{name: "missinghandled", rule: report.RuleMissingUnlock, shows: "deadlock", code: `
func demo() {
	var a account
	for _, name := range []string{".", "missing", ".", "missing"} {
		a.read(name)
	}
}

type account struct{ mu sync.Mutex }

func work(name string) error {
	_, err := os.Stat(name)
	return err
}

func (a *account) read(name string) error {
	a.mu.Lock()
	err := work(name)
	if errors.Is(err, os.ErrPermission) {
		a.mu.Unlock()
		return nil
	}
	if err != nil {
		return err
	}
	a.mu.Unlock()
	return nil
}
`},
	{name: "resultbefore", code: `
func demo() {
	var a account
	for _, name := range []string{".", "missing", ".", "missing"} {
		a.read(name)
	}
}

type account struct{ mu sync.Mutex }

func work(name string) error {
	_, err := os.Stat(name)
	return err
}

func (a *account) read(name string) error {
	err := work(name)
	if err != nil {
		fmt.Println(err)
	}
	failed := err != nil
	a.mu.Lock()
	if err == nil {
		a.mu.Unlock()
		return nil
	}
	if failed {
		a.mu.Unlock()
		return err
	}
	return nil
}
`},
	{name: "resultlogged", rule: report.RuleMissingUnlock, shows: "deadlock", code: `
func demo() {
	var a account
	for _, name := range []string{".", "missing", ".", "missing"} {
		a.read(name)
	}
}

type account struct{ mu sync.Mutex }

func work(name string) error {
	_, err := os.Stat(name)
	return err
}

func (a *account) read(name string) error {
	err := work(name)
	if err != nil {
		fmt.Println(err)
	}
	a.mu.Lock()
	if err != nil {
		return err
	}
	a.mu.Unlock()
	return nil
}
`},
	{name: "resultlater", code: `
func demo() {
	var a account
	for _, name := range []string{".", "missing", ".", "missing"} {
		a.read(name)
	}
}

type account struct{ mu sync.Mutex }

func work(name string) error {
	_, err := os.Stat(name)
	return err
}

func (a *account) read(name string) error {
	failed := false
	a.mu.Lock()
	err := work(name)
	if err != nil {
		failed = true
	}
	if err == nil {
		a.mu.Unlock()
	}
	if failed {
		a.mu.Unlock()
		return err
	}
	return nil
}
`},
	{name: "receivedinboth", code: `
func demo() { read("."); read("missing") }

func read(name string) error {
	ch := make(chan int)
	go func() { ch <- 1 }()
	_, err := os.Stat(name)
	if err == nil {
		<-ch
	}
	if err != nil {
		<-ch
		return err
	}
	return nil
}
`},
	{name: "receivedinone", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() { read("."); read("missing") }

func read(name string) error {
	ch := make(chan int)
	go func() { ch <- 1 }()
	_, err := os.Stat(name)
	if err == nil {
		<-ch
	}
	if err != nil {
		return err
	}
	return nil
}
`},
	{name: "onequestion", code: `
func demo() { read("."); read("missing") }

func read(name string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	_, e := os.Stat(name)
	if errors.Is(e, os.ErrNotExist) {
		f.Close()
	}
	if errors.Is(e, os.ErrNotExist) {
		return e
	}
	return f.Close()
}
`},
	{name: "questionflag", code: `
func demo() { read("."); read("missing") }

func read(name string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	_, e := os.Stat(name)
	missing := errors.Is(e, os.ErrNotExist)
	if missing {
		f.Close()
	}
	if errors.Is(e, os.ErrNotExist) {
		return e
	}
	return f.Close()
}
`},
	{name: "missingnotnil", code: `
func demo() { read("."); read("missing") }

func read(name string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	_, e := os.Stat(name)
	if os.IsNotExist(e) {
		if e != nil {
			f.Close()
			return e
		}
		return nil
	}
	return f.Close()
}
`},
	{name: "twoquestions", rule: report.RuleResourceLeak, code: `
func demo() { read("."); read("missing") }

func read(name string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	_, e := os.Stat(name)
	if os.IsNotExist(e) {
		f.Close()
		return e
	}
	if errors.Is(e, os.ErrNotExist) {
		return e
	}
	return f.Close()
}
`},
	{name: "twonames", code: `
func demo() { read("."); read("missing") }

func read(name string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	_, e := os.Stat(name)
	if errors.Is(e, fs.ErrNotExist) {
		f.Close()
		return e
	}
	if errors.Is(e, os.ErrNotExist) {
		return e
	}
	return f.Close()
}
`},
	{name: "ownquestion", rule: report.RuleResourceLeak, code: `
func demo() { read("."); read("missing") }

func isFailure(err error) bool { return err != nil && len(err.Error()) > 3 }

func read(name string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	_, e := os.Stat(name)
	if isFailure(e) {
		f.Close()
		return e
	}
	if e != nil {
		return e
	}
	return f.Close()
}
`},
	{name: "foundtype", rule: report.RuleResourceLeak, code: `
func demo() { read("."); read("missing") }

func read(name string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	_, e := os.Stat(name)
	var target *os.PathError
	if errors.As(e, &target); target != nil {
		f.Close()
		return e
	}
	if e != nil {
		return e
	}
	return f.Close()
}
`},
	{name: "otherquestion", rule: report.RuleResourceLeak, shows: "file", unproven: true, code: `
func demo() { read("."); read("missing") }

func read(name string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	_, e := os.Stat(name)
	if errors.Is(e, os.ErrPermission) {
		f.Close()
		return e
	}
	if errors.Is(e, os.ErrNotExist) {
		return e
	}
	return f.Close()
}
`},
	{name: "eachresult", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read("."); read("missing") }

func read(name string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	_, e := os.Stat(name)
	size := 1
	if e != nil {
		size = 2
	}
	if size == 3 {
		return nil
	}
	if e == nil {
		return f.Close()
	}
	return e
}
`},
	{name: "nilexcluded", code: `
func demo() { size("."); size("missing") }

type config struct{ size int }

func find(name string) (*config, error) {
	_, err := os.Stat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &config{}, nil
}

func size(name string) int {
	c, err := find(name)
	if err == nil && c == nil {
		return 0
	}
	if err != nil {
		return 0
	}
	return c.size
}
`},
	{name: "nilnever", rule: report.RuleNilResultUse, code: `
func demo() { size("."); size("missing") }

type config struct{ size int }

func find(name string) (*config, error) {
	_, err := os.Stat(name)
	if err == nil {
		return &config{}, nil
	}
	if err != nil {
		return nil, err
	}
	return nil, nil
}

func size(name string) int {
	c, err := find(name)
	if err != nil {
		return 0
	}
	return c.size
}
`},
	{name: "nilpossible", rule: report.RuleNilResultUse, shows: "panic", unproven: true, code: `
func demo() { size("."); size("missing") }

type config struct{ size int }

func find(name string) (*config, error) {
	_, err := os.Stat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &config{}, nil
}

func size(name string) int {
	c, err := find(name)
	if err != nil {
		return 0
	}
	return c.size
}
`},
	{name: "eachstatus", rule: report.RuleHTTPBodyLeak, shows: "file", says: "if the server sends a status below 200;", code: `
func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 101 Unusual\r\nConnection: Upgrade\r\nUpgrade: other\r\n\r\n")
	}()
	get("http://" + listener.Addr().String())
}

func get(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 200 {
		return resp.Body.Close()
	}
	return errors.New("status")
}
`},
	{name: "switchedstatus", rule: report.RuleHTTPBodyLeak, shows: "file", says: "if the server sends the status 101;", code: `
func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 101 Unusual\r\nConnection: Upgrade\r\nUpgrade: other\r\n\r\n")
	}()
	get("http://" + listener.Addr().String())
}

func get(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	if resp.StatusCode > 100 && resp.StatusCode < 200 {
		return errors.New("status")
	}
	return resp.Body.Close()
}
`},
	// The code reads the response, and then stores the data in it.
	{name: "replacedbody", code: `
func demo() {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "text") }))
	defer server.Close()
	get(server.URL)
}

func get(url string) ([]byte, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	cancel()
	if err != nil {
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(data))
	return io.ReadAll(resp.Body)
}
`},
	// Only some paths replace the body.
	{name: "replacedbodyonpath", rule: report.RuleAfterCancel, code: `
func demo() {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "text") }))
	defer server.Close()
	get(server.URL)
}

func get(url string) ([]byte, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 200 {
		resp.Body = http.NoBody
	}
	cancel()
	return io.ReadAll(resp.Body)
}
`},
	// A function that gets the response replaces the body.
	{name: "replacedbodyincall", rule: report.RuleAfterCancel, code: `
func demo() {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "text") }))
	defer server.Close()
	get(server.URL)
}

func get(url string) ([]byte, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	httputil.DumpResponse(resp, true)
	cancel()
	return io.ReadAll(resp.Body)
}
`},
	// A function gets an object with the response, and replaces the body.
	{name: "replacedbodyinobject", rule: report.RuleAfterCancel, code: `
func demo() {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "text") }))
	defer server.Close()
	get(server.URL)
}

func get(url string) ([]byte, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	h := holder{resp}
	h.replace()
	cancel()
	return io.ReadAll(resp.Body)
}

type holder struct{ resp *http.Response }

func (h *holder) replace() { h.resp.Body = http.NoBody }
`},
	// A copy of the object also has the response.
	{name: "replacedbodyincopy", rule: report.RuleAfterCancel, code: `
func demo() {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "text") }))
	defer server.Close()
	get(server.URL)
}

func get(url string) ([]byte, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	h := holder{resp}
	replace(h)
	cancel()
	return io.ReadAll(resp.Body)
}

type holder struct{ resp *http.Response }

func replace(h holder) { h.resp.Body = http.NoBody }
`},
	// The function gets the address of the variable.
	{name: "replacedbodyinvariable", rule: report.RuleAfterCancel, code: `
func demo() {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "text") }))
	defer server.Close()
	get(server.URL)
}

func get(url string) ([]byte, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	replace(&resp)
	cancel()
	return io.ReadAll(resp.Body)
}

func replace(resp **http.Response) { (*resp).Body = http.NoBody }
`},
	// The scanner reads data in memory, and its connection cannot fail.
	{name: "scanreplacedbody", rule: report.RuleIterationError, code: `
func demo() {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "text") }))
	defer server.Close()
	count(server.URL)
}

func count(url string) (n int, err error) {
	resp, err := http.Get(url)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if _, err := httputil.DumpResponse(resp, true); err != nil {
		return 0, err
	}
	s := bufio.NewScanner(resp.Body)
	for s.Scan() {
		n++
	}
	return n, nil
}
`},
	// A client of net/http does not give its caller such a response.
	{name: "informationstatus", code: `
func demo() {
	for _, code := range []int{200, 201, 204, 206, 304, 404, 500, 503} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
			if code != 204 && code != 304 {
				io.WriteString(w, "text")
			}
		}))
		get(server.URL)
		server.Close()
	}
}

func get(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	if resp.StatusCode == 103 {
		return errors.New("status")
	}
	return resp.Body.Close()
}
`},
	{name: "largestatus", rule: report.RuleHTTPBodyLeak, code: `
func demo() {
	for _, code := range []int{200, 201, 204, 206, 304, 404, 500, 503} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
			if code != 204 && code != 304 {
				io.WriteString(w, "text")
			}
		}))
		get(server.URL)
		server.Close()
	}
}

func get(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	if resp.StatusCode > 999 {
		return errors.New("status")
	}
	return resp.Body.Close()
}
`},
	{name: "negativestatus", rule: report.RuleHTTPBodyLeak, code: `
func demo() {
	for _, code := range []int{200, 201, 204, 206, 304, 404, 500, 503} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
			if code != 204 && code != 304 {
				io.WriteString(w, "text")
			}
		}))
		get(server.URL)
		server.Close()
	}
}

func get(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	if resp.StatusCode < 0 {
		return errors.New("status")
	}
	return resp.Body.Close()
}
`},
	{name: "statusorder", rule: report.RuleHTTPBodyLeak, shows: "file", says: "if the server sends a status below 200;", code: `
func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 101 Unusual\r\nConnection: Upgrade\r\nUpgrade: other\r\n\r\n")
	}()
	get("http://" + listener.Addr().String())
}

func get(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	switch {
	case resp.StatusCode >= 500:
		resp.Body.Close()
		return errors.New("the server failed")
	case resp.StatusCode >= 400:
		resp.Body.Close()
		return errors.New("the request is wrong")
	case resp.StatusCode >= 200:
		return resp.Body.Close()
	}
	return errors.New("status")
}
`},
	{name: "smallstatus", rule: report.RuleHTTPBodyLeak, shows: "file", says: "if the server sends the status 0;", code: `
func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 099 Unusual\r\n\r\n")
	}()
	get("http://" + listener.Addr().String())
}

func get(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	if resp.StatusCode == 0 || resp.StatusCode < 100 {
		return errors.New("status")
	}
	return resp.Body.Close()
}
`},
	{name: "onlynocontent", code: `
func demo() {
	for _, code := range []int{200, 201, 204, 206, 304, 404, 500, 503} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
			if code != 204 && code != 304 {
				io.WriteString(w, "text")
			}
		}))
		get(server.URL)
		server.Close()
	}
}

func get(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	if resp.StatusCode < 205 && resp.StatusCode > 203 {
		return nil
	}
	return resp.Body.Close()
}
`},
	{name: "leftnocontent", rule: report.RuleHTTPBodyLeak, shows: "file", says: "if the server sends a status below 200;", code: `
func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 101 Unusual\r\nConnection: Upgrade\r\nUpgrade: other\r\n\r\n")
	}()
	get("http://" + listener.Addr().String())
}

func get(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 200 && resp.StatusCode != 204 {
		return resp.Body.Close()
	}
	return errors.New("no content")
}
`},
	{name: "statusclass", code: `
func demo() {
	for _, code := range []int{200, 201, 204, 206, 304, 404, 500, 503} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
			if code != 204 && code != 304 {
				io.WriteString(w, "text")
			}
		}))
		get(server.URL)
		server.Close()
	}
}

func get(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 || resp.StatusCode < 200 {
		return resp.Body.Close()
	}
	if resp.StatusCode/100 != 2 {
		return errors.New("status")
	}
	return resp.Body.Close()
}
`},
	{name: "statusclasses", rule: report.RuleHTTPBodyLeak, shows: "file", says: "if the server sends a status below 200;", code: `
func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 099 Unusual\r\n\r\n")
	}()
	get("http://" + listener.Addr().String())
}

func get(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	switch resp.StatusCode / 100 {
	case 2, 3, 4, 5, 6, 7, 8, 9:
		return resp.Body.Close()
	}
	return errors.New("status")
}
`},
	{name: "statuswrong", rule: report.RuleHTTPBodyLeak, shows: "file", code: `
func demo() {
	for _, code := range []int{200, 201, 204, 206, 304, 404, 500, 503} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
			if code != 204 && code != 304 {
				io.WriteString(w, "text")
			}
		}))
		get(server.URL)
		server.Close()
	}
}

func get(url string) error {
	client := &http.Client{Transport: &http.Transport{MaxIdleConns: 1}}
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	if resp.StatusCode/100 == 2 {
		return resp.Body.Close()
	}
	if resp.StatusCode == 404 {
		return errors.New("not found")
	}
	return resp.Body.Close()
}
`},
	{name: "noelement", code: `
func demo() { read("missing") }

func read(name string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	var names []string
	for range names {
		if _, err := os.Stat(name); err != nil {
			return err
		}
	}
	return f.Close()
}
`},
	{name: "emptyslice", code: `
func demo() { read("missing") }

func read(name string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	names := make([]string, 0, 4)
	for i := 0; i < len(names); i++ {
		if _, err := os.Stat(name); err != nil {
			return err
		}
	}
	return f.Close()
}
`},
	{name: "emptymap", code: `
func demo() { read("missing") }

func read(name string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	names := map[string]bool{}
	for range names {
		if _, err := os.Stat(name); err != nil {
			return err
		}
	}
	return f.Close()
}
`},
	{name: "closedchannel", code: `
func demo() { read("missing") }

func read(name string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	ch := make(chan string)
	close(ch)
	for range ch {
		if _, err := os.Stat(name); err != nil {
			return err
		}
	}
	return f.Close()
}
`},
	{name: "neveriterates", code: `
func demo() { read("missing") }

type empty struct{}

func (empty) Next() bool { return false }

func read(name string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	var it empty
	for it.Next() {
		if _, err := os.Stat(name); err != nil {
			return err
		}
	}
	return f.Close()
}
`},
	{name: "knownlength", code: `
func demo() { read("missing", nil); read("missing", []string{"a"}) }

func read(name string, names []string) error {
	if len(names) > 0 {
		return nil
	}
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	for range names {
		if _, err := os.Stat(name); err != nil {
			return err
		}
	}
	return f.Close()
}
`},
	{name: "knownmap", rule: report.RuleResourceLeak, code: `
func demo() { read("missing", nil); read("missing", map[string]int{"a": 1}) }

func read(name string, names map[string]int) error {
	if len(names) > 0 {
		return nil
	}
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	for range names {
		if _, err := os.Stat(name); err != nil {
			return err
		}
	}
	return f.Close()
}
`},
	{name: "oneiteration", code: `
func demo() { read("missing") }

func read(name string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	for i := 0; i < 1; i++ {
		if i > 0 {
			return nil
		}
	}
	return f.Close()
}
`},
	{name: "someiteration", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read("missing") }

func read(name string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	for i := 0; i < 10; i++ {
		if _, err := os.Stat(name); err != nil {
			return err
		}
	}
	return f.Close()
}
`},
	{name: "builtslice", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read("missing", 2) }

func read(name string, count int) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	var names []string
	for range count {
		names = append(names, "a")
	}
	for range names {
		if _, err := os.Stat(name); err != nil {
			return err
		}
	}
	return f.Close()
}
`},
	{name: "comparedindex", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read("missing", []string{"a", "b"}) }

func read(name string, names []string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	for i := range names {
		if i < len(names)-1 {
			fmt.Println(i)
		}
	}
	if _, err := os.Stat(name); err != nil {
		return err
	}
	return f.Close()
}
`},
	{name: "panicafterfailure", code: `
func demo() {
	defer func() { recover() }()
	read(".", true)
}

func read(name string, must bool) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if _, err := io.ReadAll(f); err != nil {
		if must {
			f.Close()
			panic(err)
		}
		return err
	}
	return f.Close()
}
`},
	{name: "panicflag", rule: report.RuleResourceLeak, code: `
func demo() {
	defer func() { recover() }()
	read(".", true)
}

func read(name string, must bool) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	_, err = io.ReadAll(f)
	stop := err != nil && must
	if stop {
		f.Close()
		panic(err)
	}
	if err != nil {
		return err
	}
	return f.Close()
}
`},
	{name: "panicbefore", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read(".", false) }

func read(name string, wrong bool) error {
	if wrong {
		panic("wrong")
	}
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if _, err := io.ReadAll(f); err != nil {
		return err
	}
	return f.Close()
}
`},
	{name: "neverdone", code: `
func demo() { read() }

func read() {
	ch := make(chan int)
	go func() { ch <- 1 }()
	select {
	case <-ch:
	case <-context.Background().Done():
		return
	}
}
`},
	{name: "unusedchannel", code: `
func demo() { read() }

func read() {
	ch := make(chan int)
	stop := make(chan bool)
	go func() { ch <- 1 }()
	select {
	case <-ch:
	case <-stop:
		return
	}
}
`},
	{name: "donecontext", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for range 20 {
		read(ctx)
	}
}

func read(ctx context.Context) {
	ch := make(chan int)
	go func() { ch <- 1 }()
	select {
	case <-ch:
	case <-ctx.Done():
		return
	}
}
`},
	{name: "surelyready", code: `
func demo() { read(".") }

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	ch := make(chan int, 1)
	ch <- 1
	select {
	case <-ch:
		return f.Close()
	default:
		return nil
	}
}
`},
	{name: "possiblyready", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read(".", 0) }

func read(name string, count int) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	ch := make(chan int, 1)
	for range count {
		ch <- 1
	}
	select {
	case <-ch:
		return f.Close()
	default:
		return nil
	}
}
`},
	{name: "reopened", code: `
func demo() { read("missing") }

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		err = try(func() error {
			if f, err = os.Open(name); err != nil {
				return err
			}
			return nil
		})
	}
	if err != nil {
		return err
	}
	return f.Close()
}

func try(f func() error) error { return f() }
`},
	{name: "largeunsigned", code: `
func demo() { read(".", 1<<63) }

func read(name string, x uint64) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if x > 1<<63-1 {
		return f.Close()
	}
	return f.Close()
}
`},
	{name: "largeunsignedleak", code: `
func demo() { read(".", 1) }

func read(name string, x uint64) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if x > 1<<63-1 {
		return nil
	}
	return f.Close()
}
`},
	{name: "largeunsignedclosed", code: `
func demo() { read(".", 1<<63) }

func read(name string, x uint64) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if x > 1<<63-1 {
		return f.Close()
	}
	return nil
}
`},
	{name: "lasthalf", rule: report.RuleResourceLeak, code: `
func demo() { read(".", 1) }

func read(name string, x int64) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if x/2 == (1<<63-1)/2 && x == 1<<63-2 {
		return nil
	}
	return f.Close()
}
`},
	{name: "fourloops", rule: report.RuleResourceLeak, code: `
func demo() { read(".", 1) }

func read(name string, n int) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	for i := 0; i < n; i++ {
		for j := 0; j < n; j++ {
			for k := 0; k < n; k++ {
				for l := 0; l < n; l++ {
					if i == 1 && j == 2 && k == 3 && l == 4 {
						return nil
					}
				}
			}
		}
	}
	return f.Close()
}
`},
	{name: "tworuns", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read(".") }

func read(name string) {
	free := make(chan int, 1)
	var wg sync.WaitGroup
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f, err := os.Open(name)
			if err != nil {
				return
			}
			select {
			case free <- 1:
				f.Close()
			default:
			}
		}()
	}
	wg.Wait()
}
`},
	{name: "twocalls", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read(".") }

func read(name string) {
	free := make(chan int, 1)
	open := func() {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		select {
		case free <- 1:
			f.Close()
		default:
		}
	}
	open()
	open()
}
`},
	{name: "sameprefix", code: `
func demo() { read(".", "b") }

func read(name, mode string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if strings.HasPrefix(mode, "a") {
		f.Close()
	}
	if strings.HasPrefix(mode, "a") {
		return nil
	}
	return f.Close()
}
`},
	{name: "erroralias", rule: report.RuleResourceLeak, code: `
var ErrAlias = io.EOF

func demo() { read(".", nil) }

func read(name string, last error) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if last == io.EOF && last == ErrAlias {
		return nil
	}
	return f.Close()
}
`},
	{name: "changedstatus", rule: report.RuleResourceLeak, code: `
func demo() { read(".", &http.Response{StatusCode: 200}) }

func read(name string, resp *http.Response) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if resp.StatusCode == 200 {
		return f.Close()
	}
	resp.StatusCode = 200
	if resp.StatusCode == 200 {
		return nil
	}
	return f.Close()
}
`},
	{name: "statussetbefore", rule: report.RuleHTTPBodyLeak, code: `
func demo() { get("http://localhost:1") } // no server uses this port

func get(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	resp.StatusCode = 200
	if resp.StatusCode == 204 {
		return nil
	}
	return resp.Body.Close()
}
`},
	{name: "statusaddress", rule: report.RuleHTTPBodyLeak, code: `
func demo() { get("http://localhost:1") } // no server uses this port

func get(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	if resp.StatusCode == 200 {
		status := &resp.StatusCode
		*status = 204
		if resp.StatusCode == 200 {
			return nil
		}
	}
	return resp.Body.Close()
}
`},
	{name: "errorsdiffer", code: `
var errOne, errTwo = errors.New("one"), errors.New("two")

func demo() { read(os.DevNull) }

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	_, err = f.Read(make([]byte, 1))
	if err == errOne {
		if err == errTwo {
			return nil
		}
	}
	return f.Close()
}
`},
	{name: "errorreplaced", rule: report.RuleResourceLeak, code: `
var errEnd = errors.New("end")

func init() {
	if len(os.Args) > 0 {
		errEnd = io.EOF
	}
}

func demo() { read(os.DevNull) }

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	_, err = f.Read(make([]byte, 1))
	if err == io.EOF {
		if err == errEnd {
			return f.Close()
		}
		return nil
	}
	return f.Close()
}
`},
	{name: "errorreplacedbyhelper", rule: report.RuleResourceLeak, code: `
var errEnd = errors.New("end")

func init() { setEnd(io.EOF) }

func setEnd(err error) { errEnd = err }

func demo() { read(os.DevNull) }

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	_, err = f.Read(make([]byte, 1))
	if err == io.EOF {
		if err == errEnd {
			return f.Close()
		}
		return nil
	}
	return f.Close()
}
`},
	{name: "changedanswer", rule: report.RuleResourceLeak, code: `
func demo() { read(".", ".") }

func exists(name string) bool {
	_, err := os.Stat(name)
	return err == nil
}

func read(name, lock string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if exists(lock) {
		return f.Close()
	}
	if err := os.WriteFile(lock, nil, 0o600); err != nil {
		return f.Close()
	}
	if exists(lock) {
		return nil
	}
	return f.Close()
}
`},
	// An iteration fails, or the loop ends.
	{name: "loop", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read(".", []int{1}) }

func read(name string, sizes []int) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	for _, size := range sizes {
		if _, err := f.Read(make([]byte, size)); err != nil {
			return err
		}
	}
	return f.Close()
}
`},
	{name: "checkedmode", code: `
func demo() { read(".", "all"); read(".", "none") }

func valid(mode string) bool { return mode == "all" || mode == "some" }

func read(name, mode string) error {
	if !valid(mode) {
		return errors.New("mode")
	}
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	switch mode {
	case "all", "some":
		return f.Close()
	}
	return errors.New("mode")
}
`},
	{name: "checkedmodeerror", code: `
func demo() { read(".", "all"); read(".", "none") }

func check(mode string) error {
	switch mode {
	case "all", "some":
		return nil
	}
	return errors.New("mode")
}

func read(name, mode string) error {
	if err := check(mode); err != nil {
		return err
	}
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if mode == "all" {
		return f.Close()
	}
	if mode == "some" {
		return f.Close()
	}
	return errors.New("mode")
}
`},
	// Only the constructor knows that the mode is correct.
	{name: "checkedfield", rule: report.RuleResourceLeak, code: `
type reader struct{ mode string }

func newReader(mode string) (*reader, error) {
	if mode != "all" && mode != "some" {
		return nil, errors.New("mode")
	}
	return &reader{mode}, nil
}

func demo() {
	if r, err := newReader("some"); err == nil {
		r.read(".")
	}
}

func (r *reader) read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	switch r.mode {
	case "all", "some":
		return f.Close()
	default:
		return errors.New("mode")
	}
}
`},
	// The list is never empty.
	{name: "emptylist", rule: report.RuleResourceLeak, code: `
func demo() { read(".", []string{"a"}) }

func read(name string, users []string) {
	f, err := os.Open(name)
	if err != nil {
		return
	}
	for i := range users {
		if i == 0 {
			f.Close()
		}
	}
}
`},
	// The loop always ends before the return.
	{name: "shortloop", code: `
func demo() { read(".") }

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	for i := 0; i < 3; i++ {
		if i == 5 {
			return nil
		}
	}
	return f.Close()
}
`},
	{name: "shortrange", code: `
func demo() { read(".") }

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	for i := range 3 {
		if i == 5 {
			return nil
		}
	}
	return f.Close()
}
`},
	// A write to a buffer does not fail.
	{name: "buffer", rule: report.RuleResourceLeak, code: `
func demo() { read(".") }

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	var b bytes.Buffer
	if _, err := io.Copy(&b, strings.NewReader(name)); err != nil {
		return err
	}
	return f.Close()
}
`},

	{name: "timeout", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() { wait(func() int { time.Sleep(50 * time.Millisecond); return 1 }) }

func wait(work func() int) int {
	ch := make(chan int)
	go func() { ch <- work() }()
	select {
	case v := <-ch:
		return v
	case <-time.After(time.Millisecond):
		return 0
	}
}
`},
	{name: "nevertimeout", code: `
func demo() { wait(func() int { return 1 }) }

func wait(work func() int) int {
	ch := make(chan int)
	go func() { ch <- work() }()
	var timeout <-chan time.Time
	select {
	case v := <-ch:
		return v
	case <-timeout:
		return 0
	}
}
`},
	{name: "failedload", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() { load("missing") }

func load(name string) error {
	jobs := make(chan string)
	go func() {
		for job := range jobs {
			fmt.Println(job)
		}
	}()
	data, err := os.ReadFile(name)
	if err != nil {
		return err
	}
	jobs <- string(data)
	close(jobs)
	return nil
}
`},
	{name: "checkedwait", rule: report.RuleGoroutineLeak, code: `
type waiter struct{ mode string }

func demo() { (&waiter{"all"}).wait() }

func (w *waiter) wait() int {
	ch := make(chan int)
	go func() { ch <- 1 }()
	if w.mode == "all" {
		return <-ch
	}
	return 0
}
`},

	{name: "twostarts", rule: report.RuleGoroutineRace, code: `
func demo() { start(true, false); start(false, true) }

func start(first, second bool) {
	n := 0
	if first {
		go func() { n++ }()
	}
	if second {
		go func() { fmt.Println(n) }()
	}
}
`},
	{name: "onestartoftwo", code: `
func demo() { start("a"); start("b") }

func start(mode string) {
	n := 0
	if mode == "a" || mode == "both" {
		go func() { n++ }()
	}
	if mode == "b" || mode == "both" {
		go func() { fmt.Println(n) }()
	}
}
`},
	{name: "exclusivestarts", code: `
func demo() { start("a"); start("b") }

func start(mode string) {
	n := 0
	if mode == "a" {
		go func() { n++ }()
	}
	if mode == "b" {
		go func() { fmt.Println(n) }()
	}
}
`},
	// Two calls can share the number.
	{name: "exclusiveshared", code: `
type box struct{ n *int }

func demo() { n := 0; start("a", &n); start("c", &n) }

func start(mode string, n *int) {
	b := box{n}
	if mode == "a" {
		go func() { *b.n++ }()
	}
	if mode == "b" {
		go func() { fmt.Println(*b.n) }()
	}
}
`},
	{name: "deferredread", rule: report.RuleGoroutineRace, code: `
func demo() { start(true, false); start(false, true) }

func start(show, count bool) {
	n := 0
	if show {
		defer func() { fmt.Println(n) }()
	}
	if count {
		go func() { n++ }()
	}
}
`},
	{name: "write", rule: report.RuleGoroutineRace, shows: "race", code: `
func demo() { count() }

func count() int {
	n := 0
	go func() { n++ }()
	n++
	time.Sleep(10 * time.Millisecond)
	return n
}
`},
	// The result of a callback, or a context, permits the start of the goroutine.
	{name: "permittedstart", rule: report.RuleGoroutineRace, shows: "race", code: `
func demo() { count(); time.Sleep(10 * time.Millisecond) }

func count() int {
	n := 0
	startIf(func() bool { return true }, func() { n++ })
	return n
}

func startIf(permits func() bool, fn func()) {
	if permits() {
		go fn()
	}
}
`},
	{name: "refusedstart", code: `
func demo() { count(); time.Sleep(10 * time.Millisecond) }

func count() int {
	n := 0
	startIf(func() bool { return false }, func() { n++ })
	return n
}

func startIf(permits func() bool, fn func()) {
	if permits() {
		go fn()
	}
}
`},
	{name: "startbeforecancel", rule: report.RuleGoroutineRace, shows: "race", code: `
func demo() { count(context.Background()); time.Sleep(10 * time.Millisecond) }

func count(ctx context.Context) int {
	n := 0
	go startAfter(ctx, func() { n++ })
	return n
}

func startAfter(ctx context.Context, fn func()) {
	if ctx.Err() != nil {
		return
	}
	go fn()
}
`},
	{name: "startaftertwocancels", code: `
func demo() { count(context.Background(), true); time.Sleep(10 * time.Millisecond) }

func count(ctx context.Context, on bool) int {
	n := 0
	ctx, cancel := context.WithCancel(ctx)
	if on {
		cancel()
	} else {
		cancel()
	}
	go startAfter(ctx, func() { n++ })
	return n
}

func startAfter(ctx context.Context, fn func()) {
	if ctx.Err() != nil {
		return
	}
	go fn()
}
`},
	{name: "startaftertimeout", code: `
func demo() { count(context.Background()); time.Sleep(10 * time.Millisecond) }

func count(ctx context.Context) int {
	n := 0
	ctx, cancel := context.WithTimeout(ctx, 0)
	defer cancel()
	go startAfter(ctx, func() { n++ })
	return n
}

func startAfter(ctx context.Context, fn func()) {
	if ctx.Err() != nil {
		return
	}
	go fn()
}
`},
	{name: "startincase", code: `
func demo() { count(make(chan int)); time.Sleep(10 * time.Millisecond) }

func count(ch chan int) int {
	n := 0
	startIn(ch, func() bool { return true }, func() { n++ })
	return n
}

func startIn(ch <-chan int, permits func() bool, fn func()) {
	select {
	case <-ch:
		if permits() {
			go fn()
		}
	default:
	}
}
`},
	{name: "startaftercancel", code: `
func demo() { count(context.Background()); time.Sleep(10 * time.Millisecond) }

func count(ctx context.Context) int {
	n := 0
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	go startAfter(ctx, func() { n++ })
	return n
}

func startAfter(ctx context.Context, fn func()) {
	if ctx.Err() != nil {
		return
	}
	go fn()
}
`},
	// The deferred calls run in the reverse order of their statements.
	{name: "signalbeforewrite", rule: report.RuleGoroutineRace, shows: "race", code: `
func demo() { count() }

func count() {
	var wg sync.WaitGroup
	n := 0
	wg.Add(1)
	go func() {
		defer func() { n++ }()
		defer wg.Done()
	}()
	wg.Wait()
	fmt.Println(n)
	time.Sleep(10 * time.Millisecond)
}
`},
	{name: "signalafterwrite", code: `
func demo() { count() }

func count() {
	var wg sync.WaitGroup
	n := 0
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer func() { n++ }()
	}()
	wg.Wait()
	fmt.Println(n)
	time.Sleep(10 * time.Millisecond)
}
`},
	{name: "waitafterread", rule: report.RuleGoroutineRace, shows: "race", code: `
func demo() { count(); time.Sleep(10 * time.Millisecond) }

func count() {
	done := make(chan struct{})
	n := 0
	defer func() { <-done }()
	defer func() { fmt.Println(n) }()
	go func() { n++; close(done) }()
}
`},
	{name: "waitbeforeread", code: `
func demo() { count(); time.Sleep(10 * time.Millisecond) }

func count() {
	done := make(chan struct{})
	n := 0
	defer func() { fmt.Println(n) }()
	defer func() { <-done }()
	go func() { n++; close(done) }()
}
`},
	{name: "othermode", rule: report.RuleGoroutineRace, code: `
type options struct{ async bool }

func demo() { count(&options{true}); count(&options{false}) }

func (o *options) inBackground() bool { return o.async }

func count(o *options) int {
	n := 0
	if o.inBackground() {
		go func() { fmt.Println(n) }()
	}
	if !o.inBackground() {
		n = 2
		return n
	}
	return 0
}
`},

	{name: "othermodes", rule: report.RuleGoroutineRace, code: `
type options struct{ mode string }

func demo() { count(&options{"a"}); count(&options{"b"}); count(&options{"c"}) }

func (o *options) kind() string { return o.mode }

func count(o *options) int {
	n := 0
	if o.kind() == "a" || o.kind() == "b" {
		go func() { fmt.Println(n) }()
	}
	if o.kind() == "c" {
		n = 2
		return n
	}
	return 0
}
`},
	{name: "othermodeinside", rule: report.RuleGoroutineRace, code: `
type options struct{ async bool }

func demo() { count(&options{true}); count(&options{false}) }

func count(o *options) {
	n := 0
	go func() {
		if o.async {
			n++
		}
	}()
	if !o.async {
		fmt.Println(n)
	}
	time.Sleep(time.Millisecond)
}
`},

	{name: "unlockforcaller", code: `
type store struct {
	mu sync.Mutex
	n  int
}

func demo() { s := &store{}; s.step(false); s.work(true); s.work(false) }

func (s *store) step(held bool) {
	if !held {
		s.mu.Lock()
		s.n++
		s.mu.Unlock()
	} else {
		s.mu.Unlock()
	}
}

func (s *store) work(early bool) {
	s.mu.Lock()
	if early {
		s.mu.Unlock()
		return
	}
	s.step(true)
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
}
`},
	{name: "unlockown", rule: report.RuleSelfDeadlock, shows: "deadlock", unproven: true, code: `
type store struct {
	mu sync.Mutex
	n  int
}

func demo() { s := &store{}; s.step(false); s.work() }

func (s *store) step(held bool) {
	if !held {
		s.mu.Lock()
	}
	s.n++
	if !held {
		s.mu.Unlock()
	}
}

func (s *store) work() {
	s.mu.Lock()
	s.step(true)
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
}
`},
	{name: "unlockerror", rule: report.RuleMissingUnlock, shows: "deadlock", code: `
type store struct {
	mu   sync.Mutex
	n    int
	mode string
}

func demo() { s := &store{}; s.remove("missing"); s.remove("missing") }

func (s *store) remove(name string) error {
	s.mu.Lock()
	if err := os.Remove(name); err != nil {
		return err
	}
	s.mu.Unlock()
	return nil
}
`},
	{name: "unlockempty", code: `
type store struct {
	mu   sync.Mutex
	n    int
	mode string
}

func demo() { s := &store{}; s.add([]int{1}); s.add([]int{1}) }

func (s *store) add(values []int) error {
	s.mu.Lock()
	if len(values) == 0 {
		return errors.New("no values")
	}
	s.n += values[0]
	s.mu.Unlock()
	return nil
}
`},
	{name: "unlockemptyexported", rule: report.RuleMissingUnlock, shows: "deadlock", code: `
type Store struct {
	mu   sync.Mutex
	n    int
	mode string
}

func demo() { s := &Store{}; s.Add([]int{1}); s.Add(nil); s.Add([]int{1}) }

func (s *Store) Add(values []int) error {
	s.mu.Lock()
	if len(values) == 0 {
		return errors.New("no values")
	}
	s.n += values[0]
	s.mu.Unlock()
	return nil
}
`},
	// The first call does not release the lock, thus the second one possibly starts with it.
	{name: "unlocktwocalls", rule: report.RuleMissingUnlock, shows: "deadlock", code: `
type store struct {
	mu sync.Mutex
	n  int
}

func demo() { Twice(&store{}) }

func Twice(s *store) { s.add(nil); s.add(nil) }

func (s *store) add(values []int) error {
	s.mu.Lock()
	if len(values) == 0 {
		return errors.New("no values")
	}
	s.n += values[0]
	s.mu.Unlock()
	return nil
}
`},
	// wait gives the lock back to its caller, which holds it.
	{name: "unlockrelock", code: `
type store struct {
	mu sync.Mutex
	n  int
}

func demo() { Run(&store{}) }

func Run(s *store) { s.run(); s.run() }

func (s *store) run() {
	s.mu.Lock()
	if s.wait() == nil {
		s.mu.Unlock()
	}
	s.mu.Lock()
	if s.wait() == nil {
		s.mu.Unlock()
	}
}

func (s *store) wait() error {
	s.mu.Unlock()
	time.Sleep(time.Millisecond)
	s.mu.Lock()
	if s.n > 3 {
		s.mu.Unlock()
		return errors.New("full")
	}
	return nil
}
`},
	{name: "unlockemptyfunction", rule: report.RuleMissingUnlock, shows: "deadlock", code: `
type store struct {
	mu   sync.Mutex
	n    int
	mode string
}

func demo() { s := &store{}; Add(s, nil); Add(s, []int{1}) }

func Add(s *store, values []int) error {
	s.mu.Lock()
	if len(values) == 0 {
		return errors.New("no values")
	}
	s.n += values[0]
	s.mu.Unlock()
	return nil
}
`},
	{name: "unlockemptyvalue", rule: report.RuleMissingUnlock, code: `
type store struct {
	mu   sync.Mutex
	n    int
	mode string
}

func demo() { s := &store{}; add(s, []int{1}); Hook(s, []int{1}) }

var Hook = add

func add(s *store, values []int) error {
	s.mu.Lock()
	if len(values) == 0 {
		return errors.New("no values")
	}
	s.n += values[0]
	s.mu.Unlock()
	return nil
}
`},
	{name: "unlockemptybound", rule: report.RuleMissingUnlock, code: `
type store struct {
	mu   sync.Mutex
	n    int
	mode string
}

func demo() { s := &store{}; s.add([]int{1}); s.Hook()([]int{1}) }

func (s *store) Hook() func([]int) error { return s.add }

func (s *store) add(values []int) error {
	s.mu.Lock()
	if len(values) == 0 {
		return errors.New("no values")
	}
	s.n += values[0]
	s.mu.Unlock()
	return nil
}
`},
	{name: "unlockemptyinterface", rule: report.RuleMissingUnlock, code: `
type store struct {
	mu   sync.Mutex
	n    int
	mode string
}

func demo() { s := &store{}; s.add([]int{1}); All(s, []int{1}) }

type adder interface{ add([]int) error }

func All(a adder, values []int) error { return a.add(values) }

func (s *store) add(values []int) error {
	s.mu.Lock()
	if len(values) == 0 {
		return errors.New("no values")
	}
	s.n += values[0]
	s.mu.Unlock()
	return nil
}
`},
	{name: "unlockemptyinterfaceexported", rule: report.RuleMissingUnlock, shows: "deadlock", code: `
type store struct {
	mu   sync.Mutex
	n    int
	mode string
}

func demo() { a := New(); a.Add(nil); a.Add([]int{1}) }

type Adder interface{ Add([]int) error }

func New() Adder { return &store{} }

func (s *store) Add(values []int) error {
	s.mu.Lock()
	if len(values) == 0 {
		return errors.New("no values")
	}
	s.n += values[0]
	s.mu.Unlock()
	return nil
}
`},
	{name: "unlockemptycaller", rule: report.RuleMissingUnlock, shows: "deadlock", code: `
type store struct {
	mu   sync.Mutex
	n    int
	mode string
}

func demo() { s := &store{}; s.add(nil); s.add(nil) }

func (s *store) add(values []int) error {
	s.mu.Lock()
	if len(values) == 0 {
		return errors.New("no values")
	}
	s.n += values[0]
	s.mu.Unlock()
	return nil
}
`},
	{name: "unlockunknowncaller", rule: report.RuleMissingUnlock, code: `
type store struct {
	mu   sync.Mutex
	n    int
	mode string
}

func demo() { s := &store{}; s.add([]int{1}); s.add(numbers()) }

func numbers() []int { return append([]int(nil), len(os.Args)) }

func (s *store) add(values []int) error {
	s.mu.Lock()
	if len(values) == 0 {
		return errors.New("no values")
	}
	s.n += values[0]
	s.mu.Unlock()
	return nil
}
`},
	{name: "lockagain", rule: report.RuleSelfDeadlock, shows: "deadlock", code: `
type store struct {
	mu   sync.Mutex
	n    int
	mode string
}

func demo() { (&store{}).remove("missing") }

func (s *store) count() { s.mu.Lock(); defer s.mu.Unlock(); s.n++ }

func (s *store) remove(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if os.Remove(name) != nil {
		s.count()
	}
}
`},
	{name: "lockagainmode", code: `
type store struct {
	mu   sync.Mutex
	n    int
	mode string
}

func demo() { (&store{mode: "all"}).remove() }

func (s *store) count() { s.mu.Lock(); defer s.mu.Unlock(); s.n++ }

func (s *store) remove() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mode == "none" {
		s.count()
	}
}
`},
	{name: "lockagainchecked", code: `
type store struct {
	mu   sync.Mutex
	n    int
	mode string
}

func demo() { (&store{}).remove("all"); (&store{}).remove("none") }

func valid(mode string) bool { return mode == "all" || mode == "some" }

func (s *store) count() { s.mu.Lock(); defer s.mu.Unlock(); s.n++ }

func (s *store) remove(mode string) {
	if !valid(mode) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if mode == "none" {
		s.count()
	}
}
`},
	// The helper releases the lock of its caller.
	{name: "lockreleased", code: `
type store struct {
	mu sync.Mutex
	n  int
}

func demo() { (&store{}).remove("missing") }

func (s *store) release(lock bool) {
	if lock {
		s.mu.Lock()
	}
	defer s.mu.Unlock()
}

func (s *store) remove(name string) {
	s.mu.Lock()
	if os.Remove(name) != nil {
		s.release(false)
		s.mu.Lock()
		s.n++
	}
	s.mu.Unlock()
}
`},
	{name: "lockreleasedearly", code: `
type store struct {
	mu sync.Mutex
	n  int
}

func demo() { (&store{}).remove("missing") }

func (s *store) release(lock bool) {
	defer s.mu.Unlock()
	if !lock {
		return
	}
	s.mu.Lock()
}

func (s *store) remove(name string) {
	s.mu.Lock()
	if os.Remove(name) != nil {
		s.release(false)
		s.mu.Lock()
		s.n++
	}
	s.mu.Unlock()
}
`},
	{name: "lockloop", rule: report.RuleSelfDeadlock, shows: "deadlock", code: `
type store struct {
	mu   sync.Mutex
	n    int
	mode string
}

func demo() { (&store{}).add([]int{1, 2}) }

func (s *store) add(values []int) {
	for _, v := range values {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.n += v
	}
}
`},
	{name: "lockloopmode", code: `
type store struct {
	mu   sync.Mutex
	n    int
	mode string
}

func demo() { (&store{mode: "all"}).add([]int{1, 2}) }

func (s *store) add(values []int) {
	for range values {
		s.mu.Lock()
		if s.mode == "none" {
			continue
		}
		s.mu.Unlock()
	}
}
`},
	// The post statement of the loop joins the ends of the iterations.
	{name: "lockcounted", rule: report.RuleSelfDeadlock, shows: "deadlock", code: `
type store struct {
	mu   sync.Mutex
	n    int
	mode string
}

func demo() { (&store{}).remove([]string{"missing", "gone"}) }

func (s *store) remove(names []string) {
	for i := 0; i < len(names); i++ {
		s.mu.Lock()
		if os.Remove(names[i]) != nil {
			continue
		}
		s.n++
		s.mu.Unlock()
	}
}
`},
	{name: "locktimes", rule: report.RuleSelfDeadlock, shows: "deadlock", code: `
type store struct {
	mu   sync.Mutex
	n    int
	mode string
}

func demo() { (&store{}).remove([]string{"missing", "gone"}) }

func (s *store) remove(names []string) {
	for range 3 {
		s.mu.Lock()
		if os.Remove(names[0]) != nil {
			continue
		}
		s.n++
		s.mu.Unlock()
	}
}
`},
	{name: "lockcountedmode", code: `
type store struct {
	mu   sync.Mutex
	n    int
	mode string
}

func demo() { (&store{}).remove([]string{"missing", "gone"}) }

func (s *store) remove(names []string) {
	for i := 0; i < len(names); i++ {
		s.mu.Lock()
		if s.mode == "none" {
			continue
		}
		s.n++
		s.mu.Unlock()
	}
}
`},
	{name: "lockcountedone", rule: "", code: `
type store struct {
	mu   sync.Mutex
	n    int
	mode string
}

func demo() { (&store{}).remove([]string{"missing", "gone"}) }

func (s *store) remove(names []string) {
	for i := 0; i < 1; i++ {
		s.mu.Lock()
		if os.Remove(names[i]) != nil {
			continue
		}
		s.n++
		s.mu.Unlock()
	}
}
`},
	{name: "lockcountedfrom", rule: "", code: `
type store struct {
	mu   sync.Mutex
	n    int
	mode string
}

func demo() { (&store{}).remove([]string{"missing", "gone"}) }

func (s *store) remove(names []string) {
	for i := 1; i < 2; i++ {
		s.mu.Lock()
		if os.Remove(names[i]) != nil {
			continue
		}
		s.n++
		s.mu.Unlock()
	}
}
`},
	{name: "lockcountedequal", rule: "", code: `
type store struct {
	mu   sync.Mutex
	n    int
	mode string
}

func demo() { (&store{}).remove([]string{"missing", "gone"}) }

func (s *store) remove(names []string) {
	for i := 0; i <= 0; i++ {
		s.mu.Lock()
		if os.Remove(names[i]) != nil {
			continue
		}
		s.n++
		s.mu.Unlock()
	}
}
`},
	{name: "lockcountedstep", rule: "", code: `
type store struct {
	mu   sync.Mutex
	n    int
	mode string
}

func demo() { (&store{}).remove([]string{"missing", "gone"}) }

func (s *store) remove(names []string) {
	for i := 0; i < len(names); i += len(names) {
		s.mu.Lock()
		if os.Remove(names[i]) != nil {
			continue
		}
		s.n++
		s.mu.Unlock()
	}
}
`},
	{name: "lockcounteddown", rule: "", code: `
type store struct {
	mu   sync.Mutex
	n    int
	mode string
}

func demo() { (&store{}).remove([]string{"missing", "gone"}) }

func (s *store) remove(names []string) {
	for i := 1; i != 0; i-- {
		s.mu.Lock()
		if os.Remove(names[i]) != nil {
			continue
		}
		s.n++
		s.mu.Unlock()
	}
}
`},
	{name: "lockrangeone", rule: "", code: `
type store struct {
	mu   sync.Mutex
	n    int
	mode string
}

func demo() { (&store{}).remove([]string{"missing", "gone"}) }

func (s *store) remove(names []string) {
	for i := range 1 {
		s.mu.Lock()
		if os.Remove(names[i]) != nil {
			continue
		}
		s.n++
		s.mu.Unlock()
	}
}
`},
	{name: "lockrangearray", rule: "", code: `
type store struct {
	mu   sync.Mutex
	n    int
	mode string
}

func demo() { (&store{}).remove([]string{"missing", "gone"}) }

func (s *store) remove(names []string) {
	for i := range [1]int{} {
		s.mu.Lock()
		if os.Remove(names[i]) != nil {
			continue
		}
		s.n++
		s.mu.Unlock()
	}
}
`},
	{name: "lockcountedlast", rule: "", code: `
type store struct {
	mu   sync.Mutex
	n    int
	mode string
}

func demo() { (&store{}).remove([]string{"missing", "gone"}) }

func (s *store) remove(names []string) {
	failed := false
	for i := 0; i < len(names) && !failed; i++ {
		s.mu.Lock()
		if os.Remove(names[i]) != nil {
			failed = true
			continue
		}
		s.n++
		s.mu.Unlock()
	}
}
`},
	{name: "lockfieldflag", rule: "", code: `
type store struct {
	mu   sync.Mutex
	n    int
	done bool
}

func demo() { (&store{}).remove([]string{"missing", "gone"}) }

func (s *store) remove(names []string) {
	for i := 0; i < len(names) && !s.done; i++ {
		s.mu.Lock()
		if os.Remove(names[0]) != nil {
			s.done = true
			continue
		}
		s.n++
		s.mu.Unlock()
	}
}
`},
	{name: "lockcallflag", rule: "", code: `
type store struct {
	mu   sync.Mutex
	n    int
	done bool
}

func (s *store) stopped() bool { return s.done }

func demo() { (&store{}).remove([]string{"missing", "gone"}) }

func (s *store) remove(names []string) {
	for i := 0; i < len(names) && !s.stopped(); i++ {
		s.mu.Lock()
		if os.Remove(names[0]) != nil {
			s.done = true
			continue
		}
		s.n++
		s.mu.Unlock()
	}
}
`},
	{name: "lockbreakflag", rule: "", code: `
type store struct {
	mu   sync.Mutex
	n    int
	done bool
}

func (s *store) stopped() bool { return s.done }

func demo() { (&store{}).remove([]string{"missing", "gone"}) }

func (s *store) remove(names []string) {
	for i := 0; i < len(names); i++ {
		if s.stopped() {
			break
		}
		s.mu.Lock()
		if os.Remove(names[0]) != nil {
			s.done = true
			continue
		}
		s.n++
		s.mu.Unlock()
	}
}
`},
	{name: "lockjoinedflag", rule: "", code: `
type store struct {
	mu   sync.Mutex
	n    int
	done bool
}

func demo() { (&store{}).remove([]string{"missing", "gone"}) }

func (s *store) remove(names []string) {
	failed := false
	for i := 0; i < len(names) && !failed; i++ {
		s.mu.Lock()
		if os.Remove(names[0]) != nil {
			failed = true
		}
		if failed {
			continue
		}
		s.n++
		s.mu.Unlock()
	}
}
`},
	{name: "lockcounterset", rule: "", code: `
type store struct {
	mu   sync.Mutex
	n    int
	done bool
}

func demo() { (&store{}).remove([]string{"missing", "gone"}) }

func (s *store) remove(names []string) {
	for i := 0; i < len(names); i++ {
		s.mu.Lock()
		if os.Remove(names[0]) != nil {
			i = len(names)
			continue
		}
		s.n++
		s.mu.Unlock()
	}
}
`},
	{name: "locklimitset", rule: "", code: `
type store struct {
	mu   sync.Mutex
	n    int
	done bool
}

func demo() { (&store{}).remove([]string{"missing", "gone"}) }

func (s *store) remove(names []string) {
	n := len(names)
	for i := 0; i < n; i++ {
		s.mu.Lock()
		if os.Remove(names[0]) != nil {
			n = 0
			continue
		}
		s.n++
		s.mu.Unlock()
	}
}
`},
	{name: "locknamesset", rule: "", code: `
type store struct {
	mu   sync.Mutex
	n    int
	done bool
}

func demo() { (&store{}).remove([]string{"missing", "gone"}) }

func (s *store) remove(names []string) {
	for i := 0; i < len(names); i++ {
		s.mu.Lock()
		if os.Remove("missing") != nil {
			names = nil
			continue
		}
		s.n++
		s.mu.Unlock()
	}
}
`},
	{name: "lockdoubled", rule: "", code: `
type store struct {
	mu   sync.Mutex
	n    int
	done bool
}

func demo() { (&store{}).remove([]string{"missing", "gone"}) }

func (s *store) remove(names []string) {
	for i := 1; i < 2; i *= 2 {
		s.mu.Lock()
		if os.Remove(names[0]) != nil {
			continue
		}
		s.n++
		s.mu.Unlock()
	}
}
`},
	{name: "lockoverflow", rule: "", code: `
type store struct {
	mu   sync.Mutex
	n    int
	done bool
}

func demo() { (&store{}).remove([]string{"missing", "gone"}) }

func (s *store) remove(names []string) {
	for i := uint8(255); i > 0; i++ {
		s.mu.Lock()
		if os.Remove(names[0]) != nil {
			continue
		}
		s.n++
		s.mu.Unlock()
	}
}
`},
	// The body changes the counter, and a literal captures it.
	{name: "capturedcounter", rule: report.RuleGoroutineRace, shows: "race", unproven: true, says: "several goroutines that the loop starts", code: `
func demo() {
	first := true
	retry(func() bool {
		again := first
		first = false
		return again
	})
}

func retry(again func() bool) int {
	var wg sync.WaitGroup
	var total int
	for i := 0; i < 1; i++ {
		if again() {
			i--
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			total += i
		}()
	}
	wg.Wait()
	return total
}
`},
	{name: "capturedcounteronce", code: `
func demo() {
	var wg sync.WaitGroup
	var total int
	for i := 0; i < 1; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			total += i
		}()
	}
	wg.Wait()
	println(total)
}
`},
	{name: "lockunderflow", rule: "", code: `
type store struct {
	mu   sync.Mutex
	n    int
	done bool
}

func demo() { (&store{}).remove([]string{"missing", "gone"}) }

func (s *store) remove(names []string) {
	for i := uint8(0); i < 1; i-- {
		s.mu.Lock()
		if os.Remove(names[0]) != nil {
			continue
		}
		s.n++
		s.mu.Unlock()
	}
}
`},
	{name: "lockmaplength", rule: "", code: `
type store struct {
	mu   sync.Mutex
	n    int
	done bool
}

func demo() { (&store{}).remove(map[string]int{"a": 1, "b": 2}) }

func (s *store) remove(names map[string]int) {
	for i := 0; i < len(names); i++ {
		s.mu.Lock()
		if i == 0 {
			clear(names)
			continue
		}
		s.mu.Unlock()
	}
}
`},
	{name: "lockqueuelength", rule: "", code: `
type store struct {
	mu   sync.Mutex
	n    int
	done bool
}

func demo() {
	names := make(chan string, 1)
	names <- "a"
	(&store{}).remove(names)
}

func (s *store) remove(names chan string) {
	for i := 0; i < len(names); i++ {
		s.mu.Lock()
		if i == 0 {
			<-names
			continue
		}
		s.mu.Unlock()
	}
}
`},
	{name: "lockdeferfield", rule: "", code: `
type store struct {
	mu   sync.Mutex
	n    int
	done bool
}

func demo() { (&store{}).remove(3) }

func (s *store) remove(n int) {
	for i := 0; i < n && !s.done; i++ {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.done = true
	}
}
`},
	{name: "lockdefercall", rule: "", code: `
type store struct {
	mu   sync.Mutex
	n    int
	done bool
}

func (s *store) stopped() bool { return s.done }

func demo() { (&store{}).remove(3) }

func (s *store) remove(n int) {
	for i := 0; i < n && !s.stopped(); i++ {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.done = true
	}
}
`},
	{name: "lockdeferset", rule: "", code: `
type store struct {
	mu   sync.Mutex
	n    int
	done bool
}

func demo() { (&store{}).remove(3) }

func (s *store) remove(n int) {
	for i := 0; i < n; i++ {
		s.mu.Lock()
		defer s.mu.Unlock()
		i = n
	}
}
`},
	{name: "unlockagain", rule: report.RuleDoubleUnlock, shows: "panic", code: `
type store struct {
	mu   sync.Mutex
	n    int
	mode string
}

func demo() { (&store{}).add() }

func (s *store) add() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n++
	s.mu.Unlock()
}
`},
	{name: "unlockagainmode", code: `
type store struct {
	mu   sync.Mutex
	n    int
	mode string
}

func demo() { (&store{mode: "all"}).add() }

func (s *store) add() {
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
	if s.mode == "none" {
		s.mu.Unlock()
	}
}
`},
	{name: "otherunlock", rule: report.RuleMismatchedUnlock, shows: "panic", code: `
type store struct {
	mu   sync.RWMutex
	n    int
	mode string
}

func demo() { (&store{}).get() }

func (s *store) get() int {
	s.mu.RLock()
	defer s.mu.Unlock()
	return s.n
}
`},
	{name: "otherunlockmode", code: `
type store struct {
	mu   sync.RWMutex
	n    int
	mode string
}

func demo() { (&store{mode: "all"}).get() }

func (s *store) get() int {
	s.mu.RLock()
	n := s.n
	if s.mode == "none" {
		s.mu.Unlock()
		return 0
	}
	s.mu.RUnlock()
	return n
}
`},
	// The deferred call is the second one that runs, but its statement comes first.
	{name: "deferunlock", rule: report.RuleDoubleUnlock, shows: "panic", code: `
type store struct {
	mu sync.Mutex
	n  int
}

func demo() { new(store).add() }

func (s *store) add() {
	defer s.mu.Unlock()
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
}
`},
	// The loop never returns, but it always unlocks here.
	{name: "endlessloop", code: `
type store struct {
	mu sync.Mutex
	n  int
}

func demo() { new(store).run(true) }

func (s *store) run(shared bool) {
	for {
		s.mu.Lock()
		s.n++
		if s.n > 3 {
			os.Exit(0)
		}
		if shared {
			s.mu.Unlock()
		}
	}
}
`},

	{name: "closeagain", rule: report.RuleDoubleClose, shows: "panic", code: `
func demo() { remove("missing") }

func remove(name string) {
	done := make(chan int, 1)
	close(done)
	if os.Remove(name) != nil {
		close(done)
	}
}
`},
	{name: "closeagainmode", code: `
func demo() { remove("all") }

func remove(mode string) {
	done := make(chan int, 1)
	close(done)
	if mode == "none" {
		close(done)
	}
}
`},
	{name: "sendclosed", rule: report.RuleSendAfterClose, shows: "panic", code: `
func demo() { remove("missing") }

func remove(name string) {
	done := make(chan int, 1)
	close(done)
	if os.Remove(name) != nil {
		done <- 1
	}
}
`},
	{name: "sendclosedmode", code: `
func demo() { remove("all") }

func remove(mode string) {
	done := make(chan int, 1)
	close(done)
	if mode == "none" {
		done <- 1
	}
}
`},

	{name: "useafterput", rule: report.RulePoolUseAfterPut, shows: "race", code: `
type buffer struct{ n int }

var pool = sync.Pool{New: func() any { return new(buffer) }}

func demo() {
	for range 100 {
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() { count("missing") })
		}
		wg.Wait()
	}
}

func count(name string) int {
	b := pool.Get().(*buffer)
	b.n++
	pool.Put(b)
	if err := os.Remove(name); err != nil {
		return b.n
	}
	return 0
}
`},
	{name: "useafterputmode", code: `
type buffer struct{ n int }

var pool = sync.Pool{New: func() any { return new(buffer) }}

func demo() {
	for range 100 {
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() { count("all") })
		}
		wg.Wait()
	}
}

func count(mode string) int {
	b := pool.Get().(*buffer)
	b.n++
	pool.Put(b)
	if mode == "none" {
		return b.n
	}
	return 0
}
`},
	{name: "bufferreplaced", code: `
var pool = sync.Pool{New: func() any { return new(bytes.Buffer) }}

func demo() {
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			for range 1000 {
				if string(text()) != "text" {
					panic("the memory changed")
				}
			}
		})
	}
	wg.Wait()
}

func text() []byte {
	buf := pool.Get().(*bytes.Buffer)
	buf.WriteString("text")
	out := buf.Bytes()
	*buf = bytes.Buffer{}
	pool.Put(buf)
	return out
}
`},
	{name: "bufferreplacedlater", code: `
var pool = sync.Pool{New: func() any { return new(bytes.Buffer) }}

func demo() {
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			for range 1000 {
				if string(text()) != "text" {
					panic("the memory changed")
				}
			}
		})
	}
	wg.Wait()
}

func text() []byte {
	buf := pool.Get().(*bytes.Buffer)
	defer pool.Put(buf)
	buf.WriteString("text")
	out := buf.Bytes()
	*buf = bytes.Buffer{}
	return out
}
`},
	{name: "bufferreplacedonepath", rule: report.RulePoolUseAfterPut, shows: "race", code: `
var pool = sync.Pool{New: func() any { return new(bytes.Buffer) }}

func demo() {
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			for n := range 1000 {
				if string(text(n)) != "text" {
					return // a race changed the memory
				}
			}
		})
	}
	wg.Wait()
}

func text(n int) []byte {
	buf := pool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString("text")
	out := buf.Bytes()
	if n < 500 {
		*buf = bytes.Buffer{}
	}
	pool.Put(buf)
	return out
}
`},
	{name: "addingoroutine", rule: report.RuleWGAddInGoroutine, shows: "early", code: `
func demo() { run(make(chan int, 1)) }

func run(result chan int) {
	var wg sync.WaitGroup
	go func() {
		time.Sleep(10 * time.Millisecond)
		wg.Add(1)
		defer wg.Done()
		result <- 1
	}()
	wg.Wait()
	if len(result) == 0 {
		fmt.Println("SHOWS early") // the goroutine did not do its work
	}
	time.Sleep(20 * time.Millisecond)
}
`},
	{name: "addingoroutinemode", code: `
func demo() { run(false) }

func run(wait bool) {
	var wg sync.WaitGroup
	go func() {
		wg.Add(1)
		defer wg.Done()
	}()
	if wait {
		wg.Wait()
	}
	time.Sleep(10 * time.Millisecond)
}
`},
	{name: "addaftergo", rule: report.RuleWGAddAfterGo, shows: "panic", code: `
func demo() { run() }

func run() {
	var wg sync.WaitGroup
	go func() { wg.Done() }()
	time.Sleep(10 * time.Millisecond)
	wg.Add(1)
	wg.Wait()
}
`},
	{name: "addaftergowait", code: `
func demo() { run() }

func run() {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { wg.Done() }()
	wg.Add(1)
	go func() { wg.Done() }()
	wg.Wait()
}
`},
	{name: "sendwhileclosed", rule: report.RuleCloseRace, shows: "race", code: `
func demo() { run() }

func run() {
	ch := make(chan int, 1)
	go func() { ch <- 1 }()
	time.Sleep(10 * time.Millisecond)
	close(ch)
}
`},
	{name: "sendwhileclosedmode", code: `
func demo() { run(false) }

func run(stop bool) {
	ch := make(chan int, 1)
	go func() { ch <- 1 }()
	time.Sleep(10 * time.Millisecond)
	if stop {
		close(ch)
	}
}
`},

	{name: "latelog", rule: report.RuleTestEnd, shows: "panic", code: `
func demo() {
	all := func(_, _ string) (bool, error) { return true, nil }
	testing.Main(all, []testing.InternalTest{{Name: "TestLog", F: TestLog}, {Name: "TestOther", F: func(*testing.T) { time.Sleep(50 * time.Millisecond) }}}, nil, nil)
}

func TestLog(t *testing.T) {
	go func() {
		time.Sleep(10 * time.Millisecond)
		t.Error("late")
	}()
}
`},
	{name: "waitlog", code: `
func demo() {
	all := func(_, _ string) (bool, error) { return true, nil }
	testing.Main(all, []testing.InternalTest{{Name: "TestLog", F: TestLog}, {Name: "TestOther", F: func(*testing.T) { time.Sleep(50 * time.Millisecond) }}}, nil, nil)
}

func TestLog(t *testing.T) {
	done := make(chan int)
	go func() {
		defer close(done)
		t.Log("in time")
	}()
	<-done
}
`},
	{name: "lateloghelper", rule: report.RuleTestEnd, shows: "panic", code: `
func demo() {
	all := func(_, _ string) (bool, error) { return true, nil }
	testing.Main(all, []testing.InternalTest{{Name: "TestLog", F: TestLog}, {Name: "TestOther", F: func(*testing.T) { time.Sleep(50 * time.Millisecond) }}}, nil, nil)
}

func TestLog(t *testing.T) { start(t) }

func start(t *testing.T) chan int {
	end := make(chan int)
	go func() {
		time.Sleep(10 * time.Millisecond)
		t.Error("late")
		close(end)
	}()
	return end
}
`},
	{name: "waitloghelper", code: `
func demo() {
	all := func(_, _ string) (bool, error) { return true, nil }
	testing.Main(all, []testing.InternalTest{{Name: "TestLog", F: TestLog}, {Name: "TestOther", F: func(*testing.T) { time.Sleep(50 * time.Millisecond) }}}, nil, nil)
}

func TestLog(t *testing.T) { <-start(t) }

func start(t *testing.T) chan int {
	end := make(chan int)
	go func() {
		time.Sleep(10 * time.Millisecond)
		t.Log("in time")
		close(end)
	}()
	return end
}
`},
	{name: "cleanuploghelper", code: `
func demo() {
	all := func(_, _ string) (bool, error) { return true, nil }
	testing.Main(all, []testing.InternalTest{{Name: "TestLog", F: TestLog}, {Name: "TestOther", F: func(*testing.T) { time.Sleep(50 * time.Millisecond) }}}, nil, nil)
}

func TestLog(t *testing.T) { start(t) }

func start(t *testing.T) {
	end := make(chan int)
	t.Cleanup(func() { <-end })
	go func() {
		time.Sleep(10 * time.Millisecond)
		t.Log("in time")
		close(end)
	}()
}
`},
	{name: "cleanuplogsuite", code: `
func demo() {
	all := func(_, _ string) (bool, error) { return true, nil }
	testing.Main(all, []testing.InternalTest{{Name: "TestLog", F: TestLog}, {Name: "TestOther", F: func(*testing.T) { time.Sleep(50 * time.Millisecond) }}}, nil, nil)
}

type suite struct {
	t   *testing.T
	end chan int
}

func (s *suite) setUp() { s.t.Cleanup(func() { <-s.end }) }

func TestLog(t *testing.T) {
	s := &suite{t: t, end: make(chan int)}
	s.setUp()
	start(t, s.end)
}

func start(t *testing.T, end chan int) {
	go func() {
		time.Sleep(10 * time.Millisecond)
		t.Log("in time")
		close(end)
	}()
}
`},
	{name: "cleanuplogsubtest", code: `
func demo() {
	all := func(_, _ string) (bool, error) { return true, nil }
	testing.Main(all, []testing.InternalTest{{Name: "TestLog", F: TestLog}, {Name: "TestOther", F: func(*testing.T) { time.Sleep(50 * time.Millisecond) }}}, nil, nil)
}

func TestLog(t *testing.T) {
	parent, end := t, make(chan int)
	t.Run("sub", func(t *testing.T) {
		t.Parallel()
		parent.Cleanup(func() { <-end })
	})
	start(parent, end)
}

func start(t *testing.T, end chan int) {
	go func() {
		time.Sleep(10 * time.Millisecond)
		t.Log("in time")
		close(end)
	}()
}
`},
	{name: "cleanuplogboth", code: `
func demo() {
	all := func(_, _ string) (bool, error) { return true, nil }
	testing.Main(all, []testing.InternalTest{{Name: "TestLog", F: TestLog}, {Name: "TestOther", F: func(*testing.T) { time.Sleep(50 * time.Millisecond) }}}, nil, nil)
}

func TestLog(t *testing.T) {
	end := make(chan int)
	work := func(register bool) {
		if register {
			t.Cleanup(func() { <-end })
			return
		}
		time.Sleep(10 * time.Millisecond)
		t.Log("in time")
		close(end)
	}
	work(true)
	go work(false)
}
`},
	{name: "subtestlogcleanup", code: `
func demo() {
	all := func(_, _ string) (bool, error) { return true, nil }
	testing.Main(all, []testing.InternalTest{{Name: "TestLog", F: TestLog}, {Name: "TestOther", F: func(*testing.T) { time.Sleep(50 * time.Millisecond) }}}, nil, nil)
}

func TestLog(t *testing.T) {
	done := make(chan int)
	t.Run("sub", func(sub *testing.T) {
		sub.Parallel()
		sub.Cleanup(func() { <-done })
	})
	startOn(t, done)
}

func startOn(t *testing.T, end chan int) {
	go func() {
		t.Log("in time")
		close(end)
	}()
}
`},
	{name: "subtestlogbody", code: `
func demo() {
	all := func(_, _ string) (bool, error) { return true, nil }
	testing.Main(all, []testing.InternalTest{{Name: "TestLog", F: TestLog}, {Name: "TestOther", F: func(*testing.T) { time.Sleep(50 * time.Millisecond) }}}, nil, nil)
}

func TestLog(t *testing.T) {
	done := make(chan int)
	t.Run("sub", func(sub *testing.T) {
		sub.Parallel()
		<-done
	})
	startOn(t, done)
}

func startOn(t *testing.T, end chan int) {
	go func() {
		t.Log("in time")
		close(end)
	}()
}
`},
	{name: "subtestloghelper", code: `
func demo() {
	all := func(_, _ string) (bool, error) { return true, nil }
	testing.Main(all, []testing.InternalTest{{Name: "TestLog", F: TestLog}, {Name: "TestOther", F: func(*testing.T) { time.Sleep(50 * time.Millisecond) }}}, nil, nil)
}

func TestLog(t *testing.T) {
	done := make(chan int)
	runParallel(t, done)
	startOn(t, done)
}

func startOn(t *testing.T, end chan int) {
	go func() {
		t.Log("in time")
		close(end)
	}()
}

func runParallel(t *testing.T, done chan int) {
	t.Run("sub", func(sub *testing.T) {
		sub.Parallel()
		<-done
	})
}
`},
	{name: "subtestlognested", code: `
func demo() {
	all := func(_, _ string) (bool, error) { return true, nil }
	testing.Main(all, []testing.InternalTest{{Name: "TestLog", F: TestLog}, {Name: "TestOther", F: func(*testing.T) { time.Sleep(50 * time.Millisecond) }}}, nil, nil)
}

func TestLog(t *testing.T) {
	done := make(chan int)
	t.Run("sub", func(sub *testing.T) {
		sub.Parallel()
		sub.Run("inner", func(inner *testing.T) {
			inner.Parallel()
			<-done
		})
	})
	startOn(t, done)
}

func startOn(t *testing.T, end chan int) {
	go func() {
		t.Log("in time")
		close(end)
	}()
}
`},
	{name: "subtestlogloop", code: `
func demo() {
	all := func(_, _ string) (bool, error) { return true, nil }
	testing.Main(all, []testing.InternalTest{{Name: "TestLog", F: TestLog}, {Name: "TestOther", F: func(*testing.T) { time.Sleep(50 * time.Millisecond) }}}, nil, nil)
}

func TestLog(t *testing.T) {
	done := make(chan int)
	for _, name := range []string{"a", "b"} {
		t.Run(name, func(sub *testing.T) {
			sub.Parallel()
			<-done
		})
	}
	startOn(t, done)
}

func startOn(t *testing.T, end chan int) {
	go func() {
		t.Log("in time")
		close(end)
	}()
}
`},
	{name: "subtestlognamed", code: `
func demo() {
	all := func(_, _ string) (bool, error) { return true, nil }
	testing.Main(all, []testing.InternalTest{{Name: "TestLog", F: TestLog}, {Name: "TestOther", F: func(*testing.T) { time.Sleep(50 * time.Millisecond) }}}, nil, nil)
}

func TestLog(t *testing.T) {
	t.Run("sub", waitForGlobal)
	startOn(t, global)
}

func startOn(t *testing.T, end chan int) {
	go func() {
		t.Log("in time")
		close(end)
	}()
}

var global = make(chan int)

func waitForGlobal(sub *testing.T) {
	sub.Parallel()
	<-global
}
`},
	{name: "latelogvalue", rule: report.RuleTestEnd, shows: "panic", code: `
func demo() {
	all := func(_, _ string) (bool, error) { return true, nil }
	testing.Main(all, []testing.InternalTest{{Name: "TestLog", F: TestLog}, {Name: "TestOther", F: func(*testing.T) { time.Sleep(50 * time.Millisecond) }}}, nil, nil)
}

func TestLog(t *testing.T) {
	report := t.Error
	end := make(chan int)
	go func() {
		time.Sleep(10 * time.Millisecond)
		report("late")
		close(end)
	}()
}
`},
	{name: "waitlogvalue", code: `
func demo() {
	all := func(_, _ string) (bool, error) { return true, nil }
	testing.Main(all, []testing.InternalTest{{Name: "TestLog", F: TestLog}, {Name: "TestOther", F: func(*testing.T) { time.Sleep(50 * time.Millisecond) }}}, nil, nil)
}

func TestLog(t *testing.T) {
	report := t.Log
	end := make(chan int)
	go func() {
		time.Sleep(10 * time.Millisecond)
		report("in time")
		close(end)
	}()
	<-end
}
`},
	{name: "fatalingoroutine", rule: report.RuleTestFatal, shows: "continues", code: `
func demo() {
	all := func(_, _ string) (bool, error) { return true, nil }
	testing.Main(all, []testing.InternalTest{{Name: "TestStop", F: TestStop}, {Name: "TestOther", F: func(*testing.T) { time.Sleep(50 * time.Millisecond) }}}, nil, nil)
}

func TestStop(t *testing.T) {
	done := make(chan int)
	go func() {
		defer close(done)
		t.Fatal("stop")
	}()
	<-done
	fmt.Println("SHOWS continues") // the test function does not stop
}
`},
	{name: "fatalaftergoroutine", code: `
func demo() {
	all := func(_, _ string) (bool, error) { return true, nil }
	testing.Main(all, []testing.InternalTest{{Name: "TestStop", F: TestStop}, {Name: "TestOther", F: func(*testing.T) { time.Sleep(50 * time.Millisecond) }}}, nil, nil)
}

func TestStop(t *testing.T) {
	failed := make(chan bool)
	go func() { failed <- false }()
	if <-failed {
		t.Fatal("stop")
	}
}
`},

	{name: "writestring", rule: report.RuleReadonlyMutation, shows: "panic", code: `
func demo() {
	b := bytesOfText()
	b[0] = 'T'
}

func bytesOfText() []byte {
	s := "text"
	return unsafe.Slice(unsafe.StringData(s), len(s))
}
`},
	// The string can also have the memory of a slice of the caller.
	{name: "writeownparameter", rule: report.RuleReadonlyMutation, code: `
func demo() {
	own := []byte("text")
	upper(unsafe.String(&own[0], len(own)))
}

func upper(s string) {
	b := unsafe.Slice(unsafe.StringData(s), len(s))
	b[0] = 'T'
}
`},
	{name: "writeownresult", rule: report.RuleReadonlyMutation, code: `
func demo() {
	s := ownText([]byte("text"))
	b := unsafe.Slice(unsafe.StringData(s), len(s))
	b[0] = 'T'
}

func ownText(own []byte) string { return unsafe.String(unsafe.SliceData(own), len(own)) }
`},
	{name: "writeownfield", rule: report.RuleReadonlyMutation, code: `
type box struct{ s string }

func demo() {
	own := []byte("text")
	x := box{s: unsafe.String(unsafe.SliceData(own), len(own))}
	b := unsafe.Slice(unsafe.StringData(x.s), len(x.s))
	b[0] = 'T'
}
`},
	// These calls change no bytes.
	{name: "writenothing", code: `
func demo() { change([]byte("other")) }

func change(src []byte) {
	s := "text"
	b := unsafe.Slice(unsafe.StringData(s), len(s))
	clear(b[:0:0])
	copy(b[:0:0], src)
	copy(b, "")
	_ = append(b[:0], ""...)
	none := unsafe.Slice(unsafe.StringData(""), 0)
	copy(none, src)
}
`},
	{name: "writestringmode", code: `
func demo() { upper("text", false) }

func bytesOf(s string) []byte { return unsafe.Slice(unsafe.StringData(s), len(s)) }

func upper(s string, first bool) {
	b := bytesOf(s)
	if first {
		b[0] = 'T'
	}
}
`},
	// Each value of b is read-only. The write is not on the path of the first one.
	{name: "writeeach", rule: report.RuleReadonlyMutation, shows: "panic", code: `
func demo() { upper(false) }

func upper(first bool) {
	s, t := "text", "other"
	var b []byte
	if first {
		b = unsafe.Slice(unsafe.StringData(s), len(s))
	} else {
		b = unsafe.Slice(unsafe.StringData(t), len(t))
	}
	if !first {
		b[0] = 'T'
	}
}
`},
	// The called function writes only with a condition, and this call never fulfills it.
	{name: "writeifnot", code: `
func demo() { upper("text") }

func upper(s string) { writeIf(unsafe.Slice(unsafe.StringData(s), len(s)), false) }

func writeIf(b []byte, on bool) {
	if on {
		b[0] = 'T'
	}
}
`},
	// One of the results of bytesOf is always read-only. The other one is read-only only sometimes.
	{name: "writemixed", rule: report.RuleReadonlyMutation, code: `
func demo() { upper("text", false, false) }

func bytesOf(s string) []byte { return unsafe.Slice(unsafe.StringData(s), len(s)) }

func maybeBytesOf(s string, same bool) []byte {
	if same {
		return unsafe.Slice(unsafe.StringData(s), len(s))
	}
	return []byte(s)
}

func upper(s string, first, same bool) {
	var b []byte
	if first {
		b = bytesOf(s)
	} else {
		b = maybeBytesOf(s, same)
	}
	b[0] = 'T'
}
`},
	{name: "writenil", code: `
func demo() { upper("text", false, false) }

func upper(s string, first, write bool) {
	var b []byte
	if first {
		b = unsafe.Slice(unsafe.StringData(s), len(s))
	}
	if write {
		b[0] = 'T'
	}
}
`},
	{name: "writeown", code: `
func demo() { upper("text") }

func upper(s string) {
	own := []byte(s)
	text := unsafe.String(&own[0], len(own))
	b := unsafe.Slice(unsafe.StringData(text), len(text))
	b[0] = 'T'
}
`},
	{name: "largecast", rule: report.RuleUnsafeAlign, shows: "panic", code: `
func demo() { last() }

var heap any

type large struct{ a, b, c, d int64 }

func last() int64 {
	b := new([8]byte)
	heap = b
	return (*large)(unsafe.Pointer(b)).d
}
`},
	{name: "largecastmode", code: `
func demo() { get(false) }

type large struct{ a, b, c, d int64 }

func get(last bool) int64 {
	var b struct {
		first int64
		large bool
	}
	p := (*large)(unsafe.Pointer(&b))
	if last {
		return p.d
	}
	return p.a
}
`},

	{name: "nilerror", rule: report.RuleNilUse, shows: "panic", code: `
func demo() { size("missing") }

func size(name string) string {
	dir, err := os.Getwd()
	if err != nil {
		return ""
	}
	info, statErr := os.Stat(dir + "/" + name)
	if statErr != nil {
		return err.Error()
	}
	return info.Name()
}
`},
	{name: "nilerrormode", code: `
func demo() { size("all") }

func size(mode string) string {
	dir, err := os.Getwd()
	if err != nil {
		return ""
	}
	if mode == "none" {
		return err.Error()
	}
	return dir
}
`},
	// After a panic, a result without a name is nil.
	{name: "lostpanic", rule: report.RuleDeferredError, shows: "panic", code: `
func demo() {
	if Run(func() { panic("failed") }) == nil {
		panic("there was a panic, but the error is nil")
	}
}

func Run(f func()) error {
	var err error
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	f()
	return err
}
`},
	{name: "lostpanicresult", rule: report.RuleDeferredError, shows: "panic", code: `
func demo() {
	if Run(func() error { panic("failed") }) == nil {
		panic("there was a panic, but the error is nil")
	}
}

func Run(f func() error) error {
	if f == nil {
		return nil
	}
	var err error
	defer func() {
		r := recover()
		if r == nil {
			return
		}
		err = fmt.Errorf("panic: %v, %s", r, debug.Stack())
	}()
	if err := f(); err != nil {
		return fmt.Errorf("run: %w", err)
	}
	return err
}
`},
	{name: "lostpanicnever", rule: report.RuleDeferredError, code: `
func demo() { run(func() {}) }

func run(f func()) error {
	var err error
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	f()
	return err
}
`},
	{name: "lostpanictold", rule: report.RuleDeferredError, code: `
func demo() { Run(func() { panic("failed") }) }

func Run(f func()) error {
	var err error
	defer func() {
		if r := recover(); r != nil {
			fmt.Println("stopped", r)
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	f()
	return err
}
`},
	{name: "lostpanicrethrown", rule: report.RuleDeferredError, code: `
func demo() {
	defer func() { recover() }()
	Run(func() { panic("failed") })
}

func Run(f func()) error {
	var err error
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
			panic(r)
		}
	}()
	f()
	return err
}
`},
	{name: "lostpanicflag", rule: report.RuleDeferredError, code: `
func demo() {
	var done bool
	if Run(func() { panic("failed") }, &done); !done {
		fmt.Println("not done")
	}
}

func Run(f func(), done *bool) error {
	var err error
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	f()
	*done = true
	return err
}
`},
	{name: "lostpanicbefore", rule: report.RuleDeferredError, code: `
func demo() {
	var failed bool
	Run(func() { panic("failed") }, &failed)
	fmt.Println(failed)
}

func Run(f func(), failed *bool) error {
	var err error
	done := false
	defer func() {
		*failed = !done
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	f()
	done = true
	return err
}
`},
	{name: "lostpanicother", rule: report.RuleDeferredError, code: `
func demo() { Run(func() { panic("failed") }) }

func Run(f func()) error {
	var err error
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	finished := false
	defer func() {
		if !finished {
			fmt.Println("the function did not finish")
		}
	}()
	f()
	finished = true
	return err
}
`},
	{name: "lostpanicvalue", rule: report.RuleDeferredError, code: `
func demo() {
	if ok, _ := Run(func() { panic("failed") }); !ok {
		fmt.Println("not ok")
	}
}

func Run(f func()) (bool, error) {
	var err error
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	f()
	return true, err
}
`},
	{name: "lostpanicreplaced", rule: report.RuleDeferredError, code: `
func demo() { fmt.Println(Run(func() { panic("failed") })) }

func Run(f func()) (result error) {
	result = errors.New("not finished")
	var err error
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	f()
	return err
}
`},
	{name: "lostpanicchecked", rule: report.RuleDeferredError, code: `
func demo() { Run(func() { panic("failed") }) }

func Run(f func()) error {
	var err error
	defer func() {
		if r := recover(); r != nil && os.Getenv("DEBUG") == "never" {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	f()
	return err
}
`},
	// The function itself makes the object, and no other code has it.
	{name: "lostown", rule: report.RuleDeferredError, shows: "panic", code: `
func demo() {
	if size(".") == nil {
		panic("the Close failed, but the error is nil")
	}
}

type file struct {
	f      *os.File
	failed *bool
}

func (f *file) Close() error {
	f.f.Close()
	err := f.f.Close()
	if f.failed != nil {
		*f.failed = err != nil
	}
	return err
}

func open(name string) (*file, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	return &file{f: f}, nil
}

func size(name string) error {
	f, err := open(name)
	if err != nil {
		return err
	}
	defer func() {
		if failure := f.Close(); err == nil {
			err = failure
		}
	}()
	return nil
}
`},
	{name: "loststatus", rule: report.RuleDeferredError, code: `
func demo() {
	var failed bool
	size(".", &failed)
	fmt.Println(failed)
}

type file struct {
	f      *os.File
	failed *bool
}

func (f *file) Close() error {
	f.f.Close()
	err := f.f.Close()
	if f.failed != nil {
		*f.failed = err != nil
	}
	return err
}

func open(name string, failed *bool) (*file, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	return &file{f, failed}, nil
}

func size(name string, failed *bool) error {
	f, err := open(name, failed)
	if err != nil {
		return err
	}
	defer func() {
		if failure := f.Close(); err == nil {
			err = failure
		}
	}()
	return nil
}
`},
	{name: "lostregistered", rule: report.RuleDeferredError, code: `
var last *file

func demo() {
	size(".")
	fmt.Println(*last.failed)
}

type file struct {
	f      *os.File
	failed *bool
}

func (f *file) Close() error {
	f.f.Close()
	err := f.f.Close()
	if f.failed != nil {
		*f.failed = err != nil
	}
	return err
}

func open(name string, failed *bool) (*file, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	return &file{f, failed}, nil
}

func size(name string) error {
	f, err := openFile(name)
	if err != nil {
		return err
	}
	defer func() {
		if failure := f.Close(); err == nil {
			err = failure
		}
	}()
	last = f
	return nil
}

func openFile(name string) (*file, error) { return open(name, new(bool)) }
`},
	{name: "lostgivenaway", rule: report.RuleDeferredError, code: `
var last *file

func keep(f *file) { last = f }

func demo() {
	size(".")
	fmt.Println(*last.failed)
}

type file struct {
	f      *os.File
	failed *bool
}

func (f *file) Close() error {
	f.f.Close()
	err := f.f.Close()
	if f.failed != nil {
		*f.failed = err != nil
	}
	return err
}

func open(name string, failed *bool) (*file, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	return &file{f, failed}, nil
}

func size(name string) error {
	f, err := openFile(name)
	if err != nil {
		return err
	}
	defer func() {
		if failure := f.Close(); err == nil {
			err = failure
		}
	}()
	keep(f)
	return nil
}

func openFile(name string) (*file, error) { return open(name, new(bool)) }
`},
	{name: "lostsavesitself", rule: report.RuleDeferredError, code: `
var last *file

func (f *file) keep() { last = f }

func demo() {
	size(".")
	fmt.Println(*last.failed)
}

type file struct {
	f      *os.File
	failed *bool
}

func (f *file) Close() error {
	f.f.Close()
	err := f.f.Close()
	if f.failed != nil {
		*f.failed = err != nil
	}
	return err
}

func open(name string, failed *bool) (*file, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	return &file{f, failed}, nil
}

func size(name string) error {
	f, err := openFile(name)
	if err != nil {
		return err
	}
	defer func() {
		if failure := f.Close(); err == nil {
			err = failure
		}
	}()
	f.keep()
	return nil
}

func openFile(name string) (*file, error) { return open(name, new(bool)) }
`},
	{name: "lostatomic", rule: report.RuleDeferredError, code: `
var last atomic.Pointer[file]

func demo() {
	size(".")
	fmt.Println(*last.Load().failed)
}

type file struct {
	f      *os.File
	failed *bool
}

func (f *file) Close() error {
	f.f.Close()
	err := f.f.Close()
	if f.failed != nil {
		*f.failed = err != nil
	}
	return err
}

func open(name string, failed *bool) (*file, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	return &file{f, failed}, nil
}

func size(name string) error {
	f, err := openFile(name)
	if err != nil {
		return err
	}
	defer func() {
		if failure := f.Close(); err == nil {
			err = failure
		}
	}()
	last.Store(f)
	return nil
}

func openFile(name string) (*file, error) { return open(name, new(bool)) }
`},
	// The first Close tells about each failure.
	{name: "losttwice", rule: report.RuleDeferredError, code: `
func demo() {
	if err := write(os.TempDir() + "/gotcha-lost-twice"); err != nil {
		panic(err)
	}
}

func write(name string) error {
	f, err := os.Create(name)
	if err != nil {
		return err
	}
	defer os.Remove(name)
	defer func() {
		if failure := f.Close(); failure != nil && err == nil {
			err = failure
		}
	}()
	if _, err := f.WriteString("text"); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return nil
}
`},
	// Walk gives no information for a file that it cannot examine.
	{name: "walkmissing", rule: report.RuleUncheckedWalkError, shows: "panic", code: `
func demo() { size("missing") }

func size(dir string) (total int64, err error) {
	err = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		total += info.Size()
		return nil
	})
	return total, err
}
`},
	{name: "walklate", rule: report.RuleUncheckedWalkError, shows: "panic", code: `
func demo() { size("missing") }

func size(dir string) (total int64, err error) {
	err = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		name := filepath.Base(path)
		if err != nil {
			fmt.Println(name)
		}
		if info.IsDir() {
			return nil
		}
		total += info.Size()
		return nil
	})
	return total, err
}
`},
	// The directory exists, but a file disappears.
	{name: "walkremoved", rule: report.RuleUncheckedWalkError, shows: "panic", code: `
func demo() {
	dir, _ := os.MkdirTemp("", "")
	defer os.RemoveAll(dir)
	os.WriteFile(dir+"/a", nil, 0o600)
	os.WriteFile(dir+"/b", nil, 0o600)
	size(dir)
}

func size(dir string) (total int64, err error) {
	err = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if !info.IsDir() {
			os.Remove(filepath.Dir(path) + "/b")
		}
		return nil
	})
	return total, err
}
`},
	// WalkDir always has the information of a file in the directory.
	{name: "walkentry", rule: report.RuleUncheckedWalkError, code: `
func demo() {
	if _, err := os.Stat("."); err == nil {
		size(".")
	}
}

func size(dir string) (total int64, err error) {
	err = filepath.WalkDir(dir, func(path string, info os.DirEntry, err error) error {
		if !info.IsDir() {
			total++
		}
		return nil
	})
	return total, err
}
`},
	{name: "walkroot", code: `
func demo() { size("missing") }

func size(dir string) (total int64, err error) {
	err = filepath.WalkDir(dir, func(path string, info os.DirEntry, err error) error {
		if path == dir {
			return err
		}
		if !info.IsDir() {
			total++
		}
		return nil
	})
	return total, err
}
`},
	{name: "walkfilter", rule: report.RuleUncheckedWalkError, code: `
func demo() { size("missing") }

func size(dir string) (total int64, err error) {
	err = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if filepath.Ext(path) != ".go" {
			return nil
		}
		total += info.Size()
		return nil
	})
	return total, err
}
`},
	{name: "walkread", code: `
func demo() { size("missing") }

func size(dir string) (total int64, err error) {
	err = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if _, failure := os.ReadFile(path); failure != nil {
			return failure
		}
		total += info.Size()
		return nil
	})
	return total, err
}
`},
	{name: "walkexists", rule: report.RuleUncheckedWalkError, code: `
func demo() { size("missing") }

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func size(dir string) (total int64, err error) {
	err = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if !exists(path) {
			return nil
		}
		total += info.Size()
		return nil
	})
	return total, err
}
`},
	{name: "walkjoined", rule: report.RuleUncheckedWalkError, code: `
func demo() { size("missing") }

func size(dir string) (total int64, err error) {
	err = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if _, failure := os.Stat("./" + path); failure != nil {
			return failure
		}
		total += info.Size()
		return nil
	})
	return total, err
}
`},
	{name: "walkends", rule: report.RuleUncheckedWalkError, code: `
func demo() { size("missing") }

func mustExist(path string) {
	if _, err := os.Lstat(path); err != nil {
		runtime.Goexit()
	}
}

func size(dir string) (total int64, err error) {
	err = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		mustExist(path)
		total += info.Size()
		return nil
	})
	return total, err
}
`},
	// A function literal examines the error. Walk gives no information only together with an error.
	{name: "walkasked", code: `
func demo() { size("missing") }

func size(dir string) (total int64, err error) {
	err = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		failed := func() bool { return err != nil }
		if failed() {
			return nil
		}
		total += info.Size()
		return nil
	})
	return total, err
}
`},
	// These literals do not prevent the use of the information that does not exist.
	{name: "walkaskedopposite", rule: report.RuleUncheckedWalkError, shows: "panic", unproven: true, code: `
func demo() { size("missing") }

func size(dir string) (total int64, err error) {
	err = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		worked := func() bool { return err == nil }
		if worked() {
			return nil
		}
		total += info.Size()
		return nil
	})
	return total, err
}
`},
	{name: "walkaskedignored", rule: report.RuleUncheckedWalkError, shows: "panic", unproven: true, code: `
func demo() { size("missing") }

func size(dir string) (total int64, err error) {
	err = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		failed := func() bool { return err != nil }
		failed()
		total += info.Size()
		return nil
	})
	return total, err
}
`},
	// The same literal also shows that the call failed.
	{name: "failureasked", rule: report.RuleUseAfterError, shows: "panic", code: `
func demo() { show("missing") }

type entry struct{ size int64 }

func find(name string) (*entry, error) {
	info, err := os.Stat(name)
	if err != nil {
		return nil, err
	}
	return &entry{info.Size()}, nil
}

func show(name string) {
	e, err := find(name)
	failed := func() bool { return err != nil }
	if failed() {
		fmt.Println(e.size)
	}
}
`},
	{name: "walkrecovered", rule: report.RuleUncheckedWalkError, code: `
func demo() { fmt.Println(size("missing")) }

func size(dir string) (total int64, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("size: %v", r)
		}
	}()
	err = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		total += info.Size()
		return nil
	})
	return total, err
}
`},
	{name: "walkinside", rule: report.RuleUncheckedWalkError, code: `
func demo() { fmt.Println(size("missing")) }

func size(dir string) (total int64, err error) {
	err = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		defer func() { recover() }()
		total += info.Size()
		return nil
	})
	return total, err
}
`},
	{name: "walksafe", rule: report.RuleUncheckedWalkError, code: `
func demo() { size("missing") }

func safe(f func()) {
	defer func() { recover() }()
	f()
}

func size(dir string) (total int64) {
	safe(func() {
		filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
			total += info.Size()
			return nil
		})
	})
	return total
}
`},
	// The deferred function has the only copy of an error, and it is not a result.
	{name: "losterror", rule: report.RuleDeferredError, shows: "panic", code: `
func demo() {
	if clean("missing") == nil {
		panic("the removal failed, but the error is nil")
	}
}

func clean(name string) error {
	var err error
	defer func() {
		if failure := os.Remove(name); failure != nil {
			err = failure
		}
	}()
	if err = os.Chdir("."); err != nil {
		return err
	}
	return nil
}
`},
	{name: "lostjoined", rule: report.RuleDeferredError, shows: "panic", code: `
func demo() {
	if clean("missing") == nil {
		panic("the removal failed, but the error is nil")
	}
}

func clean(name string) error {
	var err error
	defer func() {
		err = errors.Join(err, os.Remove(name))
	}()
	if err = os.Chdir("."); err != nil {
		return err
	}
	return nil
}
`},
	{name: "lostwrapped", rule: report.RuleDeferredError, shows: "panic", code: `
func demo() {
	if clean("missing") == nil {
		panic("the removal failed, but the error is nil")
	}
}

func clean(name string) error {
	var err error
	defer func() {
		if failure := os.Remove(name); failure != nil && err == nil {
			err = fmt.Errorf("remove: %w", failure)
		}
	}()
	if err = os.Chdir("."); err != nil {
		return err
	}
	return nil
}
`},
	{name: "lostchecked", rule: report.RuleDeferredError, shows: "panic", code: `
func demo() {
	if clean("missing") == nil {
		panic("the removal failed, but the error is nil")
	}
}

func clean(name string) error {
	dir, err := os.Getwd()
	if err != nil {
		return err
	}
	defer func() {
		if failure := os.Remove(dir + "/" + name); err == nil {
			err = failure
		}
	}()
	if err = os.Chdir("."); err != nil {
		return err
	}
	return nil
}
`},
	{name: "losttold", rule: report.RuleDeferredError, code: `
func demo() {
	clean("missing")
}

func clean(name string) error {
	var err error
	defer func() {
		if failure := os.Remove(name); failure != nil {
			fmt.Println("the removal failed")
			err = failure
		}
	}()
	if err = os.Chdir("."); err != nil {
		return err
	}
	return nil
}
`},
	{name: "lostcounted", rule: report.RuleDeferredError, code: `
func demo() {
	clean("missing")
}

var failures int

func clean(name string) error {
	var err error
	defer func() {
		if failure := os.Remove(name); failure != nil {
			failures++
			err = failure
		}
	}()
	if err = os.Chdir("."); err != nil {
		return err
	}
	return nil
}
`},
	{name: "lostlater", rule: report.RuleDeferredError, code: `
func demo() {
	clean("missing")
}

func clean(name string) error {
	var err error
	defer func() {
		defer fmt.Println("done")
		if failure := os.Remove(name); failure != nil {
			err = failure
		}
	}()
	if err = os.Chdir("."); err != nil {
		return err
	}
	return nil
}
`},
	{name: "lostrefused", rule: report.RuleDeferredError, code: `
func demo() {
	clean("missing")
}

func clean(name string) error {
	_, err := os.Stat(name)
	defer func() {
		if failure := os.Remove(name); err == nil {
			err = failure
		}
	}()
	return nil
}
`},
	{name: "lostreplaced", rule: report.RuleDeferredError, code: `
func demo() {
	clean("missing")
}

func clean(name string) error {
	_, err := os.Getwd()
	if err != nil {
		return err
	}
	defer func() {
		if err == nil {
			err = os.Remove(name)
		}
	}()
	err = errors.New("not removed")
	return nil
}
`},
	// The error of each iteration comes from the error of the iteration before.
	{name: "failedagain", code: `
func demo() {
	if err := remove("missing", "other"); err != nil {
		fmt.Println(err)
	}
}

func remove(names ...string) error {
	var err error
	for _, name := range names {
		if err != nil {
			err = errors.New("again: " + name)
		} else {
			err = os.Remove(name)
		}
	}
	return err
}
`},
	{name: "lostkept", rule: report.RuleDeferredError, code: `
func demo() {
	clean("missing")
}

var failed *os.PathError

func clean(name string) error {
	_, err := os.Getwd()
	if err != nil {
		return err
	}
	defer func() {
		if failure := os.Remove(name); failure != nil {
			errors.As(failure, &failed)
			err = failure
		}
	}()
	return nil
}
`},
	{name: "lostresult", rule: report.RuleDeferredError, code: `
func demo() {
	clean("missing")
}

func clean(name string) error {
	var err error
	defer func() {
		if failure := os.Remove(name); failure != nil {
			err = failure
		}
	}()
	if err = os.Chdir("."); err != nil {
		return err
	}
	return errors.New("not done")
}
`},
	{name: "lostnever", code: `
func demo() {
	clean("missing")
}

func check(name string) error { return nil }

func clean(name string) error {
	var err error
	defer func() {
		if failure := check(name); failure != nil {
			err = failure
		}
	}()
	if err = os.Chdir("."); err != nil {
		return err
	}
	return nil
}
`},
	{name: "lostsuccess", code: `
func demo() {
	clean("missing")
}

func clean(name string) error {
	var err error
	defer func() {
		failure := os.Remove(name)
		if failure != nil {
			return
		}
		if name == "" {
			err = failure
		}
	}()
	if err = os.Chdir("."); err != nil {
		return err
	}
	return nil
}
`},
	{name: "lostclosed", rule: report.RuleDeferredError, shows: "panic", code: `
func demo() {
	if size() == nil {
		panic("the last Close failed, but the error is nil")
	}
}

func size() error {
	f, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer func() {
		if failure := f.Close(); err == nil {
			err = failure
		}
	}()
	f.Close()
	return nil
}
`},
	// The deferred call always fails with the error that its function ignores.
	{name: "lostclosedbefore", rule: report.RuleDeferredError, code: `
func demo() { size(os.DevNull) }

func size(name string) error {
	f, err := os.OpenFile(name, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer func() {
		if failure := f.Close(); failure != nil && !errors.Is(failure, os.ErrClosed) {
			err = failure
		}
	}()
	f.Close()
	return nil
}
`},
	{name: "lostcommitted", rule: report.RuleDeferredError, code: `
func demo() {
	sql.Register("lostcommitted", &onlyTx{})
	insert()
}

func insert() error {
	db, err := sql.Open("lostcommitted", "")
	if err != nil {
		return err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() {
		if failure := tx.Rollback(); failure != nil && !errors.Is(failure, sql.ErrTxDone) {
			err = failure
		}
	}()
	tx.Commit()
	return nil
}

type onlyTx struct{}

func (*onlyTx) Open(string) (driver.Conn, error)    { return &onlyTx{}, nil }
func (*onlyTx) Prepare(string) (driver.Stmt, error) { return nil, errors.New("no statement") }
func (*onlyTx) Begin() (driver.Tx, error)           { return &onlyTx{}, nil }
func (*onlyTx) Close() error                        { return nil }
func (*onlyTx) Commit() error                       { return nil }
func (*onlyTx) Rollback() error                     { return nil }
`},
	{name: "lostrenamed", rule: report.RuleDeferredError, code: `
func demo() { write(os.TempDir() + "/gotcha-lost-renamed") }

func write(name string) error {
	temporary := name + ".new"
	err := os.WriteFile(temporary, nil, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if failure := os.Remove(temporary); failure != nil && !os.IsNotExist(failure) {
			err = failure
		}
	}()
	if err = os.Rename(temporary, name); err != nil {
		return err
	}
	return nil
}
`},
	{name: "lostselected", rule: report.RuleDeferredError, shows: "panic", code: `
func demo() {
	if clean("a/\x00") == nil {
		panic("the removal failed, but the error is nil")
	}
}

func clean(name string) error {
	var err error
	defer func() {
		if failure := os.Remove(name); failure != nil && !os.IsNotExist(failure) {
			err = failure
		}
	}()
	if err = os.Chdir("."); err != nil {
		return err
	}
	return nil
}
`},
	{name: "lostgiven", rule: report.RuleDeferredError, code: `
func demo() {
	f, _ := open()
	f.Close()
}

func open() (*os.File, error) {
	f, err := os.Open(".")
	if err != nil {
		return nil, err
	}
	defer func() {
		if failure := f.Sync(); err == nil {
			err = failure
		}
	}()
	return f, nil
}
`},
	{name: "lostparameter", rule: report.RuleDeferredError, code: `
func demo() {
	f, _ := os.Open(".")
	flush(f)
	f.Close()
}

func flush(f *os.File) error {
	_, err := os.Getwd()
	if err != nil {
		return err
	}
	defer func() {
		if failure := f.Sync(); err == nil {
			err = failure
		}
	}()
	return nil
}
`},
	{name: "lostnamed", rule: report.RuleDeferredError, code: `
func demo() {
	size()
}

func size() (result error) {
	f, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer func() {
		if _, failure := f.Stat(); failure != nil {
			result = failure
		}
	}()
	defer func() {
		if failure := f.Close(); err == nil {
			err = failure
		}
	}()
	return nil
}
`},
	// The deferred call gets the error before the function assigns it.
	{name: "deferrederror", rule: report.RuleDeferredNilError, shows: "panic", code: `
func demo() { read("missing") }

func done(err error) {
	if err == nil {
		panic("the read failed, but the error is nil")
	}
}

func read(name string) (err error) {
	defer done(err)
	_, err = os.ReadFile(name)
	if err != nil {
		return err
	}
	return nil
}
`},
	// The package variable always has an error.
	{name: "deferredfixed", rule: report.RuleDeferredNilError, shows: "panic", code: `
var errCanceled = errors.New("canceled")

func demo() {
	canceled := make(chan struct{})
	close(canceled)
	run(canceled)
}

func done(err error) {
	if err == nil {
		panic("the work stopped, but the error is nil")
	}
}

func run(canceled chan struct{}) (err error) {
	defer done(err)
	select {
	case <-canceled:
		return errCanceled
	default:
	}
	_, err = os.ReadFile("x")
	return err
}
`},
	{name: "deferredsometimes", rule: report.RuleDeferredNilError, code: `
var errStart = start()

func start() error { return nil }

func demo() { run(true) }

func done(err error) { fmt.Println(err) }

func run(stopped bool) (err error) {
	defer done(err)
	if stopped {
		return errStart
	}
	err = errStart
	return err
}
`},
	// The function can end the program, but only if the system fails. The code uses its result, so it returns in some run.
	{name: "usedresult", rule: report.RuleDeferredNilError, shows: "panic", code: `
type client struct{ dir string }

func newClient(dir string) (*client, error) {
	if len(os.Args) == 0 {
		os.Exit(0)
	}
	if _, err := os.Stat(dir); err != nil {
		return nil, err
	}
	return &client{dir}, nil
}

func finish(err error) {
	if err == nil {
		panic("no error")
	}
}

func demo() { remove("missing", "x") }

func remove(dir, name string) (err error) {
	defer finish(err)
	if name == "" {
		return errors.New("no name")
	}
	c, err := newClient(dir)
	if err != nil {
		return err
	}
	return os.Remove(c.dir + name)
}
`},
	// The call after the failure ends the program, and nothing uses a result.
	{name: "stopafterfailure", rule: report.RuleResourceLeak, code: `
var failed bool

func demo() { read(".") }

func check() int {
	if failed {
		os.Exit(0)
	}
	return 1
}

func read(name string) {
	f, err := os.Open(name)
	if err != nil {
		return
	}
	if _, err := io.ReadAll(f); err != nil {
		failed = true
		check()
		return
	}
	f.Close()
}
`},
	// Runs without a failure also use the result, and the call ends the program after a failure.
	{name: "stopafterboth", rule: report.RuleResourceLeak, code: `
var failed bool

func demo() { read(".") }

func check() int {
	if failed {
		os.Exit(0)
	}
	return 1
}

func read(name string) {
	f, err := os.Open(name)
	if err != nil {
		return
	}
	_, err = io.ReadAll(f)
	if err != nil {
		failed = true
	}
	info, statErr := f.Stat()
	if statErr != nil {
		f.Close()
		return
	}
	fmt.Println(info.Name(), check())
	if err != nil {
		return
	}
	f.Close()
}
`},
	// The condition on the way selects the end of the program.
	{name: "stopforargument", rule: report.RuleResourceLeak, code: `
func demo() { read(".") }

func check(ok bool) int {
	if !ok {
		os.Exit(0)
	}
	return 1
}

func read(name string) {
	f, err := os.Open(name)
	if err != nil {
		return
	}
	if _, err := io.ReadAll(f); err != nil {
		fmt.Println(check(err == nil))
		return
	}
	f.Close()
}
`},
	// The constant argument ends the program, and the code uses the result only for the compiler.
	{name: "stopforconstant", rule: report.RuleResourceLeak, code: `
func demo() { read(".") }

func report(code int) int {
	if code > 0 {
		os.Exit(0)
	}
	return code
}

func read(name string) int {
	f, err := os.Open(name)
	if err != nil {
		return 0
	}
	if _, err := io.ReadAll(f); err != nil {
		return report(1)
	}
	f.Close()
	return 0
}
`},
	// The function ends the program because of a field, and the code uses the result only for the compiler.
	{name: "stopforfield", rule: report.RuleResourceLeak, code: `
func demo() { read(".", new(config)) }

type config struct{ failed bool }

func (c *config) status() int {
	if c.failed {
		os.Exit(0)
	}
	return 1
}

func read(name string, c *config) int {
	f, err := os.Open(name)
	if err != nil {
		return 0
	}
	if _, err := io.ReadAll(f); err != nil {
		c.failed = true
		return c.status()
	}
	f.Close()
	return 0
}
`},
	// The code compares only the old error, before the function ends the program.
	{name: "stopcomparedbefore", rule: report.RuleResourceLeak, code: `
func demo() { read(".", new(config)) }

type config struct{ failed bool }

func (c *config) check() error {
	if c.failed {
		os.Exit(0)
	}
	return nil
}

func read(name string, c *config) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	var last error
	defer func() { _ = last }()
	if _, err := io.ReadAll(f); err != nil {
		c.failed = true
		fmt.Println(last != nil)
		last = c.check()
		return last
	}
	f.Close()
	return nil
}
`},
	// The text of the argument ends the program.
	{name: "stopfortext", rule: report.RuleResourceLeak, code: `
func demo() { read(".") }

func status(text string) int {
	if strings.HasPrefix(text, "failed") {
		os.Exit(0)
	}
	return len(text)
}

func read(name string) int {
	f, err := os.Open(name)
	if err != nil {
		return 0
	}
	if _, err := io.ReadAll(f); err != nil {
		return status("failed: " + name)
	}
	f.Close()
	return 0
}
`},
	{name: "deferredvalue", rule: report.RuleDeferredNilError, shows: "panic", code: `
func demo() { read("missing") }

func start() func(int, error) {
	return func(n int, err error) {
		if err == nil {
			panic("the read failed, but the error is nil")
		}
	}
}

func read(name string) (int, error) {
	var err error
	stop := start()
	defer stop(0, err)
	data, err := os.ReadFile(name)
	if err != nil {
		return 0, err
	}
	return len(data), nil
}
`},
	// Each way out of the function gives an error.
	{name: "deferredsides", rule: report.RuleDeferredNilError, shows: "panic", code: `
func demo() { read("missing") }

func done(err error) {
	if err == nil {
		panic("the read failed, but the error is nil")
	}
}

func read(name string) (err error) {
	defer done(err)
	if name == "" {
		return errors.New("no name")
	}
	if _, err = os.ReadFile(name); err != nil {
		return err
	}
	return nil
}
`},
	// The function does not use the error.
	{name: "deferredunused", rule: report.RuleDeferredNilError, code: `
func demo() { read("missing") }

func done(name string, _ error) { fmt.Println(name) }

func read(name string) (err error) {
	defer done(name, err)
	_, err = os.ReadFile(name)
	return err
}
`},
	// Other code changes the error, or tells about it.
	{name: "deferredcleared", rule: report.RuleDeferredNilError, code: `
func demo() { read("missing") }

func done(err error) { fmt.Println(err) }

func read(name string) (err error) {
	defer done(err)
	defer func() { err = nil }()
	_, err = os.ReadFile(name)
	if err != nil {
		return err
	}
	return nil
}
`},
	{name: "deferredother", rule: report.RuleDeferredNilError, code: `
func demo() { read("missing") }

func done(err error) { fmt.Println(err) }

func read(name string) (err error) {
	defer done(err)
	defer func() {
		if err != nil {
			done(err)
		}
	}()
	_, err = os.ReadFile(name)
	if err != nil {
		return err
	}
	return nil
}
`},
	{name: "deferredotherfirst", rule: report.RuleDeferredNilError, code: `
func demo() { read("missing") }

func done(err error) { fmt.Println(err) }

func read(name string) (err error) {
	defer func() { done(err) }()
	defer done(err)
	_, err = os.ReadFile(name)
	if err != nil {
		return err
	}
	return nil
}
`},
	{name: "deferredpointer", rule: report.RuleDeferredNilError, code: `
func demo() { read("missing") }

func done(err error) { fmt.Println(err) }

func finish(err *error) { done(*err) }

func read(name string) (err error) {
	defer done(err)
	defer finish(&err)
	_, err = os.ReadFile(name)
	if err != nil {
		return err
	}
	return nil
}
`},
	{name: "deferredalias", rule: report.RuleDeferredNilError, code: `
func demo() { read("missing") }

func done(err error) { fmt.Println(err) }

var tell = done

func read(name string) (err error) {
	defer done(err)
	_, err = os.ReadFile(name)
	if err != nil {
		tell(err)
		return err
	}
	return nil
}
`},
	{name: "deferredhelper", rule: report.RuleDeferredNilError, code: `
func demo() { read("missing") }

func done(err error) { fmt.Println(err) }

func call(f func(error), err error) { f(err) }

func read(name string) (err error) {
	defer done(err)
	_, err = os.ReadFile(name)
	if err != nil {
		call(done, err)
		return err
	}
	return nil
}
`},
	{name: "deferredliteral", rule: report.RuleDeferredNilError, code: `
func demo() { read("missing") }

func done(err error) { fmt.Println(err) }

func read(name string) (err error) {
	defer done(err)
	_, err = os.ReadFile(name)
	if err != nil {
		func() { done(err) }()
		return err
	}
	return nil
}
`},
	{name: "deferredtext", rule: report.RuleDeferredNilError, code: `
func demo() { read("missing") }

func done(err error) { fmt.Println(err) }

func read(name string) (err error) {
	defer done(err)
	_, err = os.ReadFile(name)
	if err != nil {
		fmt.Println(err.Error())
		return err
	}
	return nil
}
`},
	{name: "deferredsprint", rule: report.RuleDeferredNilError, code: `
func demo() { read("missing") }

func done(err error) { fmt.Println(err) }

func show(text string) { fmt.Println(text) }

func read(name string) (err error) {
	defer done(err)
	_, err = os.ReadFile(name)
	if err != nil {
		show(fmt.Sprintf("failed: %v", err))
		return err
	}
	return nil
}
`},
	{name: "deferredas", rule: report.RuleDeferredNilError, code: `
func demo() { read("missing") }

func done(err error) { fmt.Println(err) }

var failed error

func read(name string) (err error) {
	defer done(err)
	_, err = os.ReadFile(name)
	if err != nil {
		errors.As(err, &failed)
		return err
	}
	return nil
}
`},
	{name: "deferredwrapped", rule: report.RuleDeferredNilError, code: `
func demo() { read("missing") }

func done(err error) { fmt.Println(err) }

func read(name string) (err error) {
	defer done(err)
	_, err = os.ReadFile(name)
	if err != nil {
		message := fmt.Errorf("read: %w", err).Error()
		fmt.Println(message)
		return err
	}
	return nil
}
`},
	{name: "deferredstruct", rule: report.RuleDeferredNilError, code: `
func demo() { read("missing") }

func done(err error) { fmt.Println(err) }

type holder struct{ err *error }

func (h holder) clear() { *h.err = nil }

func read(name string) (err error) {
	defer done(err)
	defer holder{&err}.clear()
	_, err = os.ReadFile(name)
	if err != nil {
		return err
	}
	return nil
}
`},
	{name: "deferredchoice", rule: report.RuleDeferredNilError, code: `
func demo() { read("missing") }

func done(err error) { fmt.Println(err) }

func read(name string) (err error) {
	defer done(err)
	end := func() { err = nil }
	if name == "" {
		end = func() { done(err) }
	}
	defer end()
	_, err = os.ReadFile(name)
	if err != nil {
		return err
	}
	return nil
}
`},
	{name: "deferredlist", rule: report.RuleDeferredNilError, code: `
func demo() { read("missing") }

func done(err error) { fmt.Println(err) }

func read(name string) (err error) {
	defer done(err)
	for _, end := range []func(){func() { err = nil }} {
		defer end()
	}
	_, err = os.ReadFile(name)
	if err != nil {
		return err
	}
	return nil
}
`},
	{name: "deferredself", rule: report.RuleDeferredNilError, code: `
func demo() { read("missing") }

func done(err error) { fmt.Println(err) }

func same(err error) {
	p := &err
	err = *p
}

func read(name string) (err error) {
	defer same(err)
	_, err = os.ReadFile(name)
	if err != nil {
		return err
	}
	return nil
}
`},
	{name: "deferredsent", rule: report.RuleDeferredNilError, code: `
func demo() { read("missing") }

func done(err error) { fmt.Println(err) }

func read(name string) (err error) {
	defer done(err)
	failures := make(chan error, 1)
	_, err = os.ReadFile(name)
	if err != nil {
		failures <- err
		return err
	}
	return nil
}
`},
	{name: "deferredstored", rule: report.RuleDeferredNilError, code: `
func demo() { read("missing") }

func done(err error) { fmt.Println(err) }

var failure struct{ err error }

func read(name string) (err error) {
	defer done(err)
	_, err = os.ReadFile(name)
	if err != nil {
		failure.err = err
		return err
	}
	return nil
}
`},
	// The function does not use the error, also through a different function.
	{name: "deferredignored", rule: report.RuleDeferredNilError, code: `
func demo() { read("missing") }

func done(err error) { fmt.Println(err) }

func ignore(error) {}

func forward(err error) { ignore(err) }

func read(name string) (err error) {
	defer forward(err)
	_, err = os.ReadFile(name)
	if err != nil {
		return err
	}
	return nil
}
`},
	{name: "deferredbound", rule: report.RuleDeferredNilError, code: `
func demo() { read("missing") }

func done(err error) { fmt.Println(err) }

type logger struct{}

func (logger) ignore(error) {}

func read(name string) (err error) {
	end := logger{}.ignore
	defer end(err)
	_, err = os.ReadFile(name)
	if err != nil {
		return err
	}
	return nil
}
`},
	{name: "deferredexpression", rule: report.RuleDeferredNilError, code: `
func demo() { read("missing") }

func done(err error) { fmt.Println(err) }

type logger struct{}

func (logger) ignore(error) {}

func read(name string) (err error) {
	defer logger.ignore(logger{}, err)
	_, err = os.ReadFile(name)
	if err != nil {
		return err
	}
	return nil
}
`},
	{name: "deferredgeneric", rule: report.RuleDeferredNilError, code: `
func demo() { read("missing") }

func done(err error) { fmt.Println(err) }

func ignore[T any](T) {}

func read(name string) (err error) {
	defer ignore(err)
	_, err = os.ReadFile(name)
	if err != nil {
		return err
	}
	return nil
}
`},
	// No caller gives the mode with the failure.
	// The deferred function does nothing with the error in this program.
	{name: "deferreddebug", rule: report.RuleDeferredNilError, code: `
func demo() { read("missing") }

const chatty = false

func done(err error) {
	if chatty {
		fmt.Println(err)
	}
}

func read(name string) (err error) {
	defer done(err)
	_, err = os.ReadFile(name)
	if err != nil {
		return err
	}
	return nil
}
`},
	{name: "deferredquiet", rule: report.RuleDeferredNilError, code: `
func demo() { read("missing") }

var verbose bool

func done(err error) {
	if !verbose {
		return
	}
	fmt.Println(err)
}

func read(name string) (err error) {
	defer done(err)
	_, err = os.ReadFile(name)
	if err != nil {
		return err
	}
	return nil
}
`},
	{name: "deferredcount", rule: report.RuleDeferredNilError, code: `
func demo() { read("missing") }

func done(errs ...error) {
	if n := len(errs); n > 1 {
		fmt.Println(n)
	}
}

func read(name string) (err error) {
	defer done(err)
	_, err = os.ReadFile(name)
	if err != nil {
		return err
	}
	return nil
}
`},
	{name: "deferredempty", rule: report.RuleDeferredNilError, code: `
func demo() { read("missing") }

func done(err error) {
	failed := err != nil
	_ = failed
	text := ""
	if err != nil {
		text = strings.ToUpper(err.Error())
	}
	_ = text
}

func read(name string) (err error) {
	defer done(err)
	_, err = os.ReadFile(name)
	if err != nil {
		return err
	}
	return nil
}
`},
	{name: "deferrednothing", rule: report.RuleDeferredNilError, code: `
func demo() { read("missing") }

func note(err error) {}

func done(err error) {
	if err != nil {
		note(err)
	}
}

func read(name string) (err error) {
	defer done(err)
	_, err = os.ReadFile(name)
	if err != nil {
		return err
	}
	return nil
}
`},
	{name: "deferredinner", rule: report.RuleDeferredNilError, code: `
func demo() { read("missing") }

const chatty = false

func done(err error) {
	write := func() {
		if chatty {
			fmt.Println(err)
		}
	}
	write()
}

func read(name string) (err error) {
	defer done(err)
	_, err = os.ReadFile(name)
	if err != nil {
		return err
	}
	return nil
}
`},
	// A run of the deferred function surely uses the error.
	{name: "deferredeach", rule: report.RuleDeferredNilError, shows: "panic", code: `
func demo() { read("missing") }

func done(errs ...error) {
	for _, err := range errs {
		if err == nil {
			panic("the read failed, but the error is nil")
		}
	}
}

func read(name string) (err error) {
	defer done(err)
	_, err = os.ReadFile(name)
	if err != nil {
		return err
	}
	return nil
}
`},
	{name: "deferredinliteral", rule: report.RuleDeferredNilError, shows: "panic", code: `
func demo() { read("missing") }

func stop(err error) {
	if err != nil {
		return
	}
	panic("the read failed, but the error is nil")
}

func done(err error) {
	func() { stop(err) }()
}

func read(name string) (err error) {
	defer done(err)
	_, err = os.ReadFile(name)
	if err != nil {
		return err
	}
	return nil
}
`},
	{name: "deferredtextused", rule: report.RuleDeferredNilError, shows: "panic", code: `
func demo() { read("missing") }

func done(err error) {
	text := fmt.Sprint(err)
	if err == nil {
		text += "!"
	}
	if fmt.Println(text); strings.HasPrefix(text, "<nil>") {
		panic("the read failed, but the error is nil")
	}
}

func read(name string) (err error) {
	defer done(err)
	_, err = os.ReadFile(name)
	if err != nil {
		return err
	}
	return nil
}
`},
	{name: "deferredmode", rule: report.RuleDeferredNilError, code: `
func demo() { read("all") }

func done(err error) { fmt.Println(err) }

func check(mode string) error {
	if mode == "none" {
		return errors.New("no mode")
	}
	return nil
}

func read(mode string) (err error) {
	defer done(err)
	if mode == "none" {
		return errors.New("no mode")
	}
	err = check(mode)
	return err
}
`},
	// The function reports the failure itself.
	{name: "deferredagain", rule: report.RuleDeferredNilError, code: `
func demo() { read("missing") }

func done(err error) { fmt.Println(err) }

func read(name string) (err error) {
	defer done(err)
	_, err = os.ReadFile(name)
	if err != nil {
		done(err)
		return err
	}
	return nil
}
`},
	// The connection fails after the first row.
	{name: "failedrows", rule: report.RuleIterationError, shows: "panic", code: `
func demo() {
	sql.Register("failedrows", &noRows{})
	db, err := sql.Open("failedrows", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	if all, err := names(db, ""); err == nil && len(all) == 1 {
		panic("the connection failed, but there is no error")
	}
}

func names(db *sql.DB, mode string) (all []string, err error) {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		all = append(all, name)
	}
	return all, nil
}

// noRows is a database whose connection fails after the first row.
type noRows struct{ read bool }

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	if r.read {
		return errors.New("the connection failed")
	}
	r.read, row[0] = true, "a"
	return nil
}
`},
	// The options decide if the constructor can fail.
	{name: "failingoption", rule: report.RuleResourceLeak, code: `
func demo() { start() }

func start() (*os.File, error) {
	f, err := os.Open(".")
	if err != nil {
		return nil, err
	}
	if err := setUp(new(server), withName("a")); err != nil {
		return nil, err
	}
	f.Close()
	return nil, nil
}

type server struct{ name string }

type option func(*server) error

func setUp(s *server, options ...option) error {
	for _, set := range options {
		if err := set(s); err != nil {
			return err
		}
	}
	return nil
}

func withName(name string) option {
	return func(s *server) error {
		if name == "" {
			return errors.New("no name")
		}
		s.name = name
		return nil
	}
}
`},
	{name: "neverfailingoption", code: `
func demo() { start() }

func start() (*os.File, error) {
	f, err := os.Open(".")
	if err != nil {
		return nil, err
	}
	if err := setUp(new(server), withName("a")); err != nil {
		return nil, err
	}
	f.Close()
	return nil, nil
}

type server struct{ name string }

type option func(*server) error

func setUp(s *server, options ...option) error {
	for _, set := range options {
		if err := set(s); err != nil {
			return err
		}
	}
	return nil
}

func withName(name string) option {
	return func(s *server) error {
		s.name = name
		return nil
	}
}
`},
	// A number can be NaN, which JSON does not have.
	{name: "encodesfloat", rule: report.RuleResourceLeak, code: `
func demo() { start() }

func start() (*os.File, error) {
	f, err := os.Open(".")
	if err != nil {
		return nil, err
	}
	if err := encode([]float64{1.5}); err != nil {
		return nil, err
	}
	f.Close()
	return nil, nil
}

func encode(v []float64) error {
	_, err := json.Marshal(v)
	return err
}
`},
	{name: "encodestext", code: `
func demo() { start() }

func start() (*os.File, error) {
	f, err := os.Open(".")
	if err != nil {
		return nil, err
	}
	if err := encode([]string{"NaN"}); err != nil {
		return nil, err
	}
	f.Close()
	return nil, nil
}

func encode(v []string) error {
	_, err := json.Marshal(v)
	return err
}
`},
	// The query asks for one row, and the read of this row fails.
	{name: "failedonerow", rule: report.RuleIterationError, shows: "panic", code: `
func demo() {
	sql.Register("failedonerow", &noRows{})
	db, err := sql.Open("failedonerow", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	if _, err := first(db); err == nil {
		panic("the connection failed, but there is no error")
	}
}

func first(db *sql.DB) (name string, err error) {
	rows, err := db.Query("SELECT name FROM users LIMIT 1")
	if err != nil {
		return "", err
	}
	defer rows.Close()
	for rows.Next() {
		if err := rows.Scan(&name); err != nil {
			return "", err
		}
	}
	return name, nil
}

// noRows is a database whose connection fails before the first row.
type noRows struct{}

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	return errors.New("the connection failed")
}
`},
	// The function gives a different error in the same run.
	{name: "failedonerowfound", code: `
func demo() {
	sql.Register("failedonerowfound", &noRows{})
	db, err := sql.Open("failedonerowfound", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	if _, err := first(db); err == nil {
		panic("the connection failed, but there is no error")
	}
}

func first(db *sql.DB) (name string, err error) {
	rows, err := db.Query("SELECT name FROM users LIMIT 1")
	if err != nil {
		return "", err
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		if err := rows.Scan(&name); err != nil {
			return "", err
		}
		found = true
	}
	if !found {
		return "", errors.New("no user")
	}
	return name, nil
}

// noRows is a database whose connection fails before the first row.
type noRows struct{}

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	return errors.New("the connection failed")
}
`},
	// The program compares the error, and does not see that the connection failed.
	{name: "failedonerowcompared", rule: report.RuleIterationError, shows: "panic", says: "reports a failure of the read as errNoUser", code: `
var errNoUser = errors.New("no user")

func demo() {
	sql.Register("failedonerowcompared", &noRows{})
	db, err := sql.Open("failedonerowcompared", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	if _, err := first(db); errors.Is(err, errNoUser) {
		panic("the connection failed, but the program continues as if there is no user")
	}
}

func first(db *sql.DB) (name string, err error) {
	rows, err := db.Query("SELECT name FROM users LIMIT 1")
	if err != nil {
		return "", err
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		if err := rows.Scan(&name); err != nil {
			return "", err
		}
		found = true
	}
	if !found {
		return "", errNoUser
	}
	return name, nil
}

// noRows is a database whose connection fails before the first row.
type noRows struct{ read bool }

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	return errors.New("the connection failed")
}
`},
	{name: "failedonerowwrapped", rule: report.RuleIterationError, shows: "panic", says: "reports a failure of the read as errNoUser", code: `
var errNoUser = errors.New("no user")

func demo() {
	sql.Register("failedonerowwrapped", &noRows{})
	db, err := sql.Open("failedonerowwrapped", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	if _, err := first(db); errors.Is(err, errNoUser) {
		panic("the connection failed, but the program continues as if there is no user")
	}
}

func first(db *sql.DB) (name string, err error) {
	rows, err := db.Query("SELECT name FROM users LIMIT 1")
	if err != nil {
		return "", err
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		if err := rows.Scan(&name); err != nil {
			return "", err
		}
		found = true
	}
	if !found {
		return "", fmt.Errorf("first: %w", errNoUser)
	}
	return name, nil
}

// noRows is a database whose connection fails before the first row.
type noRows struct{ read bool }

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	return errors.New("the connection failed")
}
`},
	// No code compares the error.
	{name: "failedonerownotcompared", code: `
var errNoUser = errors.New("no user")

func demo() {
	sql.Register("failedonerownotcompared", &noRows{})
	db, err := sql.Open("failedonerownotcompared", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	if _, err := first(db); err == nil {
		panic("the connection failed, but there is no error")
	}
}

func first(db *sql.DB) (name string, err error) {
	rows, err := db.Query("SELECT name FROM users LIMIT 1")
	if err != nil {
		return "", err
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		if err := rows.Scan(&name); err != nil {
			return "", err
		}
		found = true
	}
	if !found {
		return "", errNoUser
	}
	return name, nil
}

// noRows is a database whose connection fails before the first row.
type noRows struct{ read bool }

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	return errors.New("the connection failed")
}
`},
	// The list has a part of the names, although the function returns an error.
	{name: "failedrowsgiven", rule: report.RuleIterationError, code: `
type list struct{ names []string }

func demo() {
	sql.Register("failedrowsgiven", &noRows{})
	db, err := sql.Open("failedrowsgiven", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	l := new(list)
	err = l.find(db, "b")
	fmt.Println(l.names, err)
}

func (l *list) find(db *sql.DB, wanted string) error {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		if name == wanted {
			return nil
		}
		names = append(names, name)
	}
	l.names = names
	return fmt.Errorf("no user %s", wanted)
}

// noRows is a database whose connection fails after the first row.
type noRows struct{ read bool }

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	if !r.read {
		r.read, row[0] = true, "a"
		return nil
	}
	return errors.New("the connection failed")
}
`},
	{name: "failedrowsnotgiven", code: `
type list struct{ names []string }

func demo() {
	sql.Register("failedrowsnotgiven", &noRows{})
	db, err := sql.Open("failedrowsnotgiven", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	l := new(list)
	err = l.find(db, "b")
	fmt.Println(l.names, err)
}

func (l *list) find(db *sql.DB, wanted string) error {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		if name == wanted {
			return nil
		}
		names = append(names, name)
	}
	fmt.Sprint(names)
	return fmt.Errorf("no user %s", wanted)
}

// noRows is a database whose connection fails after the first row.
type noRows struct{ read bool }

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	if !r.read {
		r.read, row[0] = true, "a"
		return nil
	}
	return errors.New("the connection failed")
}
`},
	// The check of the query shows that the result err is nil.
	{name: "failednamed", rule: report.RuleIterationError, shows: "panic", code: `
func demo() {
	sql.Register("failednamed", &noRows{})
	db, err := sql.Open("failednamed", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	if all, err := names(db); err == nil && len(all) == 1 {
		panic("the connection failed, but there is no error")
	}
}

func names(db *sql.DB) (all []string, err error) {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		_ = rows.Scan(&name)
		all = append(all, name)
	}
	return
}

// noRows is a database whose connection fails after the first row.
type noRows struct{ read bool }

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	if r.read {
		return errors.New("the connection failed")
	}
	r.read, row[0] = true, "a"
	return nil
}
`},
	// The names are only for a message.
	{name: "failedonlylog", code: `
func demo() {
	sql.Register("failedonlylog", &noRows{})
	db, err := sql.Open("failedonlylog", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	fmt.Println(show(db))
}

func show(db *sql.DB) error {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return err
	}
	defer rows.Close()
	var all []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err == nil {
			all = append(all, name)
		}
	}
	if len(all) > 0 {
		log.Printf("users: %v", all)
	}
	return nil
}

// noRows is a database whose connection fails after the first row.
type noRows struct{ read bool }

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	if r.read {
		return errors.New("the connection failed")
	}
	r.read, row[0] = true, "a"
	return nil
}
`},
	// The names are only for a message, but the query changes data.
	{name: "failedinsertlog", rule: report.RuleIterationError, code: `
func demo() {
	sql.Register("failedinsertlog", &noRows{})
	db, err := sql.Open("failedinsertlog", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	fmt.Println(show(db))
}

func show(db *sql.DB) error {
	rows, err := db.Query("INSERT INTO users (name) VALUES (1) RETURNING name")
	if err != nil {
		return err
	}
	defer rows.Close()
	var all []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err == nil {
			all = append(all, name)
		}
	}
	if len(all) > 0 {
		log.Printf("users: %v", all)
	}
	return nil
}

// noRows is a database whose connection fails after the first row.
type noRows struct{ read bool }

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	if r.read {
		return errors.New("the connection failed")
	}
	r.read, row[0] = true, "a"
	return nil
}
`},
	// The connection fails in the body of the response.
	{name: "failedbody", rule: report.RuleIterationError, shows: "panic", code: `
func demo() {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100") // the connection ends before
		fmt.Fprintln(w, "a")
	}))
	defer server.Close()
	defer http.DefaultClient.CloseIdleConnections()
	if all, err := lines(server.URL); err == nil && len(all) == 1 {
		panic("the connection failed, but there is no error")
	}
}

func lines(url string) (all []string, err error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	s := bufio.NewScanner(resp.Body)
	for s.Scan() {
		all = append(all, s.Text())
	}
	return all, nil
}
`},
	{name: "failedbodychecked", code: `
func demo() {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100") // the connection ends before
		fmt.Fprintln(w, "a")
	}))
	defer server.Close()
	defer http.DefaultClient.CloseIdleConnections()
	if all, err := lines(server.URL); err == nil && len(all) == 1 {
		panic("the connection failed, but there is no error")
	}
}

func lines(url string) (all []string, err error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	s := bufio.NewScanner(resp.Body)
	for s.Scan() {
		all = append(all, s.Text())
	}
	return all, s.Err()
}
`},
	// The function removes the error of a row, and keeps its results in memory for the deferred call.
	{name: "failedremoved", rule: report.RuleIterationError, shows: "panic", code: `
func demo() {
	sql.Register("failedremoved", &noRows{})
	db, err := sql.Open("failedremoved", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	if all, err := names(db); err == nil && len(all) == 1 {
		panic("the connection failed, but there is no error")
	}
}

func names(db *sql.DB) (all []string, err error) {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err = rows.Scan(&name); err != nil {
			fmt.Println(err)
			err = nil
		}
		all = append(all, name)
	}
	return
}

// noRows is a database whose connection fails after the first row.
type noRows struct{ read bool }

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	if r.read {
		return errors.New("the connection failed")
	}
	r.read, row[0] = true, "a"
	return nil
}
`},
	// The row with the name is after the failure.
	{name: "failedsearch", rule: report.RuleIterationError, shows: "panic", code: `
func demo() {
	sql.Register("failedsearch", &noRows{})
	db, err := sql.Open("failedsearch", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	if found, err := has(db, "b"); err == nil && !found {
		panic("the connection failed, but the answer is that there is no such name")
	}
}

func has(db *sql.DB, wanted string) (bool, error) {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return false, err
		}
		if name == wanted {
			return true, nil
		}
	}
	return false, nil
}

// noRows is a database whose connection fails after the first row.
type noRows struct{ read bool }

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	if r.read {
		return errors.New("the connection failed")
	}
	r.read, row[0] = true, "a"
	return nil
}
`},
	// The function always gives the same result.
	{name: "failedsameresult", rule: report.RuleIterationError, code: `
func demo() {
	sql.Register("failedsameresult", &noRows{})
	db, err := sql.Open("failedsameresult", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	fmt.Println(find(db, "b"))
}

func find(db *sql.DB, wanted string) (int, error) {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return 0, err
		}
		if name == wanted {
			return 1, nil
		}
	}
	return 1, nil
}

// noRows is a database whose connection fails after the first row.
type noRows struct{ read bool }

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	if r.read {
		return errors.New("the connection failed")
	}
	r.read, row[0] = true, "a"
	return nil
}
`},
	// Other code gets the address of the error variable, and assigns it.
	{name: "failedsetcall", rule: report.RuleIterationError, code: `
func demo() {
	sql.Register("failedsetcall", &noRows{})
	db, err := sql.Open("failedsetcall", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	if all, err := names(db); err == nil {
		panic(fmt.Sprint("no error, and a part of the names: ", all))
	}
}

var errBad = errors.New("bad")

func setErr(p *error) { *p = errBad }

func names(db *sql.DB) ([]string, error) {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var all []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		all = append(all, name)
	}
	setErr(&err)
	return all, err
}

// noRows is a database whose connection fails after the first row.
type noRows struct{ read bool }

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	if r.read {
		return errors.New("the connection failed")
	}
	r.read, row[0] = true, "a"
	return nil
}
`},
	{name: "failedsetstruct", rule: report.RuleIterationError, code: `
func demo() {
	sql.Register("failedsetstruct", &noRows{})
	db, err := sql.Open("failedsetstruct", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	if all, err := names(db); err == nil {
		panic(fmt.Sprint("no error, and a part of the names: ", all))
	}
}

var errBad = errors.New("bad")

type keeper struct{ err *error }

func (k keeper) set() { *k.err = errBad }

func names(db *sql.DB) ([]string, error) {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var all []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		all = append(all, name)
	}
	k := keeper{&err}
	k.set()
	return all, err
}

// noRows is a database whose connection fails after the first row.
type noRows struct{ read bool }

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	if r.read {
		return errors.New("the connection failed")
	}
	r.read, row[0] = true, "a"
	return nil
}
`},
	{name: "failedsetfield", rule: report.RuleIterationError, code: `
func demo() {
	sql.Register("failedsetfield", &noRows{})
	db, err := sql.Open("failedsetfield", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	if all, err := names(db); err == nil {
		panic(fmt.Sprint("no error, and a part of the names: ", all))
	}
}

var errBad = errors.New("bad")

type keeper struct{ err *error }

func (k keeper) set() { *k.err = errBad }

func names(db *sql.DB) ([]string, error) {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var all []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		all = append(all, name)
	}
	k := new(keeper)
	k.err = &err
	k.set()
	return all, err
}

// noRows is a database whose connection fails after the first row.
type noRows struct{ read bool }

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	if r.read {
		return errors.New("the connection failed")
	}
	r.read, row[0] = true, "a"
	return nil
}
`},
	{name: "failedsetinterface", rule: report.RuleIterationError, code: `
func demo() {
	sql.Register("failedsetinterface", &noRows{})
	db, err := sql.Open("failedsetinterface", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	if all, err := names(db); err == nil {
		panic(fmt.Sprint("no error, and a part of the names: ", all))
	}
}

var errBad = errors.New("bad")

func names(db *sql.DB) ([]string, error) {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var all []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		all = append(all, name)
	}
	errors.As(errBad, &err)
	return all, err
}

// noRows is a database whose connection fails after the first row.
type noRows struct{ read bool }

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	if r.read {
		return errors.New("the connection failed")
	}
	r.read, row[0] = true, "a"
	return nil
}
`},
	{name: "failedsetgoroutine", rule: report.RuleIterationError, code: `
func demo() {
	sql.Register("failedsetgoroutine", &noRows{})
	db, err := sql.Open("failedsetgoroutine", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	if all, err := names(db); err == nil {
		panic(fmt.Sprint("no error, and a part of the names: ", all))
	}
}

var errBad = errors.New("bad")

func setErr(p *error) { *p = errBad }

func names(db *sql.DB) ([]string, error) {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var all []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		all = append(all, name)
	}
	done := make(chan bool)
	go func(p *error) {
		setErr(p)
		close(done)
	}(&err)
	<-done
	return all, err
}

// noRows is a database whose connection fails after the first row.
type noRows struct{ read bool }

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	if r.read {
		return errors.New("the connection failed")
	}
	r.read, row[0] = true, "a"
	return nil
}
`},
	// A deferred call assigns the named error.
	{name: "failedsetdeferred", rule: report.RuleIterationError, code: `
func demo() {
	sql.Register("failedsetdeferred", &noRows{})
	db, err := sql.Open("failedsetdeferred", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	if all, err := names(db); err == nil {
		panic(fmt.Sprint("no error, and a part of the names: ", all))
	}
}

var errBad = errors.New("bad")

func setErr(p *error) { *p = errBad }

func names(db *sql.DB) (all []string, err error) {
	defer setErr(&err)
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		all = append(all, name)
	}
	return all, nil
}

// noRows is a database whose connection fails after the first row.
type noRows struct{ read bool }

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	if r.read {
		return errors.New("the connection failed")
	}
	r.read, row[0] = true, "a"
	return nil
}
`},
	{name: "failedsetmethod", rule: report.RuleIterationError, code: `
func demo() {
	sql.Register("failedsetmethod", &noRows{})
	db, err := sql.Open("failedsetmethod", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	if all, err := names(db); err == nil {
		panic(fmt.Sprint("no error, and a part of the names: ", all))
	}
}

var errBad = errors.New("bad")

type keeper struct{ err *error }

func (k keeper) set() { *k.err = errBad }

func names(db *sql.DB) (all []string, err error) {
	defer keeper{&err}.set()
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		all = append(all, name)
	}
	return all, nil
}

// noRows is a database whose connection fails after the first row.
type noRows struct{ read bool }

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	if r.read {
		return errors.New("the connection failed")
	}
	r.read, row[0] = true, "a"
	return nil
}
`},
	{name: "failedsetkept", rule: report.RuleIterationError, code: `
func demo() {
	sql.Register("failedsetkept", &noRows{})
	db, err := sql.Open("failedsetkept", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	if all, err := names(db); err == nil {
		panic(fmt.Sprint("no error, and a part of the names: ", all))
	}
}

var errBad = errors.New("bad")

type keeper struct{ err *error }

func (k keeper) set() { *k.err = errBad }

func names(db *sql.DB) (all []string, err error) {
	k := &keeper{}
	k.err = &err
	defer k.set()
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		all = append(all, name)
	}
	return all, nil
}

// noRows is a database whose connection fails after the first row.
type noRows struct{ read bool }

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	if r.read {
		return errors.New("the connection failed")
	}
	r.read, row[0] = true, "a"
	return nil
}
`},
	// A deferred function removes the values, so the caller does not get a part.
	{name: "failedcleared", rule: report.RuleIterationError, code: `
func demo() {
	sql.Register("failedcleared", &noRows{})
	db, err := sql.Open("failedcleared", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	if all, _ := names(db); all != nil {
		panic(fmt.Sprint("a part of the names: ", all))
	}
}

func names(db *sql.DB) (all []string, err error) {
	defer func() { all = nil }()
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		all = append(all, name)
	}
	return all, nil
}

// noRows is a database whose connection fails after the first row.
type noRows struct{ read bool }

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	if r.read {
		return errors.New("the connection failed")
	}
	r.read, row[0] = true, "a"
	return nil
}
`},
	{name: "failedsamesum", rule: report.RuleIterationError, code: `
func demo() {
	sql.Register("failedsamesum", &noRows{})
	db, err := sql.Open("failedsamesum", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	fmt.Println(find(db, "b"))
}

func find(db *sql.DB, wanted string) (int, error) {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return 0, err
		}
		if name == wanted {
			return len(wanted) + 1, nil
		}
	}
	return len(wanted) + 1, nil
}

// noRows is a database whose connection fails after the first row.
type noRows struct{ read bool }

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	if r.read {
		return errors.New("the connection failed")
	}
	r.read, row[0] = true, "a"
	return nil
}
`},
	{name: "failedsameside", rule: report.RuleIterationError, code: `
func demo() {
	sql.Register("failedsameside", &noRows{})
	db, err := sql.Open("failedsameside", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	fmt.Println(find(db, "b"))
}

func find(db *sql.DB, wanted string) (int, error) {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return 0, err
		}
		n += len(name)
	}
	if n > 0 {
		fmt.Println("some")
		return len(wanted) + 1, nil
	}
	return len(wanted) + 1, nil
}

// noRows is a database whose connection fails after the first row.
type noRows struct{ read bool }

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	if r.read {
		return errors.New("the connection failed")
	}
	r.read, row[0] = true, "a"
	return nil
}
`},
	{name: "failedearlyresult", rule: report.RuleIterationError, code: `
func demo() {
	sql.Register("failedearlyresult", &noRows{})
	db, err := sql.Open("failedearlyresult", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	fmt.Println(find(db, "b"))
}

func find(db *sql.DB, wanted string) (int, error) {
	if wanted == "" {
		return 0, nil
	}
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return 0, err
		}
		n += len(name)
	}
	if n > 0 {
		fmt.Println("some")
		return 1, nil
	}
	return 1, nil
}

// noRows is a database whose connection fails after the first row.
type noRows struct{ read bool }

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	if r.read {
		return errors.New("the connection failed")
	}
	r.read, row[0] = true, "a"
	return nil
}
`},
	// The function gives a value of the loop only together with an error.
	{name: "failederrorresult", rule: report.RuleIterationError, code: `
func demo() {
	sql.Register("failederrorresult", &noRows{})
	db, err := sql.Open("failederrorresult", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	fmt.Println(find(db, "b"))
}

func find(db *sql.DB, wanted string) (int, error) {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return len(name), err
		}
	}
	return 1, nil
}

// noRows is a database whose connection fails after the first row.
type noRows struct{ read bool }

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	if r.read {
		return errors.New("the connection failed")
	}
	r.read, row[0] = true, "a"
	return nil
}
`},
	// The function changes the database with a part of the rows.
	{name: "failedwork", rule: report.RuleIterationError, shows: "panic", code: `
func demo() {
	sql.Register("failedwork", &noRows{})
	db, err := sql.Open("failedwork", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	if err := remove(db); err == nil {
		panic("the connection failed, but there is no error")
	}
}

func remove(db *sql.DB) error {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		names = append(names, name)
	}
	for _, name := range names {
		if err := os.Remove(filepath.Join(os.TempDir(), "failedwork", name)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// noRows is a database whose connection fails after the first row.
type noRows struct{ read bool }

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	if r.read {
		return errors.New("the connection failed")
	}
	r.read, row[0] = true, "a"
	return nil
}
`},
	// The function continues after an error of a later step, and reports it at the end.
	{name: "failedrowskept", rule: report.RuleIterationError, shows: "panic", code: `
func demo() {
	sql.Register("failedrowskept", &noRows{})
	db, err := sql.Open("failedrowskept", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	if all, err := names(db, "first"); err == nil && len(all) == 1 {
		panic("the connection failed, but there is no error")
	}
}

func names(db *sql.DB, mode string) (all []string, err error) {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		all = append(all, name)
	}
	var last error
	for range all {
		if _, err := os.Stat("."); err != nil {
			last = err
		}
	}
	if last != nil {
		return nil, fmt.Errorf("possibly not all the names: %w", last)
	}
	return all, nil
}

// noRows is a database whose connection fails after the first row.
type noRows struct{ read bool }

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	if r.read {
		return errors.New("the connection failed")
	}
	r.read, row[0] = true, "a"
	return nil
}
`},
	// The function gets to the last statement only if the call failed.
	{name: "failedrowskeptsure", code: `
func demo() {
	sql.Register("failedrowskeptsure", &noRows{})
	db, err := sql.Open("failedrowskeptsure", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	if all, err := names(db, "first"); err == nil && len(all) == 1 {
		panic("the connection failed, but there is no error")
	}
}

func names(db *sql.DB, mode string) (all []string, err error) {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		all = append(all, name)
	}
	var last error
	if _, err := os.Stat("missing"); err != nil {
		last = err
	} else if mode == "first" {
		return nil, errors.New("the file exists")
	}
	if last != nil {
		return nil, last
	}
	return all, nil
}

// noRows is a database whose connection fails after the first row.
type noRows struct{ read bool }

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	if r.read {
		return errors.New("the connection failed")
	}
	r.read, row[0] = true, "a"
	return nil
}
`},
	{name: "failedrowskeptbefore", code: `
func demo() {
	sql.Register("failedrowskeptbefore", &noRows{})
	db, err := sql.Open("failedrowskeptbefore", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	if all, err := names(db, "first"); err == nil && len(all) == 1 {
		panic("the connection failed, but there is no error")
	}
}

func names(db *sql.DB, mode string) (all []string, err error) {
	var last error
	if _, err := os.Stat("missing"); err != nil {
		last = err
	} else if mode == "first" {
		return nil, errors.New("the file exists")
	}
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		all = append(all, name)
	}
	if last != nil {
		return nil, last
	}
	return all, nil
}

// noRows is a database whose connection fails after the first row.
type noRows struct{ read bool }

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	if r.read {
		return errors.New("the connection failed")
	}
	r.read, row[0] = true, "a"
	return nil
}
`},
	{name: "failedrowskeptafter", code: `
func demo() {
	sql.Register("failedrowskeptafter", &noRows{})
	db, err := sql.Open("failedrowskeptafter", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	if all, err := names(db, "first"); err == nil && len(all) == 1 {
		panic("the connection failed, but there is no error")
	}
}

func names(db *sql.DB, mode string) (all []string, err error) {
	var last error
	_, err = os.Stat("missing")
	if err == nil {
		return nil, errors.New("the file exists")
	}
	for range 2 {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		all = append(all, name)
	}
		if last != nil {
			return nil, last
		}
		if mode == "all" {
			return all, nil
		}
		last = errors.New("possibly not all the names")
	}
	return nil, last
}

// noRows is a database whose connection fails after the first row.
type noRows struct{ read bool }

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	if r.read {
		return errors.New("the connection failed")
	}
	r.read, row[0] = true, "a"
	return nil
}
`},
	// A deferred function gives the error.
	{name: "failedrowsdeferred", rule: report.RuleIterationError, code: `
func demo() {
	sql.Register("failedrowsdeferred", &noRows{})
	db, err := sql.Open("failedrowsdeferred", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	if all, err := names(db, "first"); err == nil && len(all) == 1 {
		panic("the connection failed, but there is no error")
	}
}

func names(db *sql.DB, mode string) (all []string, err error) {
	defer func() {
		if err == nil && len(all) < 2 {
			err = errors.New("possibly not all the names")
		}
	}()
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		all = append(all, name)
	}
	return all, nil
}

// noRows is a database whose connection fails after the first row.
type noRows struct{ read bool }

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	if r.read {
		return errors.New("the connection failed")
	}
	r.read, row[0] = true, "a"
	return nil
}
`},
	{name: "failedrowspointer", rule: report.RuleIterationError, code: `
func demo() {
	sql.Register("failedrowspointer", &noRows{})
	db, err := sql.Open("failedrowspointer", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	if all, err := names(db, "first"); err == nil && len(all) == 1 {
		panic("the connection failed, but there is no error")
	}
}

func complete(all *[]string, err *error) {
	if *err == nil && len(*all) < 2 {
		*err = errors.New("possibly not all the names")
	}
}

func names(db *sql.DB, mode string) (all []string, err error) {
	defer complete(&all, &err)
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		all = append(all, name)
	}
	return all, nil
}

// noRows is a database whose connection fails after the first row.
type noRows struct{ read bool }

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	if r.read {
		return errors.New("the connection failed")
	}
	r.read, row[0] = true, "a"
	return nil
}
`},
	{name: "failedrowsmode", code: `
func demo() {
	sql.Register("failedrowsmode", &noRows{})
	db, err := sql.Open("failedrowsmode", "")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	fmt.Println(names(db, "first"))
}

func names(db *sql.DB, mode string) (all []string, err error) {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		all = append(all, name)
	}
	if mode == "all" {
		return all, nil
	}
	return all, errors.New("possibly not all the names")
}

// noRows is a database whose connection fails after the first row.
type noRows struct{ read bool }

func (*noRows) Open(string) (driver.Conn, error)                { return &noRows{}, nil }
func (*noRows) Prepare(string) (driver.Stmt, error)             { return &noRows{}, nil }
func (*noRows) Begin() (driver.Tx, error)                       { return nil, errors.New("no transaction") }
func (*noRows) Close() error                                    { return nil }
func (*noRows) NumInput() int                                   { return 0 }
func (*noRows) Exec([]driver.Value) (driver.Result, error)      { return nil, errors.New("no change") }
func (*noRows) Query([]driver.Value) (driver.Rows, error)       { return &noRows{}, nil }
func (*noRows) Columns() []string                               { return []string{"name"} }
func (r *noRows) Next(row []driver.Value) error {
	if r.read {
		return errors.New("the connection failed")
	}
	r.read, row[0] = true, "a"
	return nil
}
`},
	{name: "nilresult", rule: report.RuleNilResultUse, shows: "panic", unproven: true, code: `
type config struct{ text string }

func demo() { show("missing") }

func load(name string) (*config, error) {
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &config{string(data)}, nil
}

func find(name string) (*config, error) { return load("./" + name) }

func show(name string) {
	c, err := find(name)
	if err != nil {
		return
	}
	fmt.Println(c.text)
}
`},
	// The caller knows that the list has the name.
	{name: "nilresultknown", rule: report.RuleNilResultUse, code: `
type config struct{ name, text string }

var configs = []*config{{"first", "text"}}

func demo() { show() }

func find(name string) (*config, error) {
	if _, err := os.Getwd(); err != nil {
		return nil, err
	}
	for _, c := range configs {
		if c.name == name {
			return c, nil
		}
	}
	return nil, nil
}

func show() {
	c, err := find("first")
	if err != nil {
		return
	}
	fmt.Println(c.text)
}
`},
	// A deferred function changes a result.
	{name: "nilresulterror", rule: "", code: `
type config struct{ text string }

func demo() { show("missing") }

func load(name string) (c *config, err error) {
	defer func() {
		if c == nil && err == nil {
			err = errors.New("missing")
		}
	}()
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &config{string(data)}, nil
}

func show(name string) {
	c, err := load(name)
	if err != nil {
		return
	}
	fmt.Println(c.text)
}
`},
	{name: "nilresultdeferpanic", rule: report.RuleNilResultUse, shows: "panic", unproven: true, code: `
type config struct{ text string }

func demo() { show("missing") }

func load(name string) (c *config, err error) {
	defer func() {
		if recover() != nil {
			err = nil
		}
	}()
	defer func() { err = errors.New("missing") }()
	defer panic("no name")
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &config{string(data)}, nil
}

func show(name string) {
	c, err := load(name)
	if err != nil {
		return
	}
	fmt.Println(c.text)
}
`},
	{name: "nilresultdeferdelete", rule: report.RuleNilResultUse, shows: "panic", unproven: true, code: `
type config struct{ text string }

func demo() { show("missing") }

func load(name string) (c *config, err error) {
	defer func() {
		if recover() != nil {
			err = nil
		}
	}()
	defer func() { err = errors.New("missing") }()
	defer delete(map[any]bool{}, any(func() {}))
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &config{string(data)}, nil
}

func show(name string) {
	c, err := load(name)
	if err != nil {
		return
	}
	fmt.Println(c.text)
}
`},
	{name: "nilresultpanic", rule: report.RuleNilResultUse, shows: "panic", unproven: true, code: `
type config struct{ text string }

func demo() { show("missing") }

func maybePanic(name string) {
	if name == "missing" {
		panic("no name")
	}
}

func load(name string) (c *config, err error) {
	defer func() { recover() }()
	defer func() {
		maybePanic(name)
		err = errors.New("missing")
	}()
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &config{string(data)}, nil
}

func show(name string) {
	c, err := load(name)
	if err != nil {
		return
	}
	fmt.Println(c.text)
}
`},
	{name: "nilresultinnerpanic", rule: report.RuleNilResultUse, shows: "panic", unproven: true, code: `
type config struct{ text string }

func demo() { show("missing") }

func maybePanic(name string) {
	if name == "missing" {
		panic("no name")
	}
}

func load(name string) (c *config, err error) {
	defer func() {
		defer func() { recover() }()
		maybePanic(name)
		err = errors.New("missing")
	}()
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &config{string(data)}, nil
}

func show(name string) {
	c, err := load(name)
	if err != nil {
		return
	}
	fmt.Println(c.text)
}
`},
	{name: "nilresultdeepreset", rule: report.RuleNilResultUse, shows: "panic", unproven: true, code: `
type config struct{ text string }

func demo() { show("missing") }

func maybePanic(name string) {
	if name == "missing" {
		panic("no name")
	}
}

func load(name string) (c *config, err error) {
	defer func() {
		err = errors.New("default")
		func() { func() { func() { func() { err = nil }() }() }() }()
	}()
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &config{string(data)}, nil
}

func show(name string) {
	c, err := load(name)
	if err != nil {
		return
	}
	fmt.Println(c.text)
}
`},
	{name: "nilresultpanicset", rule: "", code: `
type config struct{ text string }

func demo() { show("missing") }

func maybePanic(name string) {
	if name == "missing" {
		panic("no name")
	}
}

func load(name string) (c *config, err error) {
	defer func() { recover() }()
	defer func() { err = errors.New("missing") }()
	defer func() { maybePanic(name) }()
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &config{string(data)}, nil
}

func show(name string) {
	c, err := load(name)
	if err != nil {
		return
	}
	fmt.Println(c.text)
}
`},
	{name: "nilresultpanichandled", rule: "", code: `
type config struct{ text string }

func demo() { show("missing") }

func maybePanic(name string) {
	if name == "missing" {
		panic("no name")
	}
}

func load(name string) (c *config, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	defer func() {
		maybePanic(name)
		err = errors.New("missing")
	}()
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &config{string(data)}, nil
}

func show(name string) {
	c, err := load(name)
	if err != nil {
		return
	}
	fmt.Println(c.text)
}
`},
	{name: "nilresultvalue", rule: "", code: `
type config struct{ text string }

func demo() { show("missing") }

func load(name string) (c *config, err error) {
	defer func() {
		if c == nil && err == nil {
			c = &config{"default"}
		}
	}()
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &config{string(data)}, nil
}

func show(name string) {
	c, err := load(name)
	if err != nil {
		return
	}
	fmt.Println(c.text)
}
`},
	{name: "nilresultaddress", rule: "", code: `
type config struct{ text string }

func demo() { show("missing") }

func complete(err *error) {
	if *err == nil {
		*err = errors.New("missing")
	}
}

func load(name string) (c *config, err error) {
	defer complete(&err)
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &config{string(data)}, nil
}

func show(name string) {
	c, err := load(name)
	if err != nil {
		return
	}
	fmt.Println(c.text)
}
`},
	{name: "nilresultalias", rule: "", code: `
type config struct{ text string }

func demo() { show("missing") }

func load(name string) (c *config, err error) {
	p := &err
	defer func() {
		if *p == nil {
			*p = errors.New("missing")
		}
	}()
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &config{string(data)}, nil
}

func show(name string) {
	c, err := load(name)
	if err != nil {
		return
	}
	fmt.Println(c.text)
}
`},
	{name: "nilresultfield", rule: report.RuleNilResultUse, code: `
type config struct{ text string }

func demo() { show("missing") }

type holder struct{ c *config }

func ensure(h holder) {
	if h.c == nil {
		os.Exit(0)
	}
}

func load(name string) (*config, error) {
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &config{string(data)}, nil
}

func show(name string) {
	c, err := load(name)
	if err != nil {
		return
	}
	ensure(holder{c})
	fmt.Println(c.text)
}
`},
	{name: "nilresultclosure", rule: report.RuleNilResultUse, code: `
type config struct{ text string }

func demo() { show("missing") }

func load(name string) (*config, error) {
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &config{string(data)}, nil
}

func show(name string) {
	c, err := load(name)
	if err != nil {
		return
	}
	ensure := func() {
		if c == nil {
			os.Exit(0)
		}
	}
	ensure()
	fmt.Println(c.text)
}
`},
	{name: "nilresultmethod", rule: report.RuleNilResultUse, code: `
type config struct{ text string }

func demo() { show("missing") }

func (c *config) ensure() {
	if c == nil {
		os.Exit(0)
	}
}

func load(name string) (*config, error) {
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &config{string(data)}, nil
}

func show(name string) {
	c, err := load(name)
	if err != nil {
		return
	}
	ensure := c.ensure
	ensure()
	fmt.Println(c.text)
}
`},
	// The function that gets the value ends the program if there is no value.
	noFinding(pathCase{name: "nilresulthelper", rule: report.RuleNilResultUse, code: `
type config struct{ text string }

func demo() { show("missing") }

func load(name string) (*config, error) {
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &config{string(data)}, nil
}

func ensure(c *config) {
	if c == nil {
		os.Exit(0)
	}
}

func show(name string) {
	c, err := load(name)
	if err != nil {
		return
	}
	ensure(c)
	fmt.Println(c.text)
}
`}),
	// The caller knows that the value exists: it made the value, or it examined it before.
	{name: "nilresultwritten", rule: report.RuleNilResultUse, code: `
type config struct{ text string }

func load(name string) (*config, error) {
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &config{string(data)}, nil
}

func demo() { show(os.TempDir() + "/gotcha-nil-written") }

func show(name string) {
	if err := os.WriteFile(name, nil, 0o600); err != nil {
		return
	}
	defer os.Remove(name)
	c, err := load(name)
	if err != nil {
		return
	}
	fmt.Println(c.text)
}
`},
	{name: "nilresultexamined", rule: report.RuleNilResultUse, code: `
type config struct{ text string }

func load(name string) (*config, error) {
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &config{string(data)}, nil
}

func demo() { show("missing") }

func has(name string) bool {
	_, err := os.Stat(name)
	return err == nil
}

func show(name string) {
	if !has(name) {
		return
	}
	c, err := load(name)
	if err != nil {
		return
	}
	fmt.Println(c.text)
}
`},
	{name: "nilresulttwice", rule: report.RuleNilResultUse, code: `
type config struct{ text string }

func load(name string) (*config, error) {
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &config{string(data)}, nil
}

func demo() { show("missing") }

func show(name string) {
	first, err := load(name)
	if err != nil || first == nil {
		return
	}
	c, err := load(name)
	if err != nil {
		return
	}
	fmt.Println(c.text)
}
`},
	{name: "nilresultlisted", rule: report.RuleNilResultUse, code: `
type config struct{ text string }

func load(name string) (*config, error) {
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &config{string(data)}, nil
}

func demo() { show(".") }

func files(dir string) (names []string) {
	list, _ := os.ReadDir(dir)
	for _, entry := range list {
		if !entry.IsDir() {
			names = append(names, entry.Name())
		}
	}
	return names
}

func show(dir string) {
	for _, name := range files(dir) {
		c, err := load(name)
		if err != nil {
			return
		}
		fmt.Println(len(c.text))
	}
}
`},
	{name: "nilresultcaller", rule: report.RuleNilResultUse, code: `
type config struct{ text string }

func load(name string) (*config, error) {
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &config{string(data)}, nil
}

func demo() {
	name := os.TempDir() + "/gotcha-nil-caller"
	if err := os.WriteFile(name, nil, 0o600); err != nil {
		return
	}
	defer os.Remove(name)
	show(name)
}

func show(name string) {
	c, err := load(name)
	if err != nil {
		return
	}
	fmt.Println(c.text)
}
`},
	{name: "nilresultliteral", rule: report.RuleNilResultUse, code: `
type config struct{ text string }

func load(name string) (*config, error) {
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &config{string(data)}, nil
}

func demo() {
	name := os.TempDir() + "/gotcha-nil-literal"
	if err := os.WriteFile(name, nil, 0o600); err != nil {
		return
	}
	defer os.Remove(name)
	func() {
		c, err := load(name)
		if err != nil {
			return
		}
		fmt.Println(c.text)
	}()
}
`},
	{name: "nilresultfixed", rule: report.RuleNilResultUse, code: `
type config struct{ text string }

func load(name string) (*config, error) {
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &config{string(data)}, nil
}

var file = os.TempDir() + "/gotcha-nil-fixed"

func current() (*config, error) { return load(file) }

func prepare() error { return os.WriteFile(file, nil, 0o600) }

func demo() {
	if err := prepare(); err != nil {
		return
	}
	defer os.Remove(file)
	c, err := current()
	if err != nil {
		return
	}
	fmt.Println(c.text)
}
`},
	// The calls before tell nothing about the value.
	{name: "nilresultlogged", rule: report.RuleNilResultUse, shows: "panic", unproven: true, code: `
type config struct{ text string }

func load(name string) (*config, error) {
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &config{string(data)}, nil
}

func demo() { show("missing", "other") }

func show(name, other string) {
	fmt.Println("load", name)
	if _, err := os.Stat(other); err == nil {
		return
	}
	c, err := load(filepath.Join(".", name))
	if err != nil {
		return
	}
	fmt.Println(c.text)
}
`},
	{name: "nilresultmode", code: `
type config struct{ text string }

func demo() { show("missing", "none") }

func load(name string) (*config, error) {
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &config{string(data)}, nil
}

func show(name, mode string) {
	c, err := load(name)
	if err != nil {
		return
	}
	if mode == "all" {
		fmt.Println(c.text)
	}
}
`},
	// The package shows each client of the field, and the request of the helper.
	{name: "bodyfield", rule: report.RuleHTTPBodyLeak, shows: "file", code: `
type api struct {
	client *http.Client
	url    string
}

func newAPI(url string) *api {
	return &api{client: &http.Client{Transport: &http.Transport{MaxIdleConns: 1}}, url: url}
}

func demo() {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, r.Method) }))
	defer server.Close()
	defer http.DefaultClient.CloseIdleConnections()
	newAPI(server.URL).ask()
}

func (a *api) send(req *http.Request) (*http.Response, error) {
	req.Header.Set("Accept", "text/plain")
	return a.client.Do(req)
}

func (a *api) ask() error {
	req, err := http.NewRequest("GET", a.url, nil)
	if err != nil {
		return err
	}
	resp, err := a.send(req)
	if err != nil {
		return err
	}
	if resp.StatusCode == 200 {
		return nil
	}
	return resp.Body.Close()
}
`},
	// The time limit of the client closes the connection of an open body.
	{name: "bodyfieldlimit", rule: report.RuleHTTPBodyLeak, code: `
type api struct{ client *http.Client }

func (a *api) limit() {
	set := func() { a.client.Timeout = 50 * time.Millisecond }
	set()
}

func demo() {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, r.Method) }))
	defer server.Close()
	defer http.DefaultClient.CloseIdleConnections()
	a := &api{&http.Client{Transport: &http.Transport{}}}
	a.limit()
	a.ask(server.URL)
	time.Sleep(200 * time.Millisecond)
}

func (a *api) ask(url string) { _, _ = a.client.Get(url) }
`},
	{name: "bodydefaultlimit", rule: report.RuleHTTPBodyLeak, code: `
func demo() {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, r.Method) }))
	defer server.Close()
	defer http.DefaultClient.CloseIdleConnections()
	http.DefaultClient.Timeout = 50 * time.Millisecond
	defer func() { http.DefaultClient.Timeout = 0 }()
	ask(server.URL)
	time.Sleep(200 * time.Millisecond)
}

func ask(url string) { _, _ = http.Get(url) }
`},
	// The response does not come over the network.
	{name: "bodydefaulttransport", rule: report.RuleHTTPBodyLeak, code: `
type memory struct{}

func (memory) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{}")), Request: req}, nil
}

// The other cases of the program need the usual transport, so init does not do this.
func demo() {
	http.DefaultTransport = memory{}
	ask("http://localhost/")
}

func ask(url string) { _, _ = http.Get(url) }
`},
	{name: "bodymemory", rule: report.RuleHTTPBodyLeak, code: `
type memory struct{}

func (memory) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{}")), Request: req}, nil
}

type api struct{ client *http.Client }

func demo() {
	a := &api{&http.Client{}}
	for _, b := range []*api{a} {
		b.client.Transport = memory{}
	}
	a.ask("http://localhost/")
}

func (a *api) ask(url string) { _, _ = a.client.Get(url) }
`},
}

// pathImports lists the standard library packages available to pathCase code.
var pathImports = []struct {
	name, pkg, ref string
}{
	{"bufio", "bufio", "_ bufio.Writer"},
	{"gzip", "compress/gzip", "_ gzip.Reader"},
	{"bytes", "bytes", "_ bytes.Buffer"},
	{"context", "context", "_ context.Context"},
	{"sql", "database/sql", "_ sql.DB"},
	{"smtp", "net/smtp", "_ smtp.Client"},
	{"driver", "database/sql/driver", "_ driver.Conn"},
	{"hex", "encoding/hex", "_ = hex.EncodeToString"},
	{"json", "encoding/json", "_ json.Decoder"},
	{"reflect", "reflect", "_ reflect.Value"},
	{"errors", "errors", "_ = errors.New"},
	{"fmt", "fmt", "_ = fmt.Sprint"},
	{"io", "io", "_ io.Reader"},
	{"fs", "io/fs", "_ fs.FS"},
	{"log", "log", "_ log.Logger"},
	{"math", "math", "_ = math.Pi"},
	{"multipart", "mime/multipart", "_ multipart.Writer"},
	{"net", "net", "_ net.Conn"},
	{"http", "net/http", "_ http.Client"},
	{"httptest", "net/http/httptest", "_ httptest.Server"},
	{"httputil", "net/http/httputil", "_ = httputil.DumpResponse"},
	{"url", "net/url", "_ url.URL"},
	{"os", "os", "_ = os.Open"},
	{"filepath", "path/filepath", "_ = filepath.Join"},
	{"runtime", "runtime", "_ = runtime.GC"},
	{"debug", "runtime/debug", "_ = debug.Stack"},
	{"slices", "slices", "_ = slices.Sort[[]int]"},
	{"sort", "sort", "_ = sort.Ints"},
	{"strconv", "strconv", "_ = strconv.Itoa"},
	{"strings", "strings", "_ strings.Builder"},
	{"sync", "sync", "_ sync.Mutex"},
	{"atomic", "sync/atomic", "_ atomic.Int32"},
	{"testing", "testing", "_ testing.T"},
	{"time", "time", "_ time.Time"},
	{"unsafe", "unsafe", "_ unsafe.Pointer"},
}

func isIdentByte(b byte) bool {
	return b == '_' || b >= '0' && b <= '9' || b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z'
}

// usesImport reports whether code references the package identifier name as a selector.
func usesImport(code, name string) bool {
	needle := name + "."
	for off := 0; off < len(code); {
		i := strings.Index(code[off:], needle)
		if i < 0 {
			return false
		}
		pos := off + i
		if pos == 0 || !isIdentByte(code[pos-1]) {
			return true
		}
		off = pos + len(needle)
	}
	return false
}

// pathMain runs one case, or a batch of cases with --batch, and prints what occurs.
const pathMain = `package main

import (
	"fmt"
	"os"
	"runtime"
	"time"
%s)

var cases = map[string]func(){
%s}

func files() int {
	list, _ := os.ReadDir("/proc/self/fd")
	return len(list)
}

func waitSettled(openFiles, goroutines int) (int, int) {
	f, g := files(), runtime.NumGoroutine()
	if f <= openFiles && g <= goroutines {
		return f, g
	}
	deadline := time.Now().Add(200 * time.Millisecond)
	for (f > openFiles || g > goroutines) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
		f, g = files(), runtime.NumGoroutine()
	}
	return f, g
}

func runSingle(name string) {
	openFiles, goroutines := files(), runtime.NumGoroutine()
	done := make(chan any, 1)
	go func() {
		defer func() { done <- recover() }()
		cases[name]()
	}()
	select {
	case p := <-done:
		if p != nil {
			fmt.Println("SHOWS panic")
			return
		}
	case <-time.After(2 * time.Second):
		fmt.Println("SHOWS deadlock")
		return
	}
	f, g := waitSettled(openFiles, goroutines)
	if f > openFiles {
		fmt.Println("SHOWS file")
	}
	if g > goroutines {
		fmt.Println("SHOWS goroutine")
	}
}

func runBatch(names []string) {
	baseTmp := os.Getenv("TMPDIR")
	for _, name := range names {
		sub, err := os.MkdirTemp(baseTmp, "c-")
		if err != nil {
			os.Exit(1)
		}
		os.Setenv("TMPDIR", sub)
		openFiles, goroutines := files(), runtime.NumGoroutine()
		fmt.Printf("BEGIN %%s\n", name)
		done := make(chan any, 1)
		go func() {
			defer func() { done <- recover() }()
			cases[name]()
		}()
		select {
		case p := <-done:
			if p != nil {
				os.RemoveAll(sub)
				os.Exit(1)
			}
		case <-time.After(2 * time.Second):
			os.RemoveAll(sub)
			os.Exit(1)
		}
		f, g := waitSettled(openFiles, goroutines)
		os.RemoveAll(sub)
		if f > openFiles || g > goroutines {
			os.Exit(1)
		}
		fmt.Printf("END %%s\n", name)
	}
}

func main() {
	// The network poller of the runtime keeps files. Open them before the first count.
	r, w, _ := os.Pipe()
	r.Close()
	w.Close()
	if len(os.Args) >= 2 && os.Args[1] == "--batch" {
		runBatch(os.Args[2:])
		return
	}
	runSingle(os.Args[1])
}
`

type pathRunResult struct {
	shows  string
	output string
}

// pathRuns has the programs of cases, and the findings of gotcha about them.
type pathRuns struct {
	ctx      context.Context
	binary   string
	findings map[string][]report.Finding // by the name of the case
	results  map[string]pathRunResult    // pre-executed results by case name
}

// canBatch reports whether tc has no expected defect and no process-global side
// effects, so it can safely share a worker process with other clean cases.
func canBatch(tc pathCase) bool {
	if tc.shows != "" {
		return false
	}
	for _, marker := range []string{
		"os.Exit", "testing.Main", "os.Setenv", "os.Unsetenv", "os.Chdir",
		"DefaultTransport", "DefaultClient", "DefaultServeMux", "http.Handle",
		"http.Get", "http.Post", "http.Head", "httptest.",
		"log.Set", "log.Fatal", "log.Panic", "runtime.Goexit", "SHOWS ",
	} {
		if strings.Contains(tc.code, marker) {
			return false
		}
	}
	return true
}

// newPathRuns builds and analyzes the programs of cases.
func newPathRuns(t *testing.T, cases []pathCase) *pathRuns {
	t.Helper()
	if testing.Short() {
		t.Skip("the test builds the standard library with the race detector")
	}
	if runtime.GOOS != "linux" {
		t.Skip("the test counts the open files with /proc")
	}
	files := map[string]string{"go.mod": "module example.com/demo\n\ngo 1.25\n"}
	var imports, table strings.Builder
	for _, tc := range cases {
		files[tc.name+"/case.go"] = tc.file()
		fmt.Fprintf(&imports, "\t%s %q\n", "demo_"+tc.name, "example.com/demo/"+tc.name)
		fmt.Fprintf(&table, "\t%q: demo_%s.Demo,\n", tc.name, tc.name)
	}
	files["run/main.go"] = fmt.Sprintf(pathMain, imports.String(), table.String())
	dir := clitest.WriteModule(t, files)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	t.Cleanup(cancel) // the parallel subtests run after this function
	r := &pathRuns{
		ctx:      ctx,
		binary:   filepath.Join(dir, "cases"),
		findings: make(map[string][]report.Finding),
		results:  make(map[string]pathRunResult, len(cases)),
	}
	buildCmd := exec.CommandContext(ctx, "go", "build", "-buildvcs=false", "-race", "-o", r.binary, "./run")
	buildCmd.Dir = dir
	if out, err := buildCmd.CombinedOutput(); err != nil {
		if strings.Contains(string(out), "-race ") {
			t.Skipf("the race detector does not run here: %s", out)
		}
		t.Fatalf("the cases do not build: %v\n%s", err, out)
	}

	// Execute the cases concurrently with gotcha analysis so idle deadlock/sleep
	// waits overlap with static analysis.
	var wg sync.WaitGroup
	wg.Go(func() { r.runAll(t.TempDir(), cases) })
	for _, f := range clitest.JSONReportIn(t, dir, "--enable=locks,races,leaks,nil-result-use,unsafe,protected-data,lock-order-inversion", "./...").Findings {
		name := filepath.Base(filepath.Dir(f.File))
		r.findings[name] = append(r.findings[name], f)
	}
	wg.Wait()
	return r
}

// runAll executes all cases, batching clean cases in worker processes and
// running cases with defects or global side effects in isolated processes.
func (r *pathRuns) runAll(tmpRoot string, cases []pathCase) {
	var batchable, deadlocks []string
	var isolated []pathCase
	for _, tc := range cases {
		switch {
		case canBatch(tc):
			batchable = append(batchable, tc.name)
		case tc.shows == "deadlock":
			deadlocks = append(deadlocks, tc.name)
		default:
			isolated = append(isolated, tc)
		}
	}

	var mu sync.Mutex
	record := func(name string, res pathRunResult) {
		mu.Lock()
		r.results[name] = res
		mu.Unlock()
	}

	var wg sync.WaitGroup
	procs := max(runtime.GOMAXPROCS(0), 1)

	// Run batchable cases in chunks across worker processes.
	if len(batchable) > 0 {
		chunkSize := max((len(batchable)+procs-1)/procs, 1)
		chunkSize = min(chunkSize, 64)
		sem := make(chan struct{}, procs)
		for i := 0; i < len(batchable); i += chunkSize {
			chunk := batchable[i:min(i+chunkSize, len(batchable))]
			wg.Go(func() {
				sem <- struct{}{}
				defer func() { <-sem }()
				r.runBatchChunk(tmpRoot, chunk, record)
			})
		}
	}

	// Deadlock cases spend ~2s idle waiting on a timeout, so higher concurrency overlaps them.
	if len(deadlocks) > 0 {
		sem := make(chan struct{}, max(procs*2, 8))
		for _, name := range deadlocks {
			wg.Go(func() {
				sem <- struct{}{}
				defer func() { <-sem }()
				record(name, r.runAgain(tmpRoot, name, "deadlock"))
			})
		}
	}

	// Keep active CPU-bound isolated cases (especially race tests) bounded to GOMAXPROCS
	// so concurrent goroutines inside a case still overlap reliably under load.
	if len(isolated) > 0 {
		sem := make(chan struct{}, procs)
		for _, tc := range isolated {
			wg.Go(func() {
				sem <- struct{}{}
				defer func() { <-sem }()
				record(tc.name, r.runAgain(tmpRoot, tc.name, tc.shows))
			})
		}
	}

	wg.Wait()
}

// runBatchChunk executes chunk in one worker process. Any case that does not
// complete cleanly falls back to isolated execution so diagnostics stay exact.
func (r *pathRuns) runBatchChunk(tmpRoot string, chunk []string, record func(string, pathRunResult)) {
	for len(chunk) > 0 {
		batchTmp, err := os.MkdirTemp(tmpRoot, "batch-")
		if err != nil {
			for _, name := range chunk {
				record(name, r.runAgain(tmpRoot, name, ""))
			}
			return
		}
		args := make([]string, 0, len(chunk)+1)
		args = append(args, "--batch")
		args = append(args, chunk...)
		cmd := exec.CommandContext(r.ctx, r.binary, args...)
		cmd.Env = append(os.Environ(), "TMPDIR="+batchTmp, "GORACE=atexit_sleep_ms=0 halt_on_error=1")
		out, _ := cmd.CombinedOutput()
		os.RemoveAll(batchTmp)

		text := string(out)
		passed := 0
		for _, name := range chunk {
			begin := "BEGIN " + name + "\n"
			end := "END " + name + "\n"
			i := strings.Index(text, begin)
			if i < 0 {
				break
			}
			after := text[i+len(begin):]
			j := strings.Index(after, end)
			if j < 0 {
				break
			}
			segment := after[:j]
			if strings.Contains(segment, "SHOWS ") || strings.Contains(segment, "DATA RACE") ||
				strings.Contains(segment, "panic: ") || strings.Contains(segment, "fatal error: ") {
				break
			}
			record(name, pathRunResult{})
			passed++
			text = after[j+len(end):]
		}
		if passed == len(chunk) {
			return
		}
		// Run the offending case in isolation, then retry the rest of the chunk.
		bad := chunk[passed]
		record(bad, r.runAgain(tmpRoot, bad, ""))
		chunk = chunk[passed+1:]
	}
}

// file returns the source file of the case, importing only the packages referenced by tc.code.
func (tc pathCase) file() string {
	var imports, refs strings.Builder
	for _, imp := range pathImports {
		if usesImport(tc.code, imp.name) {
			fmt.Fprintf(&imports, "\t%q\n", imp.pkg)
			fmt.Fprintf(&refs, "\t%s\n", imp.ref)
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "package demo_%s\n\n", tc.name)
	if imports.Len() > 0 {
		fmt.Fprintf(&b, "import (\n%s)\n\nvar (\n%s)\n\n", imports.String(), refs.String())
	}
	b.WriteString("func Demo() { demo() }\n")
	b.WriteString(tc.code)
	return b.String()
}

// runAgain runs one case until it shows want, at most three times, and returns the last result. On a busy computer, a defect can be
// absent from one run, and a goroutine can end after the time limit of the program. But a race or a panic in one run is always real.
func (r *pathRuns) runAgain(tmpRoot, name, want string) pathRunResult {
	var res pathRunResult
	for range 3 {
		res.shows, res.output = r.runSingle(tmpRoot, name)
		if res.shows == want || r.ctx.Err() != nil || want == "" && (res.shows == "race" || res.shows == "panic") {
			break
		}
	}
	return res
}

// runSingle runs one case in an isolated process and returns what occurs.
func (r *pathRuns) runSingle(tmpRoot, name string) (shows, output string) {
	tmpDir, err := os.MkdirTemp(tmpRoot, "case-")
	if err == nil {
		defer os.RemoveAll(tmpDir)
	}
	cmd := exec.CommandContext(r.ctx, r.binary, name)
	cmd.Env = append(os.Environ(), "TMPDIR="+tmpDir, "GORACE=atexit_sleep_ms=0") // the programs wait for their goroutines
	out, _ := cmd.CombinedOutput()
	switch output = string(out); {
	case strings.Contains(output, "DATA RACE"):
		shows = "race"
	case strings.Contains(output, "fatal error: "), strings.Contains(output, "panic: "):
		shows = "panic"
	default:
		if _, after, ok := strings.Cut(output, "SHOWS "); ok {
			shows, _, _ = strings.Cut(after, "\n")
		}
	}
	return shows, output
}

// shows returns what occurs for the case; see pathCase.shows.
func (r *pathRuns) shows(t *testing.T, name string) (shows, output string) {
	if res, ok := r.results[name]; ok {
		return res.shows, res.output
	}
	return r.runSingle(t.TempDir(), name)
}

// falseProofs reports the proven findings of a case in which nothing occurs.
func (r *pathRuns) falseProofs(t *testing.T, name string) {
	t.Helper()
	for _, f := range r.findings[name] {
		if f.Confidence == report.ConfidenceProven {
			t.Errorf("a false proof: %s:%d: %s [%s]", filepath.Base(f.File), f.Line, f.Message, f.Rule)
		}
	}
}

// TestPathsOccur compares the proofs about one run with real runs, as TestProofsOccur does for two runs. Each proven finding
// must be a defect that occurs. A case without a defect must have no proof.
func TestPathsOccur(t *testing.T) {
	t.Parallel()
	checkPaths(t, slices.Concat(pathCases, failureCases, successCases, dataCases, possibleCases, textCases(), enteredCases(), dependCases, tickerCases, cannotFailCases, failedLiteralCases()))
}

func checkPaths(t *testing.T, cases []pathCase) {
	t.Helper()
	runs := newPathRuns(t, cases)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			shows, out := runs.shows(t, tc.name)
			if shows != tc.shows {
				t.Fatalf("the case shows %q, want %q:\n%s", shows, tc.shows, out)
			}
			if shows == "" {
				runs.falseProofs(t, tc.name)
			}
			found := false
			for _, f := range runs.findings[tc.name] {
				proven := f.Confidence == report.ConfidenceProven
				if f.Rule == tc.rule && proven == tc.isProven() {
					found = true
					if !strings.Contains(f.Message, tc.says) {
						t.Errorf("the message does not say %q: %s", tc.says, f.Message)
					}
				}
				if tc.rule == "" {
					t.Errorf("a finding in correct code: %s:%d: %s [%s]", filepath.Base(f.File), f.Line, f.Message, f.Rule)
				}
			}
			if !found && tc.rule != "" {
				t.Errorf("no finding of %s with the right confidence: %+v", tc.rule, runs.findings[tc.name])
			}
		})
	}
}

// TestIgnoredRace checks the line of a race that has a likely pair of accesses, and then a proven one. An ignore comment counts
// only at the line of the finding.
func TestIgnoredRace(t *testing.T) {
	t.Parallel()
	const ignore = " //gotcha:ignore goroutine-race checked"
	dir := clitest.WriteModule(t, map[string]string{
		"go.mod": "module example.com/demo\n\ngo 1.25\n",
		"p.go": `package p

func AtLikely() int {
	x := 0
	for i := 0; i < 2; i++ {
		go func() { x = 1 }()
	}
	return x` + ignore + `
}

func AtProven() int {
	x := 0
	for i := 0; i < 2; i++ {
		go func() { x = 1 }()` + ignore + `
	}
	return x
}
`})
	findings := clitest.JSONReportIn(t, dir, "--enable=goroutine-race", "./...").Findings
	if len(findings) != 1 || findings[0].Line != 6 || findings[0].Confidence != report.ConfidenceProven {
		t.Errorf("got %+v, want only the proven race at line 6", findings)
	}
}

// TestPanicWithUnknownDefer checks that a panic has no proof if the code of a different package can stop it.
func TestPanicWithUnknownDefer(t *testing.T) {
	t.Parallel()
	dir := clitest.WriteModule(t, map[string]string{
		"go.mod":       "module example.com/demo\n\ngo 1.25\n",
		"safe/safe.go": "package safe\n\nfunc Catch() { recover() }\n",
		"main.go": `package main

import (
	"os"
	"path/filepath"

	"example.com/demo/safe"
)

func main() {
	defer safe.Catch()
	filepath.Walk(os.Args[1], func(path string, info os.FileInfo, err error) error {
		println(info.Size())
		return nil
	})
}
`,
	})
	findings := clitest.JSONReportIn(t, dir, "--enable=leaks", "./...").Findings
	if len(findings) != 1 || findings[0].Rule != report.RuleUncheckedWalkError || findings[0].Confidence == report.ConfidenceProven ||
		len(findings[0].Assumptions) != 1 || findings[0].Assumptions[0] != "No deferred function stops the panic." {
		t.Errorf("want one finding with an assumption about the panic, got %+v", findings)
	}
}
