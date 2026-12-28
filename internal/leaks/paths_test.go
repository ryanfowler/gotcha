package leaks_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestImpossiblePaths has paths that no run of the program takes.
func TestImpossiblePaths(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleResourceLeak, `package p

import (
	"errors"
	"io"
	"net"
	"os"
	"strings"
)

func isTar(path string) bool { return strings.HasSuffix(path, ".tar") }
func isZip(path string) bool { return strings.HasSuffix(path, ".zip") }

type exporter struct{ w io.Writer }

// The code creates the file only for the cases that return it.
func GoodSameQuestions(path string) (*exporter, error) {
	var file io.WriteCloser
	var err error
	if isTar(path) || isZip(path) {
		if file, err = os.Create(path); err != nil {
			return nil, err
		}
	}
	switch {
	case isTar(path):
		return &exporter{file}, nil
	case isZip(path):
		return &exporter{file}, nil
	}
	return &exporter{}, nil
}

func BadThirdCase(path string, other bool) (*exporter, error) {
	var file io.WriteCloser
	var err error
	if isTar(path) || isZip(path) || other {
		if file, err = os.Create(path); err != nil { // want "is not closed if the function returns"
			return nil, err
		}
	}
	switch {
	case isTar(path):
		return &exporter{file}, nil
	case isZip(path):
		return &exporter{file}, nil
	}
	return &exporter{}, nil
}

func BadOtherPath(a, b string) error {
	var file io.WriteCloser
	var err error
	if isTar(a) {
		if file, err = os.Create(a); err != nil { // want "is not closed if the function returns"
			return err
		}
	}
	if isTar(b) {
		return file.Close()
	}
	return nil
}

func GoodSameFlag(name string) error {
	var f *os.File
	if name != "" {
		var err error
		if f, err = os.Create(name); err != nil {
			return err
		}
	}
	println("work")
	if name != "" {
		return f.Close()
	}
	return nil
}

func next() string { return os.Getenv("X") }

// Each iteration has a new name.
func BadFlagOfIteration() error {
	var f *os.File
	for {
		name := next()
		if name == "" {
			return nil
		}
		var err error
		if f, err = os.Create(name); err != nil { // want "is not closed if the function returns"
			return err
		}
		if name == "last" {
			return f.Close()
		}
	}
}

// The variable holds the connection, so it is not nil.
func GoodNilCheck(udp bool, addr string, accept func() error) error {
	var dst net.Conn
	if !udp {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			return err
		}
		dst = c
	}
	if err := accept(); err != nil {
		if dst != nil {
			dst.Close()
		}
		return err
	}
	if dst != nil {
		return dst.Close()
	}
	return nil
}

func BadNilCheck(udp bool, addr string, accept func() error) error {
	var dst net.Conn
	if !udp {
		c, err := net.Dial("tcp", addr) // want "is not closed if the function returns"
		if err != nil {
			return err
		}
		dst = c
	}
	if err := accept(); err != nil {
		if dst == nil {
			return errors.New("no connection")
		}
		return err
	}
	if dst != nil {
		return dst.Close()
	}
	return nil
}

func GoodEither(addr string, a bool, kind string) error {
	b := kind == "b"
	either := a || b
	var dst net.Conn
	if !either {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			return err
		}
		dst = c
	}
	if b {
		return nil
	}
	if either {
		return nil
	}
	return dst.Close()
}

func BadEither(addr string, a, b bool) error {
	either := a && b
	var dst net.Conn
	if !either {
		c, err := net.Dial("tcp", addr) // want "is not closed if the function returns"
		if err != nil {
			return err
		}
		dst = c
	}
	if b {
		return nil
	}
	if either {
		return nil
	}
	return dst.Close()
}

type options struct {
	Name string
	log  struct{ name string }
}

func defaults(o options) options { return o }

// The function stores to o one time.
func GoodSameField(given options) error {
	o := defaults(given)
	var f *os.File
	var err error
	if o.log.name != "" {
		if f, err = os.Create(o.log.name); err != nil {
			return err
		}
	}
	if o.log.name != "" {
		return f.Close()
	}
	return nil
}

func BadOtherField(given options) error {
	o := defaults(given)
	var f *os.File
	var err error
	if o.log.name != "" {
		if f, err = os.Create(o.log.name); err != nil { // want "is not closed if the function returns"
			return err
		}
	}
	if o.Name != "" {
		return f.Close()
	}
	return nil
}

func BadChangedField(given options) error {
	o := defaults(given)
	var f *os.File
	var err error
	if o.Name != "" {
		if f, err = os.Create(o.Name); err != nil { // want "is not closed if the function returns"
			return err
		}
	}
	o.Name = given.log.name
	if o.Name != "" {
		return f.Close()
	}
	return nil
}

func reset(o *options) { o.Name = "" }

func BadGivenAddress(given options) error {
	o := defaults(given)
	var f *os.File
	var err error
	if o.Name != "" {
		if f, err = os.Create(o.Name); err != nil { // want "is not closed if the function returns"
			return err
		}
	}
	reset(&o)
	if o.Name != "" {
		return f.Close()
	}
	return nil
}

func GoodSetToNil(name string) error {
	f, err := os.Open(name)
	if err != nil {
		f = nil
	}
	if f != nil {
		println("read")
		f.Close()
	}
	return nil
}
`)
}

func TestMainMethod(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleResourceLeak, `package p

import "os"

// A command that another package registers.
func main() {
	if f, err := os.Open("x"); err == nil {
		println(f.Name())
	}
}

type worker struct{}

func (worker) main() {
	if f, err := os.Open("x"); err == nil { // want "is not closed if the function returns"
		println(f.Name())
	}
}
`)
}

// TestLoopStartsGoroutines has loops that start goroutines for a resource.
func TestLoopStartsGoroutines(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleResourceLeak, `package p

import (
	"net"
	"os"
)

func accept(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		c.Close()
	}
}

func GoodWorkers(n int, addrs []string) error {
	for _, addr := range addrs {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			return err
		}
		for i := 0; i < n; i++ {
			go accept(l)
		}
	}
	return nil
}

func GoodWorkerClosures(n int, addr string) error {
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	for i := 0; i < n; i++ {
		go func() { accept(l) }()
	}
	return nil
}

func BadBeforeWorkers(n int, addr string) error {
	l, err := net.Listen("tcp", addr) // want "is not closed if the function returns"
	if err != nil {
		return err
	}
	if n > 10 {
		return os.ErrInvalid
	}
	for i := 0; i < n; i++ {
		go accept(l)
	}
	return nil
}

func BadOneWorker(start bool, addr string) error {
	l, err := net.Listen("tcp", addr) // want "is not closed if the function returns"
	if err != nil {
		return err
	}
	if start {
		go accept(l)
	}
	return nil
}
`)
}

func TestNilResponse(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleHTTPBodyLeak, `package p

import "net/http"

func GoodRetry(c, other *http.Client, req *http.Request) (int, error) {
	resp, err := c.Do(req)
	if err != nil {
		resp, err = other.Do(req)
	}
	status := 0
	if resp != nil {
		defer resp.Body.Close()
		status = resp.StatusCode
	}
	if err != nil {
		return 0, err
	}
	return status, nil
}

func BadRetry(c, other *http.Client, req *http.Request) (int, error) {
	resp, err := c.Do(req) // want "is not closed before returning"
	if err != nil {
		resp, err = other.Do(req)
	}
	if resp == nil {
		return 0, err
	}
	return resp.StatusCode, nil
}
`)
}

// TestMergedErrors has errors that more than one call can set. The path tells
// which call set the error, and thus whether the resource is open.
func TestMergedErrors(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleResourceLeak, `package p

import (
	"errors"
	"net"
	"os"
)

func GoodCloseSetsError(path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if _, err = f.WriteString("text"); err == nil {
		err = f.Close()
	}
	if err != nil {
		f.Close()
		return err
	}
	return nil
}

func BadCloseSetsError(path string) error {
	f, err := os.Create(path) // want "is not closed if the function returns"
	if err != nil {
		return err
	}
	if _, err = f.WriteString("text"); err == nil {
		err = f.Close()
	}
	if err != nil {
		return err
	}
	return nil
}

func GoodChmod(path string) (*os.File, error) {
	f, err := os.Create(path)
	if err == nil {
		err = f.Chmod(0o600)
		if err != nil {
			f.Close()
		}
	}
	if err != nil {
		return nil, err
	}
	return f, nil
}

func BadChmod(path string) (*os.File, error) {
	f, err := os.Create(path) // want "is not closed if the function returns"
	if err == nil {
		err = f.Chmod(0o600)
	}
	if err != nil {
		return nil, err
	}
	return f, nil
}

var errAddr = errors.New("no address")

func GoodDialRetry(addrs []string) (net.Conn, error) {
	var conn net.Conn
	last := errAddr
	for _, a := range addrs {
		conn, last = net.Dial("tcp", a)
		if last == nil {
			break
		}
	}
	if last != nil {
		return nil, last
	}
	return conn, nil
}

func BadManyFlags(path string, n int) error {
	f, err := os.Open(path) // want "is not closed if the function returns"
	if err != nil {
		return err
	}
	_, _ = f.Seek(1, 0)
`+ // 14 independent flags exceed the 4096-state budget unless dead flags are forgotten.
		strings.Repeat(`	{
		ok := false
		if n&1 != 0 {
			ok = true
		}
		if ok {
			println(n)
		}
		n >>= 1
	}
`, 14)+`	return nil
}

func GoodFlag(path string) (*os.File, error) {
	f, err := os.Open(path)
	failed := err != nil
	if !failed {
		if _, err := f.Seek(1, 0); err != nil {
			f.Close()
			failed = true
		}
	}
	if failed {
		return nil, errAddr
	}
	return f, nil
}
`)
	runRule(t, report.RuleHTTPBodyLeak, `package p

import "net/http"

func GoodRetry(c *http.Client, req *http.Request) (*http.Response, error) {
	var resp *http.Response
	var last error
	for i := 0; i < 3; i++ {
		resp, last = c.Do(req)
		if last == nil && resp.StatusCode == 200 {
			break
		}
		if resp != nil {
			resp.Body.Close()
		}
	}
	if last != nil {
		return nil, last
	}
	return resp, nil
}

func GoodChallenge(c *http.Client, req *http.Request, retry bool) error {
	resp, err := c.Do(req)
	if err == nil && retry && resp.StatusCode == 401 {
		if v := resp.Header.Get("Challenge"); v != "" {
			resp.Body.Close()
			resp, err = c.Do(req)
		}
	}
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return nil
}
`)
}

// TestCapturedVariable has errors that a closure captures. The compiler keeps such
// a variable in memory, and each use loads it again.
func TestCapturedVariable(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleResourceLeak, `package p

import (
	"io"
	"log"
	"os"
)

func again(open func() error) error { return open() }

func work() error {
	if len(os.Args) > 3 {
		return io.EOF
	}
	return nil
}

// If the first Open succeeds, the error is nil at the second check.
func GoodSecondTry(path string) error {
	f, err := os.Open(path)
	if err != nil {
		err = again(func() error {
			f, err = os.Open(path)
			return err
		})
	}
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(io.Discard, f)
	return err
}

// After a success, the error is not os.ErrNotExist.
func GoodOptional(p *params, path string) error {
	f, err := os.Open(path)
	if err != nil && err != os.ErrNotExist {
		return err
	} else if err == os.ErrNotExist {
		return nil
	}
	p.f = f
	return nil
}

type params struct{ f *os.File }

func (p *params) valid(f *os.File) error { return nil }

func GoodAlwaysValid(p *params, path string) error {
	var problems []error
	f, err := os.Open(path)
	if err != nil {
		problems = append(problems, err)
	} else if err := p.valid(f); err != nil {
		return err
	} else {
		p.f = f
	}
	println(len(problems))
	return nil
}

func GoodCloseOnError(path string) (f *os.File, err error) {
	defer func() {
		if err != nil {
			log.Print(err)
			err = io.ErrUnexpectedEOF
		}
	}()
	in, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	err = work()
	if err != nil {
		log.Print("work")
	}
	log.Print("done")
	if err != nil {
		in.Close()
		return nil, err
	}
	return in, nil
}

func BadNewError(path string) (err error) {
	defer func() {
		if err != nil {
			err = io.ErrUnexpectedEOF
		}
	}()
	in, err := os.Open(path) // want "is not closed if the function returns"
	if err != nil {
		return err
	}
	err = work()
	if err != nil {
		return err
	}
	return in.Close()
}
`)
}

// TestEmptyString checks that a path knows if a string is empty.
func TestEmptyString(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleResourceLeak, `package p

import (
	"errors"
	"net"
)

func use(net.Listener, string) error { return nil }

func GoodURL(addr, url string) error {
	var ln net.Listener
	if addr != "" {
		var err error
		if ln, err = net.Listen("tcp", addr); err != nil {
			return err
		}
		url = "http://" + ln.Addr().String() + url
	}
	if "" == url {
		return errors.New("no URL")
	}
	defer ln.Close()
	return use(ln, url)
}

func BadURL(addr, url string) error {
	var ln net.Listener
	if addr != "" {
		var err error
		if ln, err = net.Listen("tcp", addr); err != nil { // want "is not closed if the function returns"
			return err
		}
		url = ln.Addr().Network() + ln.Addr().String()
	}
	if url == "" {
		return errors.New("no URL")
	}
	defer ln.Close()
	return use(ln, url)
}

func BadConstant(path string) error {
	ln, err := net.Listen("tcp", path) // want "is not closed if the function returns"
	if err != nil {
		return err
	}
	name := "x"
	if path == "a" {
		name = ""
	}
	if name == "" {
		return errors.New("no name")
	}
	return ln.Close()
}
`)
}

// TestMutatedErrorVariable verifies that LoadsOf / hasOtherStoreBetween does not assume
// a local error variable still holds a call's error after a pointer-taking helper call or
// a non-deferred closure modifies it.
func TestMutatedErrorVariable(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleHTTPBodyLeak, `package p

import (
	"errors"
	"net/http"
)

func overwriteErr(ep *error) { *ep = errors.New("other") }

func BadMutatedErrCall(url string) (err error) {
	resp, err := http.Get(url) // want "response body"
	if err != nil {
		return err
	}
	overwriteErr(&err)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func BadMutatedErrClosure(url string) (err error) {
	resp, err := http.Get(url) // want "response body"
	if err != nil {
		return err
	}
	fail := func() { err = errors.New("other") }
	fail()
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func GoodDeferredErrClosure(url string) (err error) {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := resp.Body.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	return nil
}
`)
}

// TestFailureThroughManyCalls has methods that call the next one in seven conditions each. The search for a run in which
// a method fails must not enter a method again for each state of the walk.
func TestFailureThroughManyCalls(t *testing.T) {
	t.Parallel()
	source := func(last, result string) string {
		var b strings.Builder
		fmt.Fprintf(&b, `package p

import (
	"errors"
	"os"
)

var errBad = errors.New("bad data")

type Conn struct {
	in        []byte
	kind, seq int
}

func (c *Conn) read0(n int) error {
	%s
	c.seq++
	return nil
}
`, last)
		for level := range 3 {
			fmt.Fprintf(&b, "\nfunc (c *Conn) read%d(n int) error {\n", level+1)
			for i := range 7 {
				fmt.Fprintf(&b, "\tif c.kind == %d {\n\t\tif err := c.read%d(n + %d); err != nil {\n\t\t\treturn err\n\t\t}\n\t}\n", i, level, i)
			}
			b.WriteString("\treturn nil\n}\n")
		}
		fmt.Fprintf(&b, `
func (c *Conn) Load(name string) error {
	f, err := os.Open(name)%s
	if err != nil {
		return err
	}
	if err := c.read3(1); err != nil {
		return err
	}
	return f.Close()
}
`, result)
		return b.String()
	}
	runRule(t, report.RuleResourceLeak, source("if len(c.in) < n {\n\t\treturn errBad\n\t}", ` // want "the file from Open is not closed"`))
	runRule(t, report.RuleResourceLeak, source("c.in = c.in[:n]", ""))
}
