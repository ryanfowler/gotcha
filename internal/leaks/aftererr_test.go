package leaks_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestUseAfterError(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleUseAfterError, `package p

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
)

func BadLog(url string) ([]byte, error) {
	resp, err := http.Get(url)
	if err != nil {
		log.Println(err)
	}
	defer resp.Body.Close() // want "the response from Get is nil if the call fails, and this code then panics; this code also runs if the check at p.go:16 finds an error"
	return io.ReadAll(resp.Body)
}

func BadExists(name string) bool {
	info, err := os.Stat(name)
	if os.IsNotExist(err) {
		return false
	}
	return !info.IsDir() // want "the file information from Stat is nil if the call fails, and this code then panics; the check at p.go:25 is for only one error"
}

func BadExistsNew(name string) bool {
	info, err := os.Stat(name)
	if errors.Is(err, os.ErrNotExist) {
		return false
	}
	return !info.IsDir() // want "for only one error"
}

func BadMissing(name string) (int64, error) {
	info, err := os.Stat(name)
	if err != nil && !os.IsNotExist(err) {
		return 0, err
	}
	return info.Size(), nil // want "for only one error"
}

func BadRows(db *sql.DB) {
	rows, err := db.Query("SELECT 1")
	if err != nil {
		fmt.Println("query:", err)
	}
	defer rows.Close() // want "the result set from Query is nil"
	for rows.Next() {
	}
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func GoodFatal(url string) {
	resp, err := http.Get(url)
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
}

func GoodCheck(url string) {
	resp, err := http.Get(url)
	check(err)
	defer resp.Body.Close()
}

type logger struct{ exit func(int) }

func (l *logger) Fatalf(format string, args ...any) { l.exit(1) }

func GoodLogger(l *logger, url string) {
	resp, err := http.Get(url)
	if err != nil {
		l.Fatalf("get: %v", err)
	}
	defer resp.Body.Close()
}

func GoodNil(url string) {
	resp, err := http.Get(url)
	if err != nil {
		log.Println(err)
	}
	if resp != nil {
		resp.Body.Close()
	}
}

func GoodRetry(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		log.Println(err)
		if resp, err = http.Get(url); err != nil {
			return err
		}
	}
	return resp.Body.Close()
}

func GoodBoth(name string) (bool, error) {
	info, err := os.Stat(name)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return info.IsDir(), nil
}

func GoodNotEqual(name string) (bool, error) {
	info, err := os.Stat(name)
	if err != nil && err != os.ErrNotExist {
		return false, err
	}
	if err == os.ErrNotExist {
		return false, nil
	}
	return info.IsDir(), nil
}

func BadNotEqual(name string) (bool, error) {
	info, err := os.Stat(name)
	if err != os.ErrNotExist {
		return false, err
	}
	return info.IsDir(), nil // want "for only one error"
}

func BadTwoErrors(db *sql.DB) error {
	rows, err := db.Query("SELECT 1")
	if err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return nil
	}
	return rows.Close() // want "for only one error"
}

// GoodNoRows examines an error that Query never gives.
func GoodNoRows(db *sql.DB) error {
	rows, err := db.Query("SELECT 1")
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	return rows.Close()
}

func BadNoRows(db *sql.DB) error {
	rows, err := db.Query("SELECT 1")
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	return rows.Close() // want "for only one error"
}

// GoodExist examines an error that Stat never gives.
func GoodExist(name string) bool {
	info, err := os.Stat(name)
	if os.IsExist(err) {
	} else if err != nil {
		panic(err)
	}
	return info.IsDir()
}

// GoodWant has an error that is possibly nil.
func GoodWant(name string, want error) (bool, error) {
	info, err := os.Stat(name)
	if err != want {
		return false, err
	}
	if want != nil {
		return false, nil
	}
	return info.IsDir(), nil
}

// GoodAgain has two checks for the same error. The second one is false only without an error.
func GoodAgain(name string) (bool, error) {
	info, err := os.Stat(name)
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	if errors.Is(err, os.ErrNotExist) || info.IsDir() {
		return false, nil
	}
	return true, nil
}

func BadNested(name string) error {
	info, err := os.Stat(name)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("%s: %w", info.Name(), err) // want "this code then panics"
	}
	return nil
}

type testingT interface{ expect(err error) }

// GoodExpect has a function that stops the test for each other error.
func GoodExpect(t testingT, name string) bool {
	info, err := os.Stat(name)
	if os.IsNotExist(err) {
		return false
	}
	t.expect(err)
	return info.IsDir()
}

func GoodSwitch(name string) bool {
	info, err := os.Stat(name)
	switch {
	case os.IsNotExist(err):
		return false
	case err != nil:
		panic(err)
	}
	return info.IsDir()
}

// GoodFile uses a file. The methods of a nil file give an error.
func GoodFile(name string) {
	f, err := os.Open(name)
	if err != nil {
		log.Println(err)
	}
	defer f.Close()
}
`)
}

// A function of the same package can give the response of the client. It is nil after a failure only if the function gives nothing else.
func TestUseAfterErrorOfHelper(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleUseAfterError, `package p

import (
	"log"
	"net"
	"net/http"
	"os"
)

type api struct{ address string }

func (a *api) send() (*http.Response, error) {
	resp, err := http.Get(a.address)
	if err != nil {
		return nil, err
	}
	return resp, nil
}

func (a *api) forward() (*http.Response, error) { return http.Get(a.address) }

func (a *api) replace() (*http.Response, error) {
	resp, err := http.Get(a.address)
	if err != nil {
		return &http.Response{StatusCode: 502, Body: http.NoBody}, err
	}
	return resp, nil
}

func (a *api) complete() (*http.Response, error) {
	resp, err := http.Get(a.address)
	if resp == nil {
		resp = &http.Response{StatusCode: 502, Body: http.NoBody}
	}
	return resp, err
}

func (a *api) dial() (net.Conn, error) {
	conn, err := net.Dial("tcp", a.address)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func (a *api) open() (*os.File, error) {
	f, err := os.Open(a.address)
	if err != nil {
		return nil, err
	}
	return f, nil
}

func BadSend(a *api) {
	resp, err := a.send()
	if err != nil {
		log.Print(err)
	}
	resp.Body.Close() // want "the response from send is nil if the call fails"
}

func BadForward(a *api) {
	resp, err := a.forward()
	if err != nil {
		log.Print(err)
	}
	resp.Body.Close() // want "the response from forward is nil if the call fails"
}

func BadDial(a *api) {
	conn, err := a.dial()
	if err != nil {
		log.Print(err)
	}
	conn.Close() // want "the value from dial is nil if the call fails"
}

func GoodReplace(a *api) {
	resp, err := a.replace()
	if err != nil {
		log.Print(err)
	}
	resp.Body.Close()
}

func GoodComplete(a *api) {
	resp, err := a.complete()
	if err != nil {
		log.Print(err)
	}
	resp.Body.Close()
}

func GoodCompare(a *api) {
	resp, err := a.send()
	if err != nil {
		log.Print(err)
	}
	if resp != nil {
		resp.Body.Close()
	}
}

func GoodFile(a *api) {
	f, err := a.open()
	if err != nil {
		log.Print(err)
	}
	f.Close()
}
`)
}

// TestUseAfterOnlyError checks that a use is correct after the code examined the only error of the function.
func TestUseAfterOnlyError(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleUseAfterError, `package p

import (
	"errors"
	"log"
	"net/http"
)

func GoodElse(r *http.Request) string {
	if cookie, err := r.Cookie("session"); errors.Is(err, http.ErrNoCookie) {
		return ""
	} else {
		return cookie.Value
	}
}

func GoodEqual(r *http.Request) string {
	cookie, err := r.Cookie("session")
	if err == http.ErrNoCookie {
		return ""
	}
	return cookie.Value
}

func BadMissing(r *http.Request) string {
	cookie, err := r.Cookie("session")
	if err != nil && !errors.Is(err, http.ErrNoCookie) {
		return ""
	}
	return cookie.Value // want "the value from Cookie is nil"
}

func BadInverted(r *http.Request) string {
	cookie, err := r.Cookie("session")
	if !errors.Is(err, http.ErrNoCookie) {
		return ""
	}
	return cookie.Value // want "the value from Cookie is nil"
}

func BadOtherError(r *http.Request) string {
	cookie, err := r.Cookie("session")
	if errors.Is(err, http.ErrNoLocation) {
		return ""
	}
	return cookie.Value // want "for only one error"
}

func BadLog(r *http.Request) string {
	cookie, err := r.Cookie("session")
	if err != nil {
		log.Println(err)
	}
	return cookie.Value // want "the value from Cookie is nil"
}
`)
}

// TestUseAfterPatternError checks functions that fail only for a pattern that is not correct.
func TestUseAfterPatternError(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleUseAfterError, `package p

import (
	"io/fs"
	"log"
	"os"
	"path/filepath"
)

type list struct{ names []string }

func filesIn(dir string) (*list, error) {
	names, err := fs.Glob(os.DirFS(dir), "*")
	if err != nil {
		return nil, err
	}
	return &list{names}, nil
}

func Good(dir string) int {
	l, err := filesIn(dir)
	if err != nil {
		log.Println(err)
	}
	return len(l.names)
}

func matches(pattern string) (*list, error) {
	names, err := filepath.Glob(pattern)
	if err != nil {
		return nil, err
	}
	return &list{names}, nil
}

func BadPattern(pattern string) int {
	l, err := matches(pattern)
	if err != nil {
		log.Println(err)
	}
	return len(l.names) // want "from matches is nil"
}

func wrong(dir string) (*list, error) {
	names, err := fs.Glob(os.DirFS(dir), "[a")
	if err != nil {
		return nil, err
	}
	return &list{names}, nil
}

func BadConstant(dir string) int {
	l, err := wrong(dir)
	if err != nil {
		log.Println(err)
	}
	return len(l.names) // want "from wrong is nil"
}
`)
}

// TestUseAfterErrorBeforeExit checks deferred uses in functions that end the program. Then the deferred call does not run.
func TestUseAfterErrorBeforeExit(t *testing.T) {
	t.Parallel()
	src := `package p

import (
	"log"
	"os"
)

type file struct{ data []byte }

func (f *file) Close() { f.data = nil }

func open(name string) (*file, error) {
	data, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	return &file{data}, nil
}

var exit = os.Exit

func Good(name string) {
	f, err := open(name)
	if err != nil {
		log.Println(err)
	}
	defer f.Close()
	log.Println("not empty")
	exit(3)
}

func GoodStatic(name string) {
	f, err := open(name)
	if err != nil {
		log.Println(err)
	}
	defer f.Close()
	log.Println("not empty")
	os.Exit(3)
}

func GoodEarly(name string) {
	f, err := open(name)
	defer f.Close()
	if err != nil {
		exit(3)
	}
}

func Bad(name string, strict bool) {
	f, err := open(name)
	if err != nil {
		log.Println(err)
	}
	defer f.Close() // want "from open is nil"
	if strict {
		exit(3)
	}
}

var report = log.Println

func BadReport(name string) {
	f, err := open(name)
	if err != nil {
		log.Println(err)
	}
	defer f.Close() // want "from open is nil"
	report("not empty")
}
`
	runRule(t, report.RuleUseAfterError, src)
	runRule(t, report.RuleEarlyUse, strings.ReplaceAll(src, " // want", " //"))
}

// TestDeferredUseBeforePanic checks that a panic and the end of the goroutine run the deferred use, and that the end of the process does not.
func TestDeferredUseBeforePanic(t *testing.T) {
	t.Parallel()
	const start = `package p

import (
	"log"
	"os"
	"runtime"
	"testing"
)

type file struct{ data []byte }

func (f *file) Close() { f.data = nil }

func open(name string) (*file, error) {
	data, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	return &file{data}, nil
}

var exit = os.Exit

type panicker interface{ Panic(args ...any) }

func mayPanic(name string) {
	if name == "" {
		panic("no name")
	}
}

func fail() { panic("empty") }

func usage(name string) {
	if name == "" {
		log.Fatal("no name")
	}
	exit(2)
}
`
	runRule(t, report.RuleUseAfterError, start+`
func BadPanic(name string) {
	f, err := open(name)
	if err != nil {
		log.Println(err)
	}
	defer f.Close() // want "from open is nil"
	panic("empty")
}

func BadLogPanic(name string) {
	f, err := open(name)
	if err != nil {
		log.Println(err)
	}
	defer f.Close() // want "from open is nil"
	log.Panic("empty")
}

func BadInterface(name string, p panicker) {
	f, err := open(name)
	if err != nil {
		log.Println(err)
	}
	defer f.Close() // want "from open is nil"
	p.Panic("empty")
}

func BadGoexit(name string) {
	f, err := open(name)
	if err != nil {
		log.Println(err)
	}
	defer f.Close() // want "from open is nil"
	runtime.Goexit()
}

func BadMayPanic(name string) {
	f, err := open(name)
	if err != nil {
		log.Println(err)
	}
	defer f.Close() // want "from open is nil"
	mayPanic(name)
	os.Exit(1)
}

func BadHelper(name string) {
	f, err := open(name)
	if err != nil {
		log.Println(err)
	}
	defer f.Close() // want "from open is nil"
	fail()
}

func BadTest(name string, t *testing.T) {
	f, err := open(name)
	if err != nil {
		log.Println(err)
	}
	defer f.Close() // want "from open is nil"
	t.FailNow()
}

func BadRecover(name string) {
	defer func() { log.Println(recover()) }()
	f, err := open(name)
	if err != nil {
		log.Println(err)
	}
	defer f.Close() // want "from open is nil"
	panic("empty")
}

func BadPanicBefore(name string) {
	f, err := open(name)
	if err != nil {
		log.Println(err)
	}
	defer f.Close() // want "from open is nil"
	if len(name) > 3 {
		panic("too long")
	}
	log.Fatal("empty")
}

func GoodLogFatal(name string) {
	f, err := open(name)
	if err != nil {
		log.Println(err)
	}
	defer f.Close()
	log.Fatal("empty")
}

func GoodHelper(name string) {
	f, err := open(name)
	if err != nil {
		log.Println(err)
	}
	defer f.Close()
	usage(name)
}

func GoodReturnsOnlyWithFile(name string) {
	f, err := open(name)
	if err != nil {
		log.Println(err)
	}
	defer f.Close()
	if err == nil {
		return
	}
	usage(name)
}
`)
	runRule(t, report.RuleEarlyUse, start+`
func BadPanic(name string) {
	f, err := open(name)
	defer f.Close() // want "from open is nil"
	if err != nil {
		panic("empty")
	}
}

func BadLogPanic(name string) {
	f, err := open(name)
	defer f.Close() // want "from open is nil"
	if err != nil {
		log.Panic("empty")
	}
}

func BadInterface(name string, p panicker) {
	f, err := open(name)
	defer f.Close() // want "from open is nil"
	if err != nil {
		p.Panic("empty")
	}
}

func BadGoexit(name string) {
	f, err := open(name)
	defer f.Close() // want "from open is nil"
	if err != nil {
		runtime.Goexit()
	}
}

func BadMayPanic(name string) {
	f, err := open(name)
	defer f.Close() // want "from open is nil"
	if err != nil {
		mayPanic(name)
		os.Exit(1)
	}
}

func BadHelper(name string) {
	f, err := open(name)
	defer f.Close() // want "from open is nil"
	if err != nil {
		fail()
	}
}

func BadTest(name string, t *testing.T) {
	f, err := open(name)
	defer f.Close() // want "from open is nil"
	if err != nil {
		t.FailNow()
	}
}

func BadBetween(name string) {
	f, err := open(name)
	defer f.Close() // want "from open is nil"
	mayPanic(name)
	if err != nil {
		os.Exit(1)
	}
}

func GoodHelper(name string) {
	f, err := open(name)
	defer f.Close()
	if err != nil {
		usage(name)
	}
}
`)
}

// TestDeferredUseBeforeExitCallback checks a call that surely ends the process, but first calls a function that can panic.
func TestDeferredUseBeforeExitCallback(t *testing.T) {
	t.Parallel()
	const start = `package p

import (
	"log"
	"os"

	"example.com/end"
)

type file struct{ data []byte }

func (f *file) Close() { f.data = nil }

func open(name string) (*file, error) {
	log.Println(name)
	data, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	return &file{data}, nil
}

func exitAfter(call func()) {
	call()
	os.Exit(1)
}

func stop() { exitAfter(callback) }
`
	const other = `package end

import "os"

func ExitAfter(call func()) {
	call()
	os.Exit(1)
}
`
	// A function of the package that runs a callback can run each one that the package gives it, so each callback has its own package.
	for callback, want := range map[string]string{`panic("boom")`: ` // want "from open is nil"`, `log.Println("end")`: ""} {
		var after, early strings.Builder
		for i, call := range []string{"end.ExitAfter(callback)", "exitAfter(callback)", "stop()"} {
			fmt.Fprintf(&after, `
func Use%d(name string) {
	f, err := open(name)
	if err != nil {
		log.Println(err)
	}
	defer f.Close()%s
	%s
}
`, i, want, call)
			fmt.Fprintf(&early, `
func Use%d(name string) {
	f, err := open(name)
	defer f.Close()%s
	if err != nil {
		%s
	}
}
`, i, want, call)
		}
		for rule, uses := range map[string]string{report.RuleUseAfterError: after.String(), report.RuleEarlyUse: early.String()} {
			src := strings.ReplaceAll(start+uses, "(callback)", "(func() { "+callback+" })")
			runFiles(t, rule, map[string]string{"example.com/end/end.go": other, "p/p.go": src}, "p")
		}
	}
}

// TestUseAfterErrorWithValue checks that a use is correct after an error with which the function also gives its value.
func TestUseAfterErrorWithValue(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleUseAfterError, `package p

import (
	"archive/zip"
	"errors"
)

func GoodZip(name string) error {
	r, err := zip.OpenReader(name)
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) {
		return err
	}
	return r.Close()
}

func BadOtherErrors(name string) error {
	r, err := zip.OpenReader(name)
	if errors.Is(err, zip.ErrInsecurePath) {
		return err
	}
	return r.Close() // want "for only one error"
}

func BadError(name string) error {
	r, err := zip.OpenReader(name)
	if err != nil && err != zip.ErrFormat {
		return err
	}
	return r.Close() // want "for only one error"
}
`)
}
