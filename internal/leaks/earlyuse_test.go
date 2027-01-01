package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestEarlyUse tests the use of a response or a resource before the test of the error.
func TestEarlyUse(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleEarlyUse, `package p

import (
	"database/sql"
	"io"
	"log"
	"net"
	"net/http"
	"os"
)

func BadDefer(url string) error {
	resp, err := http.Get(url)
	defer resp.Body.Close() // want "the response from Get is nil if the call fails, and this code then panics; move it after the error check at p.go:15"
	if err != nil {
		return err
	}
	return nil
}

func BadLog(url string) error {
	resp, err := http.Get(url)
	log.Println(resp.StatusCode) // want "this code then panics"
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func BadArgument(url string) error {
	resp, err := http.Get(url)
	defer func(b io.Closer) { b.Close() }(resp.Body) // want "this code then panics"
	if err != nil {
		return err
	}
	return nil
}

func BadClosure(url string) (err error) {
	resp, err := http.Get(url)
	defer func() { _ = resp.Body.Close() }() // want "this call then panics when the function returns"
	if err != nil {
		return err
	}
	return nil
}

func BadRows(db *sql.DB) error {
	rows, err := db.Query("SELECT 1")
	defer rows.Close() // want "the result set from Query is nil if the call fails, and this call then panics when the function returns"
	if err != nil {
		return err
	}
	return rows.Err()
}

// The defer statement examines the interface, and panics before log.Fatal runs.
func BadInterface(addr string) {
	conn, err := net.Dial("tcp", addr)
	defer conn.Close() // want "the network connection from Dial is nil"
	if err != nil {
		log.Fatal(err)
	}
}

func BadUpload(w http.ResponseWriter, r *http.Request) {
	f, _, err := r.FormFile("name")
	defer f.Close() // want "the uploaded file from FormFile is nil"
	if err != nil {
		return
	}
}

func BadLoop(client *http.Client, reqs []*http.Request) {
	for _, req := range reqs {
		resp, err := client.Do(req)
		defer resp.Body.Close() // want "the response from Do is nil"
		if err != nil {
			continue
		}
		println(resp.StatusCode)
	}
}

func BadIgnored(url string) {
	resp, _ := http.Get(url)
	defer resp.Body.Close() // want "the response from Get is nil if the call fails, and this code then panics; examine the error of the call first"
}

func BadIgnoredRows(db *sql.DB) (n int) {
	rows, _ := db.Query("SELECT 1")
	for rows.Next() { // want "the result set from Query is nil if the call fails"
		n++
	}
	return n
}

func BadIgnoredLiteral(url string) {
	resp, _ := http.Get(url)
	defer func() { _ = resp.Body.Close() }() // want "the response from Get is nil if the call fails"
}

// Correct: a different function examines the response.
func GoodRequired(url string) {
	resp, _ := http.Get(url)
	notNil(resp)
	resp.Body.Close()
}

func notNil(v any) {
	if v == nil || v == (*http.Response)(nil) {
		panic("nil")
	}
}

// Correct: the code examines the response.
func GoodIgnored(url string) {
	resp, _ := http.Get(url)
	if resp != nil {
		resp.Body.Close()
	}
}

// Correct: the check comes first.
func GoodDefer(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return nil
}

// Correct: the method Close of a nil *os.File returns an error.
func GoodFile(name string) error {
	f, err := os.Open(name)
	defer f.Close()
	if err != nil {
		return err
	}
	return nil
}

// Correct: log.Fatal does not run the deferred call.
func GoodFatal(db *sql.DB) {
	rows, err := db.Query("SELECT 1")
	defer rows.Close()
	if err != nil {
		log.Fatal(err)
	}
	rows.Next()
}

// Correct: the deferred literal does not get to the use after an error.
func GoodMustInLiteral(url string) error {
	resp, err := http.Get(url)
	defer func() {
		must(err)
		resp.Body.Close()
	}()
	if err != nil {
		return err
	}
	return nil
}

type tester interface{ Fatal(args ...any) }

func requireNone(t tester, err error) {
	if err != nil {
		t.Fatal(err)
	}
}

func GoodRequireInLiteral(t tester, url string) error {
	resp, err := http.Get(url)
	defer func() {
		requireNone(t, err)
		resp.Body.Close()
	}()
	if err != nil {
		return err
	}
	return nil
}

func BadLogInLiteral(url string) error {
	resp, err := http.Get(url)
	defer func() {
		log.Println("done", err)
		resp.Body.Close() // want "this call then panics when the function returns"
	}()
	if err != nil {
		return err
	}
	return nil
}

// Accepted limit: gotcha does not examine which error the function gets.
func MissedOtherInLiteral(url string, other error) error {
	resp, err := http.Get(url)
	defer func() {
		must(other)
		resp.Body.Close()
	}()
	if err != nil {
		return err
	}
	return nil
}

// Correct: the closure examines the response.
func GoodClosure(url string) (err error) {
	resp, err := http.Get(url)
	defer func() {
		if resp != nil {
			resp.Body.Close()
		}
	}()
	if err != nil {
		return err
	}
	return nil
}

func GoodNilCheck(url string) error {
	resp, err := http.Get(url)
	if resp != nil {
		defer resp.Body.Close()
	}
	if err != nil {
		return err
	}
	return nil
}

// Correct: a helper stops the program for an error.
func GoodMust(url string) error {
	resp, err := http.Get(url)
	must(err)
	defer resp.Body.Close()
	if err != nil {
		return err
	}
	return nil
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func BadStatOrder(name string) (int64, error) {
	info, err := os.Stat(name)
	size := info.Size() // want "move it after the error check"
	if err != nil {
		return 0, err
	}
	return size, nil
}

// Correct: the program possibly knows that the file exists.
func GoodStatIgnored(name string) int64 {
	info, _ := os.Stat(name)
	return info.Size()
}
`)
}
