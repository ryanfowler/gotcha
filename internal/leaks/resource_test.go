package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// runRule runs one rule on the source code of a package.
func runRule(t *testing.T, rule, src string) {
	t.Helper()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{"p/p.go": src})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{rule: true}})
	analysistest.Run(t, dir, diagOnly(a), "p")
}

func TestStuckReceiver(t *testing.T) {
	runRule(t, report.RuleGoroutineLeak, `package p

import (
	"context"
	"errors"
	"log"
)

var errFail = errors.New("fail")

// --- Positives ---

func RangeWithoutClose(fail bool) error {
	jobs := make(chan int, 4)
	go func() {
		for j := range jobs { // want "waits forever for a close of the channel"
			println(j)
		}
	}()
	if fail {
		return errFail
	}
	jobs <- 1
	close(jobs)
	return nil
}

func Workers(n int, fail bool) error {
	jobs := make(chan int)
	for i := 0; i < n; i++ {
		go func() {
			for j := range jobs { // want "waits forever for a close of the channel"
				println(j)
			}
		}()
	}
	if fail {
		return errFail
	}
	close(jobs)
	return nil
}

func SignalNotSent(cancel func(), fail bool) error {
	stop := make(chan struct{})
	go func() {
		<-stop // want "waits forever for the channel"
		cancel()
	}()
	if fail {
		return errFail
	}
	close(stop)
	return nil
}

func wait(stop chan struct{}) {
	<-stop // want "waits forever for the channel"
}

func Parameter(ctx context.Context) {
	stop := make(chan struct{})
	go wait(stop)
	select {
	case stop <- struct{}{}:
	case <-ctx.Done():
	}
}

// --- Negatives ---

func SafeDeferClose(fail bool) error {
	jobs := make(chan int)
	defer close(jobs)
	go func() {
		for j := range jobs {
			println(j)
		}
	}()
	if fail {
		return errFail
	}
	return nil
}

func SafeDeferClosure(fail bool) error {
	jobs := make(chan int)
	go func() {
		for j := range jobs {
			println(j)
		}
	}()
	defer func() { close(jobs) }()
	if fail {
		return errFail
	}
	return nil
}

func SafeReturnOnValue(fail bool) error {
	jobs := make(chan int)
	go func() {
		for j := range jobs {
			if j == 0 {
				return
			}
		}
	}()
	if fail {
		return errFail
	}
	close(jobs)
	return nil
}

func SafeSelect(ctx context.Context, fail bool) error {
	stop := make(chan struct{})
	go func() {
		select {
		case <-stop:
		case <-ctx.Done():
		}
	}()
	if fail {
		return errFail
	}
	close(stop)
	return nil
}

func SafeEarlyReturn(fail bool) error {
	stop := make(chan struct{})
	if fail {
		return errFail
	}
	go func() { <-stop }()
	close(stop)
	return nil
}

func SafeSendFirst(fail bool) error {
	stop := make(chan struct{}, 1)
	stop <- struct{}{}
	go func() { <-stop }()
	if fail {
		return errFail
	}
	return nil
}

func SafeExit(fail bool) {
	stop := make(chan struct{})
	go func() { <-stop }()
	if fail {
		log.Fatal("fail")
	}
	close(stop)
}

func SafeGivenAway(fail bool) (func(), error) {
	stop := make(chan struct{})
	go func() { <-stop }()
	if fail {
		return nil, errFail
	}
	return func() { close(stop) }, nil
}

func SafeSameCondition(wait bool) {
	stop := make(chan struct{})
	if wait {
		go func() { <-stop }()
	}
	println("work")
	if wait {
		close(stop)
	}
}

func SafeOtherCloser(fail bool) error {
	stop := make(chan struct{})
	go func() { <-stop }()
	go func() { close(stop) }()
	if fail {
		return errFail
	}
	return nil
}

func SafeEachIteration(n int) {
	for i := 0; i < n; i++ {
		stop := make(chan struct{})
		go func() { <-stop }()
		close(stop)
	}
}

func closeJobs(ch chan int) {
	if ch != nil {
		close(ch)
	}
}

func DeferClosureAfterReturn(fail bool) error {
	jobs := make(chan int)
	go func() {
		for j := range jobs { // want "waits forever for a close of the channel"
			println(j)
		}
	}()
	if fail {
		return errFail
	}
	defer func() { close(jobs) }()
	jobs <- 1
	return nil
}

func DeferClosureParamAfterReturn(fail bool) error {
	jobs := make(chan int)
	go func() {
		for j := range jobs { // want "waits forever for a close of the channel"
			println(j)
		}
	}()
	if fail {
		return errFail
	}
	defer func(c chan int) { close(c) }(jobs)
	jobs <- 1
	return nil
}

func DeferClosureNilCheckAfterReturn(fail bool) error {
	jobs := make(chan int)
	go func() {
		for j := range jobs { // want "waits forever for a close of the channel"
			println(j)
		}
	}()
	if fail {
		return errFail
	}
	defer func() {
		if jobs != nil {
			close(jobs)
		}
	}()
	return nil
}

func HelperCloseAfterReturn(fail bool) error {
	jobs := make(chan int)
	go func() {
		for j := range jobs { // want "waits forever for a close of the channel"
			println(j)
		}
	}()
	if fail {
		return errFail
	}
	closeJobs(jobs)
	return nil
}

func DeferHelperCloseAfterReturn(fail bool) error {
	jobs := make(chan int)
	go func() {
		for j := range jobs { // want "waits forever for a close of the channel"
			println(j)
		}
	}()
	if fail {
		return errFail
	}
	defer closeJobs(jobs)
	return nil
}

func SafeDeferClosureParamBeforeReturn(fail bool) error {
	jobs := make(chan int)
	go func() {
		for j := range jobs {
			println(j)
		}
	}()
	defer func(c chan int) { close(c) }(jobs)
	if fail {
		return errFail
	}
	return nil
}

func SafeDeferHelperBeforeReturn(fail bool) error {
	jobs := make(chan int)
	go func() {
		for j := range jobs {
			println(j)
		}
	}()
	defer closeJobs(jobs)
	if fail {
		return errFail
	}
	return nil
}

func sendAndClose(ch chan int) {
	ch <- 1
	close(ch)
}

func SafeHelperSendsAndCloses(fail bool) error {
	jobs := make(chan int)
	go func() {
		for j := range jobs {
			println(j)
		}
	}()
	if fail {
		return errFail
	}
	sendAndClose(jobs)
	return nil
}

func SafeDeferClosureSpawnsCloser(fail bool) error {
	jobs := make(chan int)
	go func() {
		for j := range jobs {
			println(j)
		}
	}()
	defer func() {
		go func() { close(jobs) }()
	}()
	if fail {
		return errFail
	}
	return nil
}

type closerHelper struct{}

func (closerHelper) closeIt(ch chan int) { close(ch) }

func MethodHelperCloseAfterReturn(fail bool) error {
	var h closerHelper
	jobs := make(chan int)
	go func() {
		for j := range jobs { // want "waits forever for a close of the channel"
			println(j)
		}
	}()
	if fail {
		return errFail
	}
	h.closeIt(jobs)
	return nil
}

func DirectClosureCallAfterReturn(fail bool) error {
	jobs := make(chan int)
	go func() {
		for j := range jobs { // want "waits forever for a close of the channel"
			println(j)
		}
	}()
	if fail {
		return errFail
	}
	func() { close(jobs) }()
	return nil
}
`)
}

func TestResourceLeak(t *testing.T) {
	runRule(t, report.RuleResourceLeak, `package p

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"io"
	"os"
	"time"
)

// --- Positives ---

func ErrorPath(name string, data []byte) error {
	f, err := os.Create(name) // want "the file from Create is not closed if the function returns"
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	return f.Close()
}

func BufferedReader(name string) (string, error) {
	f, err := os.Open(name) // want "the file from Open is not closed"
	if err != nil {
		return "", err
	}
	return bufio.NewReader(f).ReadString('\n')
}

func RowsScan(db *sql.DB) ([]int, error) {
	rows, err := db.Query("SELECT id FROM t") // want "the result set from Query is not closed"
	if err != nil {
		return nil, err
	}
	var ids []int
	for rows.Next() {
		var id int
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func Transaction(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil) // want "the transaction from BeginTx is not closed"
	if err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM t"); err != nil {
		return err
	}
	return tx.Commit()
}

// --- Negatives ---

// The release is the first instruction after the error check.
func SafeDeferFirst(name string) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

func SafeCloseFirst(name string) bool {
	if f, err := os.Open(name); err == nil {
		f.Close()
		return true
	}
	return false
}

func SafeDeferClosure(name string) (err error) {
	f, err := os.Create(name)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	_, err = f.WriteString("x")
	return err
}

func SafeAllRows(db *sql.DB) (n int, err error) {
	rows, err := db.Query("SELECT id FROM t")
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		n++
	}
	return n, rows.Err()
}

// The result set is closed if Err returns an error.
func SafeRowsErr(db *sql.DB) int {
	rows, err := db.Query("SELECT COUNT(*) FROM t")
	if err != nil || rows.Err() != nil {
		return 0
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		_ = rows.Scan(&n)
	}
	return n
}

func SafeRollback(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM t"); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

func SafeReturned(name string) (io.ReadCloser, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	return f, nil
}

func SafeEarlierDefer(names []string) error {
	var f *os.File
	defer func() {
		if f != nil {
			f.Close()
		}
	}()
	for _, name := range names {
		if f == nil {
			var err error
			f, err = os.Create(name)
			if err != nil {
				return err
			}
		}
		if _, err := f.WriteString(name); err != nil {
			return err
		}
	}
	return nil
}

func SafeEndless(name string) {
	f, err := os.Create(name)
	if err != nil {
		panic(err)
	}
	for range time.NewTicker(time.Second).C {
		f.WriteString("x")
	}
}

type holder struct{ f *os.File }

func (h *holder) SafeStored(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	h.f = f
	return nil
}

func closeAll(c io.Closer) { c.Close() }

func SafeHelper(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	closeAll(f)
	return nil
}
`)
}

func TestExtendedResourceAcquirers(t *testing.T) {
	runRule(t, report.RuleResourceLeak, `package p

import (
	"archive/zip"
	"context"
	"database/sql"
	"io/fs"
	"net/http"
	"os"
)

func LeakOpenRoot(dir string) error {
	r, err := os.OpenRoot(dir) // want "the root directory from OpenRoot is not closed"
	if err != nil {
		return err
	}
	_, err = r.Stat("a")
	return err
}

func LeakRootOpen(r *os.Root) error {
	f, err := r.Open("a") // want "the file from Open is not closed"
	if err != nil {
		return err
	}
	_, err = f.Stat()
	return err
}

func LeakZipOpenReader(name string) (int, error) {
	rc, err := zip.OpenReader(name) // want "the zip reader from OpenReader is not closed"
	if err != nil {
		return 0, err
	}
	return len(rc.File), nil
}

func LeakDBConn(ctx context.Context, db *sql.DB) error {
	conn, err := db.Conn(ctx) // want "the database connection from Conn is not closed"
	if err != nil {
		return err
	}
	return conn.PingContext(ctx)
}

func SafeOpenRootAndOpen(dir string) error {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer r.Close()
	f, err := r.Open("a")
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Stat()
	return err
}

func SafeZipOpenReader(name string) (int, error) {
	rc, err := zip.OpenReader(name)
	if err != nil {
		return 0, err
	}
	defer rc.Close()
	return len(rc.File), nil
}

func SafeDBConn(ctx context.Context, db *sql.DB) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	return conn.PingContext(ctx)
}

func SafeReturnedDBConn(ctx context.Context, db *sql.DB) (*sql.Conn, error) {
	return db.Conn(ctx)
}

func LeakRootCreate(r *os.Root) error {
	f, err := r.Create("a") // want "the file from Create is not closed"
	if err != nil {
		return err
	}
	_, err = f.WriteString("hi")
	return err
}

func LeakRootOpenFile(r *os.Root) error {
	f, err := r.OpenFile("a", os.O_RDONLY, 0) // want "the file from OpenFile is not closed"
	if err != nil {
		return err
	}
	_, err = f.Stat()
	return err
}

func LeakRootOpenRoot(r *os.Root) error {
	sub, err := r.OpenRoot("sub") // want "the root directory from OpenRoot is not closed"
	if err != nil {
		return err
	}
	_, err = sub.Stat("a")
	return err
}

func LeakRootUnusedFS(dir string) error {
	r, err := os.OpenRoot(dir) // want "the root directory from OpenRoot is not closed"
	if err != nil {
		return err
	}
	_ = r.FS()
	return nil
}

func SafeRootReturnFS(dir string) (fs.FS, error) {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return r.FS(), nil
}

func SafeRootRegisterFS(dir string) error {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	http.Handle("/", http.FileServerFS(r.FS()))
	return nil
}

func SafeZipReturnFiles(name string) ([]*zip.File, error) {
	rc, err := zip.OpenReader(name)
	if err != nil {
		return nil, err
	}
	return rc.File, nil
}

func SafeZipReturnReader(name string) (*zip.Reader, error) {
	rc, err := zip.OpenReader(name)
	if err != nil {
		return nil, err
	}
	return &rc.Reader, nil
}

func SafeZipOpen(name string) (fs.File, error) {
	rc, err := zip.OpenReader(name)
	if err != nil {
		return nil, err
	}
	return rc.Open("a")
}
`)
}
