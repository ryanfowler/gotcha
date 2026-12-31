package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// runFiles runs one rule on the given files and packages.
func runFiles(t *testing.T, rule string, files map[string]string, pkgs ...string) {
	t.Helper()
	dir := analyzertest.WriteFiles(t, files)
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{rule: true}})
	analyzertest.Run(t, dir, a, pkgs...)
}

// runRule runs one rule on the source code of a package.
//
// The tests of all rules are in this package, and not in the subpackages that have the rules. Package analyzertest
// analyzes the standard library one time for each test binary. A test binary for each subpackage repeats this work, and
// needs approximately 3.3 times the CPU time. More binaries also do not help the cache of go test: each test needs
// leaks.NewAnalyzer, which imports all the subpackages, so a change of one rule makes all the results stale.
func runRule(t *testing.T, rule, src string) {
	t.Helper()
	runFiles(t, rule, map[string]string{"p/p.go": src}, "p")
}

func TestStuckReceiver(t *testing.T) {
	t.Parallel()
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

func ReturnOnValue(fail bool) error {
	jobs := make(chan int)
	go func() {
		for j := range jobs { // want "waits forever for the channel .* without a send or a close"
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

var work func() error

func openWork() error { return work() }

func SafeComplementaryErrNil() error {
	ch := make(chan int)
	err := openWork()
	if err == nil {
		go func() {
			for range ch {
			}
		}()
	}
	if err != nil {
		return err
	}
	defer func() { close(ch) }()
	return nil
}

func SafeComplementaryCount(n int) {
	ch := make(chan int)
	if n > 0 {
		go func() {
			for range ch {
			}
		}()
	}
	if n == 0 {
		return
	}
	close(ch)
}

func SafeComplementaryLen(xs []int) {
	ch := make(chan int)
	if len(xs) > 0 {
		go func() {
			for range ch {
			}
		}()
	}
	if len(xs) == 0 {
		return
	}
	close(ch)
}

func SafeStartedFlagPhi(a bool) {
	ch := make(chan int)
	started := false
	if a {
		started = true
		go func() {
			for range ch {
			}
		}()
	}
	if started {
		func() { close(ch) }()
	}
}

func SafeComplementarySendLeak() error {
	ch := make(chan int)
	err := openWork()
	if err == nil {
		go func() { ch <- 1 }()
	}
	if err != nil {
		return err
	}
	<-ch
	return nil
}

func SafeStartedFlagSendLeak(a bool) {
	ch := make(chan int)
	started := false
	if a {
		started = true
		go func() { ch <- 1 }()
	}
	if started {
		<-ch
	}
}

func LeakSecondErrAfterComplementary() error {
	ch := make(chan int)
	err := openWork()
	if err == nil {
		go func() {
			for range ch { // want "waits forever for a close of the channel"
			}
		}()
	}
	if err != nil {
		return err
	}
	if err2 := openWork(); err2 != nil {
		return err2
	}
	defer close(ch)
	return nil
}

func LeakWrongPolarity(a bool) {
	ch := make(chan int)
	if a {
		go func() {
			for range ch { // want "waits forever for a close of the channel"
			}
		}()
	}
	if !a {
		close(ch)
	}
}

func LeakFlagNotSetOnGoBranch(a, b bool) {
	ch := make(chan int)
	started := false
	if a {
		go func() {
			for range ch { // want "waits forever for a close of the channel"
			}
		}()
	}
	if b {
		started = true
	}
	if started {
		close(ch)
	}
}

func LeakReassignedErr() error {
	ch := make(chan int)
	err := openWork()
	if err == nil {
		go func() {
			for range ch { // want "waits forever for a close of the channel"
			}
		}()
	}
	err = openWork()
	if err != nil {
		return err
	}
	close(ch)
	return nil
}

func LeakSecondErrBeforeStartedFlag(a bool) error {
	ch := make(chan int)
	started := false
	if a {
		started = true
		go func() {
			for range ch { // want "waits forever for a close of the channel"
			}
		}()
	}
	if err := openWork(); err != nil {
		return err
	}
	if started {
		close(ch)
	}
	return nil
}

// Regression: conditions must not be compared across loop iterations.
func LeakLoopErr(n int) error {
	ch := make(chan int)
	for i := 0; i < n; i++ {
		err := openWork()
		if err == nil {
			go func() {
				for range ch { // want "waits forever for a close of the channel"
				}
			}()
		}
		if err != nil {
			return err
		}
	}
	close(ch)
	return nil
}

// Regression: phi running before go must not block feasible exit.
func LeakPhiBeforeGo(xs []int) error {
	ch := make(chan int)
	first := true
	for _, x := range xs {
		if x > 0 {
			go func() {
				for range ch { // want "waits forever for a close of the channel"
				}
			}()
		}
		if first {
			if err := openWork(); err != nil {
				return err
			}
		}
		first = false
	}
	close(ch)
	return nil
}

// Regression: phi mutated in a later loop must not block feasible exit.
func LeakPhiMutatedInLaterLoop(a bool) {
	ch := make(chan int)
	pending := false
	if a {
		pending = true
		go func() {
			for range ch { // want "waits forever for a close of the channel"
			}
		}()
	}
	for {
		if !pending {
			return
		}
		pending = false
		_ = openWork()
	}
}

// Regression: len of a map can change without changing the map SSA value.
func LeakLenMapMutated(m map[int]int) {
	ch := make(chan int)
	if len(m) == 0 {
		go func() {
			for range ch { // want "waits forever for a close of the channel"
			}
		}()
	}
	m[1] = 1
	if len(m) > 0 {
		return
	}
	close(ch)
}

func zeroPtr(p *int) { *p = 0 }

// Regression: variable mutated via pointer between branches.
func LeakAddrMutated(n int) {
	ch := make(chan int)
	if n > 0 {
		go func() {
			for range ch { // want "waits forever for a close of the channel"
			}
		}()
	}
	zeroPtr(&n)
	if n <= 0 {
		return
	}
	close(ch)
}

// Regression: captured variable mutated by closure between branches.
func LeakClosureMutated(n int) {
	ch := make(chan int)
	if n > 0 {
		go func() {
			for range ch { // want "waits forever for a close of the channel"
			}
		}()
	}
	func() { n = 0 }()
	if n <= 0 {
		return
	}
	close(ch)
}

// Regression: single store to captured variable occurs between the two loads.
func LeakCapturedStoreBetweenLoads() error {
	ch := make(chan int)
	var err error
	defer func() { _ = err }()
	if err == nil {
		go func() {
			for range ch { // want "waits forever for a close of the channel"
			}
		}()
	}
	err = openWork()
	if err != nil {
		return err
	}
	close(ch)
	return nil
}

// Regression: comparing constants of different kinds must not panic.
func LeakDifferentConstKinds(b bool, s string) {
	ch := make(chan int)
	if "a" == s {
		go func() {
			ch <- 1 // want "blocks forever sending"
		}()
	}
	if true == b {
		return
	}
	<-ch
}

// Regression: two separate channel receives can return different values.
func LeakTwoReceivesSend(sig chan error) error {
	ch := make(chan int)
	if <-sig == nil {
		go func() {
			ch <- 1 // want "blocks forever sending"
		}()
	}
	if err := <-sig; err != nil {
		return err
	}
	<-ch
	return nil
}

// Regression: two separate channel receives in hasCorrelatedCondition must not match.
func LeakTwoReceivesCorrelatedClose(sig chan bool) {
	ch := make(chan int)
	if <-sig {
		go func() {
			for range ch { // want "waits forever for a close of the channel"
			}
		}()
	}
	if <-sig {
		close(ch)
	}
}
`)
}

func TestResourceLeak(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
	runRule(t, report.RuleResourceLeak, `package p

import (
	"archive/zip"
	"context"
	"database/sql"
	"io"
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

func LeakRootOpenReturned(dir string) (*os.File, error) {
	r, err := os.OpenRoot(dir) // want "the root directory from OpenRoot is not closed"
	if err != nil {
		return nil, err
	}
	return r.Open("a")
}

func LeakRootOpenStored(dir string, use func(*os.File)) error {
	r, err := os.OpenRoot(dir) // want "the root directory from OpenRoot is not closed"
	if err != nil {
		return err
	}
	f, err := r.Open("a")
	if err != nil {
		return err
	}
	defer f.Close()
	use(f)
	return nil
}

func LeakZipOpenErrReturned(name string) error {
	rc, err := zip.OpenReader(name) // want "the zip reader from OpenReader is not closed"
	if err != nil {
		return err
	}
	_, err = rc.Open("a")
	return err
}

func LeakZipOpenRead(name string) ([]byte, error) {
	rc, err := zip.OpenReader(name) // want "the zip reader from OpenReader is not closed"
	if err != nil {
		return nil, err
	}
	f, err := rc.Open("a")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}
`)
}

func TestNetResourceLeaks(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleResourceLeak, `package p

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"os"
	"time"
)

func LeakNetDial(addr string, payload []byte) error {
	conn, err := net.Dial("tcp", addr) // want "the network connection from Dial is not closed"
	if err != nil {
		return err
	}
	if _, err := conn.Write(payload); err != nil {
		return err
	}
	return conn.Close()
}

func LeakNetDialTimeout(addr string) ([]byte, error) {
	conn, err := net.DialTimeout("tcp", addr, time.Second) // want "the network connection from DialTimeout is not closed"
	if err != nil {
		return nil, err
	}
	return io.ReadAll(conn)
}

func LeakDialerContext(ctx context.Context, addr string) (string, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr) // want "the network connection from DialContext is not closed"
	if err != nil {
		return "", err
	}
	return bufio.NewReader(conn).ReadString('\n')
}

func LeakNetListen(addr string) error {
	ln, err := net.Listen("tcp", addr) // want "the network listener from Listen is not closed"
	if err != nil {
		return err
	}
	_, err = ln.Accept()
	return err
}

func LeakTLSDial(addr string, cfg *tls.Config) error {
	conn, err := tls.Dial("tcp", addr, cfg) // want "the network connection from Dial is not closed"
	if err != nil {
		return err
	}
	return conn.Handshake()
}

func LeakTLSListen(addr string, cfg *tls.Config) error {
	ln, err := tls.Listen("tcp", addr, cfg) // want "the network listener from Listen is not closed"
	if err != nil {
		return err
	}
	_, err = ln.Accept()
	return err
}

// --- Negatives ---

func SafeNetDialDefer(addr string, payload []byte) error {
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write(payload)
	return err
}

func SafeNetDialDeferClosure(addr string, payload []byte) error {
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_, err = conn.Write(payload)
	return err
}

func SafeNetDialReturned(addr string) (net.Conn, error) {
	return net.Dial("tcp", addr)
}

func SafeNetListenServe(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return http.Serve(ln, nil)
}

func SafeTLSDialNetConn(addr string, cfg *tls.Config) (net.Conn, error) {
	conn, err := tls.Dial("tcp", addr, cfg)
	if err != nil {
		return nil, err
	}
	return conn.NetConn(), nil
}

func SafeNetDialTypeAssert(addr string) error {
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		return err
	}
	tc := conn.(*net.TCPConn)
	return tc.Close()
}

func SafeNetDialLimitReaderReturn(addr string) (io.Reader, error) {
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	return io.LimitReader(conn, 4), nil
}

func SafeNetDialBufioReset(addr string, br *bufio.Reader) error {
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		return err
	}
	br.Reset(conn)
	return nil
}

func SafeNetDialNilCheckConvertedIface(addr string) error {
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		return err
	}
	var rc io.Closer = conn
	if rc != nil {
		return rc.Close()
	}
	return nil
}

func SafeNetDialChangeInterfaceDeferClose(addr string) ([]byte, error) {
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	var c io.Closer = conn
	defer c.Close()
	return io.ReadAll(conn)
}

func LeakNetDialLimitReaderReadAll(addr string) ([]byte, error) {
	conn, err := net.Dial("tcp", addr) // want "the network connection from Dial is not closed"
	if err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(conn, 16))
}

func SafeNetDialWrappedErrorCheck(addr string) error {
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		return err
	}
	return conn.Close()
}

func SafeNetDialSuccessFlag(addr string) error {
	conn, err := net.Dial("tcp", addr)
	ok := false
	if err == nil {
		ok = true
	}
	if ok {
		return conn.Close()
	}
	return err
}

func SafeNetDialNegatedSuccessFlag(addr string) error {
	conn, err := net.Dial("tcp", addr)
	ok := false
	if err == nil {
		ok = true
	}
	if !ok {
		return err
	}
	return conn.Close()
}

func LeakNetDialWrappedErrorThenSecondErr(addr string, payload []byte) error {
	conn, err := net.Dial("tcp", addr) // want "the network connection from Dial is not closed"
	if err != nil {
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		return err
	}
	if _, err = conn.Write(payload); err != nil {
		return err
	}
	return conn.Close()
}

func LeakNetDialSuccessFlagForgetsClose(addr string) error {
	conn, err := net.Dial("tcp", addr) // want "the network connection from Dial is not closed"
	ok := false
	if err == nil {
		ok = true
	}
	if ok {
		_ = conn.LocalAddr()
	}
	return err
}

func LeakBoolPhiLoopAfterCall(addr string) error {
	conn, err := net.Dial("tcp", addr) // want "the network connection from Dial is not closed"
	done := true
	for {
		if err != nil {
			return err
		}
		if done {
			return nil
		}
		conn.Close()
		done = false
	}
}

func LeakErrPhiLoopAfterCall(addr string, seed error) error {
	conn, err := net.Dial("tcp", addr) // want "the network connection from Dial is not closed"
	last := seed
	for {
		if err != nil {
			return err
		}
		if last != nil {
			return last
		}
		if _, e := conn.Read(nil); e == nil {
			return conn.Close()
		}
		last = nil
	}
}

func LeakDialTCP(raddr *net.TCPAddr) error {
	conn, err := net.DialTCP("tcp", nil, raddr) // want "the network connection from DialTCP is not closed"
	if err != nil {
		return err
	}
	return conn.CloseWrite()
}

func LeakDialTCPPromotedWrite(raddr *net.TCPAddr) error {
	conn, err := net.DialTCP("tcp", nil, raddr) // want "the network connection from DialTCP is not closed"
	if err != nil {
		return err
	}
	_, err = conn.Write([]byte("x"))
	return err
}

func LeakDialTCPEarlyReturnWithPromotedClose(raddr *net.TCPAddr) error {
	conn, err := net.DialTCP("tcp", nil, raddr) // want "the network connection from DialTCP is not closed"
	if err != nil {
		return err
	}
	if err := conn.SetNoDelay(true); err != nil {
		return err
	}
	return conn.Close()
}

func LeakListenUDPPromotedLocalAddr() (int, error) {
	conn, err := net.ListenUDP("udp", nil) // want "the packet connection from ListenUDP is not closed"
	if err != nil {
		return 0, err
	}
	return conn.LocalAddr().(*net.UDPAddr).Port, nil
}

func SafeDialTCPDeferPromotedClose(raddr *net.TCPAddr) error {
	conn, err := net.DialTCP("tcp", nil, raddr)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write([]byte("x"))
	return err
}

func SafeDialTCPDeferClosurePromotedClose(raddr *net.TCPAddr) error {
	conn, err := net.DialTCP("tcp", nil, raddr)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_, err = conn.Write([]byte("x"))
	return err
}

func SafeListenUnixFile(laddr *net.UnixAddr) (interface{}, error) {
	ln, err := net.ListenUnix("unix", laddr)
	if err != nil {
		return nil, err
	}
	return ln.File()
}

func LeakListenPacket(addr string, buf []byte) (int, error) {
	pc, err := net.ListenPacket("udp", addr) // want "the packet connection from ListenPacket is not closed"
	if err != nil {
		return 0, err
	}
	n, _, err := pc.ReadFrom(buf)
	return n, err
}

func LeakListenUDP(laddr *net.UDPAddr, buf []byte) (int, error) {
	conn, err := net.ListenUDP("udp", laddr) // want "the packet connection from ListenUDP is not closed"
	if err != nil {
		return 0, err
	}
	n, _, err := conn.ReadFromUDP(buf)
	return n, err
}

func LeakListenTCP(laddr *net.TCPAddr) error {
	ln, err := net.ListenTCP("tcp", laddr) // want "the network listener from ListenTCP is not closed"
	if err != nil {
		return err
	}
	_, err = ln.AcceptTCP()
	return err
}

func SafeDialTCPFile(raddr *net.TCPAddr) (interface{}, error) {
	conn, err := net.DialTCP("tcp", nil, raddr)
	if err != nil {
		return nil, err
	}
	return conn.File()
}

func SafeListenPacketDefer(addr string, buf []byte) (int, error) {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return 0, err
	}
	defer pc.Close()
	n, _, err := pc.ReadFrom(buf)
	return n, err
}

func LeakRepeatedLoopWrappedErr(addr string) error {
	for {
		conn, err := net.Dial("tcp", addr) // want "the network connection from Dial is not closed"
		if err != nil {
			err = io.ErrUnexpectedEOF
		}
		if err != nil {
			return err
		}
		_, _ = conn.Write(nil)
	}
}

func SafeLoopCloseWrappedErr(addr string) error {
	for {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			err = io.ErrUnexpectedEOF
		}
		if err != nil {
			return err
		}
		_, _ = conn.Write(nil)
		conn.Close()
	}
}

func SafeRangeLoopCloseWrappedErr(addrs []string) error {
	for _, a := range addrs {
		conn, err := net.Dial("tcp", a)
		if err != nil {
			err = io.ErrUnexpectedEOF
		}
		if err != nil {
			return err
		}
		_, _ = conn.Write(nil)
		conn.Close()
	}
	return nil
}

func LeakListenMulticastUDP(gaddr *net.UDPAddr, buf []byte) (int, error) {
	conn, err := net.ListenMulticastUDP("udp", nil, gaddr) // want "the packet connection from ListenMulticastUDP is not closed"
	if err != nil {
		return 0, err
	}
	n, _, err := conn.ReadFromUDP(buf)
	return n, err
}

func LeakListenUnixgram(laddr *net.UnixAddr, buf []byte) (int, error) {
	conn, err := net.ListenUnixgram("unixgram", laddr) // want "the packet connection from ListenUnixgram is not closed"
	if err != nil {
		return 0, err
	}
	n, _, err := conn.ReadFromUnix(buf)
	return n, err
}

func SafeListenMulticastUDPDefer(gaddr *net.UDPAddr, buf []byte) (int, error) {
	conn, err := net.ListenMulticastUDP("udp", nil, gaddr)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	n, _, err := conn.ReadFromUDP(buf)
	return n, err
}

func SafeListenUnixgramDefer(laddr *net.UnixAddr, buf []byte) (int, error) {
	conn, err := net.ListenUnixgram("unixgram", laddr)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	n, _, err := conn.ReadFromUnix(buf)
	return n, err
}

func LeakFileConn(f *os.File, payload []byte) error {
	conn, err := net.FileConn(f) // want "the network connection from FileConn is not closed"
	if err != nil {
		return err
	}
	_, err = conn.Write(payload)
	return err
}

func LeakFileListener(f *os.File) error {
	ln, err := net.FileListener(f) // want "the network listener from FileListener is not closed"
	if err != nil {
		return err
	}
	_, err = ln.Accept()
	return err
}

func LeakFilePacketConn(f *os.File, buf []byte) (int, error) {
	pc, err := net.FilePacketConn(f) // want "the packet connection from FilePacketConn is not closed"
	if err != nil {
		return 0, err
	}
	n, _, err := pc.ReadFrom(buf)
	return n, err
}

func SafeFileConnDefer(f *os.File, payload []byte) error {
	conn, err := net.FileConn(f)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write(payload)
	return err
}
`)
}

func TestResourceOwnershipTransfer(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleResourceLeak, `package p

import (
	"database/sql"
	"io"
	"net"
	"os"
)

// --- Positives ---

// Exact example from Phase 2: success transfers ownership, error path leaks.
func OpenLeakOnFail(path string, fail bool) (*os.File, error) {
	f, err := os.Open(path) // want "call Close before returning on this path"
	if err != nil {
		return nil, err
	}
	if fail {
		return nil, os.ErrInvalid
	}
	return f, nil
}

// Control: closes on success, leaks on fail.
func OpenControlLeak(path string, fail bool) error {
	f, err := os.Open(path) // want "call defer Close after the error check"
	if err != nil {
		return err
	}
	if fail {
		return os.ErrInvalid
	}
	return f.Close()
}

// Named return leaking on an error return.
func OpenNamedReturnLeak(path string, fail bool) (f *os.File, err error) {
	f, err = os.Open(path) // want "call Close before returning on this path"
	if err != nil {
		return nil, err
	}
	if fail {
		return nil, os.ErrInvalid
	}
	return
}

// Partial phi overwrite: overwriting f with nil does NOT transfer ownership.
func OpenOverwriteNilLeak(path string, fail bool) (*os.File, error) {
	f, err := os.Open(path) // want "call Close before returning on this path"
	if err != nil {
		return nil, err
	}
	if fail {
		f = nil
	}
	return f, nil
}

// Same-package borrowing helper does not transfer or release ownership.
func readHeader(f *os.File) error {
	var buf [8]byte
	_, err := f.Read(buf[:])
	return err
}

func OpenBorrowHelperLeak(path string) (*os.File, error) {
	f, err := os.Open(path) // want "call Close before returning on this path"
	if err != nil {
		return nil, err
	}
	if err := readHeader(f); err != nil {
		return nil, err
	}
	return f, nil
}

// Network connection transfer on success, leak on error path.
func DialLeakOnFail(addr string, fail bool) (net.Conn, error) {
	conn, err := net.Dial("tcp", addr) // want "call Close before returning on this path"
	if err != nil {
		return nil, err
	}
	if fail {
		return nil, os.ErrInvalid
	}
	return conn, nil
}

// Database transaction transfer on success, leak on error path.
func BeginLeakOnFail(db *sql.DB, fail bool) (*sql.Tx, error) {
	tx, err := db.Begin() // want "call Commit or Rollback before returning on this path"
	if err != nil {
		return nil, err
	}
	if fail {
		return nil, os.ErrInvalid
	}
	return tx, nil
}

// --- Negatives ---

func SafeOpenReturnAlways(path string) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	return f, nil
}

func SafeOpenCloseOnFail(path string, fail bool) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if fail {
		f.Close()
		return nil, os.ErrInvalid
	}
	return f, nil
}

func SafeOpenDeferCloseOnFail(path string, fail bool) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if fail {
		defer f.Close()
		return nil, os.ErrInvalid
	}
	return f, nil
}

func SafeOpenNamedReturn(path string, fail bool) (f *os.File, err error) {
	f, err = os.Open(path)
	if err != nil {
		return nil, err
	}
	if fail {
		f.Close()
		return nil, os.ErrInvalid
	}
	return
}

func SafeOpenOverwriteNilClosed(path string, fail bool) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if fail {
		f.Close()
		f = nil
	}
	return f, nil
}

func closeQuietly(f *os.File) {
	if f != nil {
		_ = f.Close()
	}
}

func SafeOpenReleaseHelper(path string) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if err := readHeader(f); err != nil {
		closeQuietly(f)
		return nil, err
	}
	return f, nil
}

func SafeDialCloseOnFail(addr string, fail bool) (net.Conn, error) {
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	if fail {
		conn.Close()
		return nil, os.ErrInvalid
	}
	return conn, nil
}

func SafeBeginRollbackOnFail(db *sql.DB, fail bool) (*sql.Tx, error) {
	tx, err := db.Begin()
	if err != nil {
		return nil, err
	}
	if fail {
		tx.Rollback()
		return nil, os.ErrInvalid
	}
	return tx, nil
}

// Phi aliases across branches (both assign f to io.Closer) must merge carrying preds.
func SafeOpenPhiAliases(path string, cond bool) (io.Closer, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	var c io.Closer
	if cond {
		c = f
	} else {
		c = f
	}
	return c, nil
}

// Phi established before the err == nil check must preserve its carrying mask.
func SafeOpenPhiBeforeErrCheck(path string, cond bool) (*os.File, error) {
	f, err := os.Open(path)
	var out *os.File
	if cond {
		out = f
	} else {
		out = f
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Helper exhausting sql.Rows via Next() + Err() implicitly releases rows.
func drainRows(rows *sql.Rows) error {
	for rows.Next() {
	}
	return rows.Err()
}

func SafeQueryExhaustedInHelper(db *sql.DB, q string) error {
	rows, err := db.Query(q)
	if err != nil {
		return err
	}
	return drainRows(rows)
}

// Correlated branches: closing on b and returning on b cannot both fail/succeed.
func SafeOpenCorrelatedBranches(path string, b bool) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if b {
		f.Close()
	}
	if b {
		return nil, os.ErrInvalid
	}
	return f, nil
}

// Unknown handoff on one branch (channel send) must use path-specific fix advice.
func LeakOpenUnknownHandoff(path string, fail bool, ch chan<- *os.File) error {
	f, err := os.Open(path) // want "call Close before returning on this path"
	if err != nil {
		return err
	}
	if fail {
		return os.ErrInvalid
	}
	ch <- f
	return nil
}
`)
}

func TestHTTPBodyOwnershipTransfer(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleHTTPBodyLeak, `package p

import (
	"errors"
	"net/http"
)

func FetchLeakOnBadStatus(url string) (*http.Response, error) {
	resp, err := http.Get(url) // want "close resp.Body before returning on this path"
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("bad status")
	}
	return resp, nil
}

func FetchLeakUnknownHandoff(url string, fail bool, ch chan<- *http.Response) error {
	resp, err := http.Get(url) // want "close resp.Body before returning on this path"
	if err != nil {
		return err
	}
	if fail {
		return errors.New("fail")
	}
	ch <- resp
	return nil
}

func SafeFetchCorrelatedBranches(url string, b bool) (*http.Response, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	if b {
		resp.Body.Close()
	}
	if b {
		return nil, errors.New("bad")
	}
	return resp, nil
}

func SafeFetchCloseOnBadStatus(url string) (*http.Response, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, errors.New("bad status")
	}
	return resp, nil
}

func SafeFetchReturnAlways(url string) (*http.Response, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	return resp, nil
}
`)
}

func TestOpenInRootAndBoundCloseLeaks(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleResourceLeak, `package p

import (
	"errors"
	"io"
	"os"
)

// --- Positives ---

func LeakOpenInRoot(dir, name string) error {
	f, err := os.OpenInRoot(dir, name) // want "the file from OpenInRoot is not closed"
	if err != nil {
		return err
	}
	_, err = io.ReadAll(f)
	return err
}

func LeakBoundMethodEarlyReturn(path string, fail bool) error {
	f, err := os.Open(path) // want "the file from Open is not closed"
	if err != nil {
		return err
	}
	closer := f.Close
	if fail {
		return errors.New("early")
	}
	defer closer()
	_, err = io.ReadAll(f)
	return err
}

func LeakUnusedBoundMethod(path string) error {
	f, err := os.Open(path) // want "the file from Open is not closed"
	if err != nil {
		return err
	}
	_ = f.Close
	_, err = io.ReadAll(f)
	return err
}

// Early return before an unconditional defer-closure helper gets defer-Close
// advice (proving the defer closure was classified as a release, not unknown).
func LeakEarlyBeforeDeferClosureHelper(path string, fail bool) error {
	f, err := os.Open(path) // want "call defer Close after the error check"
	if err != nil {
		return err
	}
	if fail {
		return errors.New("early")
	}
	defer func() {
		closeFileHelper(f)
	}()
	_, err = io.ReadAll(f)
	return err
}

// Early return before a conditional defer-closure helper keeps path-specific
// advice (the conditional closure is NOT misclassified as an unconditional release).
func LeakEarlyBeforeConditionalDeferClosureHelper(path string, fail, flag bool) error {
	f, err := os.Open(path) // want "call Close before returning on this path"
	if err != nil {
		return err
	}
	if fail {
		return errors.New("early")
	}
	defer func() {
		if flag {
			closeFileHelper(f)
		}
	}()
	_, err = io.ReadAll(f)
	return err
}

// Calling Close on io.NopCloser(f) does not close f.
func LeakBorrowedNopCloserBoundClose(path string) error {
	f, err := os.Open(path) // want "the file from Open is not closed"
	if err != nil {
		return err
	}
	nc := io.NopCloser(f)
	closer := nc.Close
	defer closer()
	_, err = io.ReadAll(nc)
	return err
}

// --- Negatives ---

func SafeOpenInRootDefer(dir, name string) error {
	f, err := os.OpenInRoot(dir, name)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.ReadAll(f)
	return err
}

// Bound method value defer (closer := f.Close; defer closer()) is recognized as a release.
func SafeBoundMethodDefer(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	closer := f.Close
	defer closer()
	_, err = io.ReadAll(f)
	return err
}

// Complementary integer conditions close on every feasible path.
func SafeBoundMethodComplementaryCond(path string, n int) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	closer := f.Close
	if n > 0 {
		defer closer()
	}
	_, _ = f.Stat()
	if n <= 0 {
		_ = closer()
	}
	return nil
}

func SafeBoundMethodMultiCall(path string, fast bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	closer := f.Close
	if fast {
		return closer()
	}
	_, err = io.ReadAll(f)
	_ = closer()
	return err
}

func SafeBoundMethodEscape(path string, register func(func() error)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	register(f.Close)
	_, err = io.ReadAll(f)
	return err
}

func closeFileHelper(f *os.File) {
	if f != nil {
		_ = f.Close()
	}
}

// Defer closure calling a same-package release helper.
func SafeDeferClosureHelper(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() {
		closeFileHelper(f)
	}()
	_, err = io.ReadAll(f)
	return err
}
`)

	runRule(t, report.RuleHTTPBodyLeak, `package p

import (
	"errors"
	"io"
	"net/http"
)

func LeakHTTPBoundCloseEarlyReturn(url string, fail bool) error {
	resp, err := http.Get(url) // want "HTTP response body"
	if err != nil {
		return err
	}
	closer := resp.Body.Close
	if fail {
		return errors.New("early")
	}
	defer closer()
	_, err = io.ReadAll(resp.Body)
	return err
}

func LeakHTTPUnusedBoundClose(url string) error {
	resp, err := http.Get(url) // want "HTTP response body"
	if err != nil {
		return err
	}
	_ = resp.Body.Close
	_, err = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return err
}

func SafeHTTPBoundCloseDefer(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	closer := resp.Body.Close
	defer closer()
	_, err = io.ReadAll(resp.Body)
	return err
}

func SafeHTTPBoundCloseEscape(url string, register func(func() error)) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	register(resp.Body.Close)
	_, err = io.ReadAll(resp.Body)
	return err
}
`)
}

// The close of a database also closes the statements that it made.
func TestStatementOfClosedDatabase(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleResourceLeak, `package p

import "database/sql"

type store struct{ get, set *sql.Stmt }

func open(db *sql.DB) (*store, error) {
	get, err := db.Prepare("SELECT 1") // want "the prepared statement from Prepare is not closed"
	if err != nil {
		return nil, err
	}
	set, err := db.Prepare("SELECT 2")
	if err != nil {
		return nil, err
	}
	return &store{get, set}, nil
}

func ping(db *sql.DB, err error) error {
	db.Ping()
	return err
}

func pings(db *sql.DB) (*store, error) {
	get, err := db.Prepare("SELECT 1") // want "the prepared statement from Prepare is not closed"
	if err != nil {
		return nil, err
	}
	set, err := db.Prepare("SELECT 2")
	if err != nil {
		return nil, ping(db, err)
	}
	return &store{get, set}, nil
}

func closeWith(db *sql.DB, err error) error {
	db.Close()
	return err
}

func SafeHelper() (*store, error) {
	db, err := sql.Open("x", "y")
	if err != nil {
		return nil, err
	}
	get, err := db.Prepare("SELECT 1")
	if err != nil {
		return nil, closeWith(db, err)
	}
	set, err := db.Prepare("SELECT 2")
	if err != nil {
		return nil, closeWith(db, err)
	}
	return &store{get, set}, nil
}

func SafeDefer() error {
	db, err := sql.Open("x", "y")
	if err != nil {
		return err
	}
	defer db.Close()
	get, err := db.Prepare("SELECT 1")
	if err != nil {
		return err
	}
	_, err = get.Exec()
	return err
}

func closeIf(db *sql.DB, err error) error {
	if err != nil {
		db.Close()
	}
	return err
}

// A helper that closes the database only for an error counts as a close.
func SafeConditionalHelper() (*store, error) {
	db, err := sql.Open("x", "y")
	if err != nil {
		return nil, err
	}
	get, err := db.Prepare("SELECT 1")
	if err != nil {
		return nil, closeIf(db, err)
	}
	set, err := db.Prepare("SELECT 2")
	if err != nil {
		return nil, closeIf(db, err)
	}
	return &store{get, set}, nil
}

// The close of a database does not end a result set that is in use.
func Rows() error {
	db, err := sql.Open("x", "y")
	if err != nil {
		return err
	}
	defer db.Close()
	rows, err := db.Query("SELECT 1") // want "the result set from Query is not closed"
	if err != nil {
		return err
	}
	var n int
	return rows.Scan(&n)
}
`)
}

func TestNilCheckOfCapturedResource(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleResourceLeak, `package p

import (
	"errors"
	"os"
)

// The function returns early only if each os.Open failed.
func SafeFirst(names []string) func() {
	var file *os.File
	for _, name := range names {
		f, err := os.Open(name)
		if err == nil {
			file = f
			break
		}
	}
	if file == nil {
		return nil
	}
	return func() { file.Close() }
}

func SafeOwned(name string, in *os.File) error {
	var owned *os.File
	if in == nil {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		in, owned = f, f
	}
	if owned != nil {
		defer func() { _ = owned.Close() }()
	}
	_, err := in.Stat()
	return err
}

// The variable is nil if keep is false, and the file is then open.
func Kept(name string, keep bool) (func(), error) {
	var file *os.File
	f, err := os.Open(name) // want "the file from Open is not closed"
	if err != nil {
		return nil, err
	}
	if keep {
		file = f
	}
	if file == nil {
		return nil, errors.New("not kept")
	}
	return func() { file.Close() }, nil
}
`)
}

// TestResourceOfFailedOpen tests conditions that tell that there is no resource, and a
// variable that keeps it.
func TestResourceOfFailedOpen(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleResourceLeak, `package p

import (
	"errors"
	"net"
	"os"
)

func SafeFound(name string, retry bool) error {
	f, err := os.Open(name)
	var target *os.PathError
	if err != nil && errors.As(err, &target) && target.Timeout() {
		return err
	}
	if retry && target != nil && target.Op == "open" {
		return nil
	}
	if err != nil {
		return err
	}
	return f.Close()
}

func LeakOtherTarget(name string, other error) error {
	f, err := os.Open(name) // want "the file from Open is not closed"
	if err != nil {
		return err
	}
	var target *os.PathError
	if errors.As(other, &target) {
		return other
	}
	return f.Close()
}

func LeakLoop(names []string) error {
	var target *os.PathError
	for _, name := range names {
		f, err := os.Open(name) // want "the file from Open is not closed"
		if errors.As(err, &target) && target.Timeout() {
			continue
		}
		if err == nil && target != nil {
			return nil
		}
		f.Close()
	}
	return nil
}

func SafeAs(name string) error {
	f, err := os.Open(name)
	var target *os.PathError
	if errors.As(err, &target) || errors.Is(err, os.ErrClosed) {
		return nil
	}
	if err != nil {
		return err
	}
	return f.Close()
}

var testOpenFail, dryRun bool

func SafeTestFlag(name string) error {
	f, err := os.Open(name)
	if err != nil || testOpenFail {
		return err
	}
	return f.Close()
}

func SetDryRun(on bool) { dryRun = on }

func LeakFlag(name string) error {
	f, err := os.Open(name) // want "the file from Open is not closed"
	if err != nil || dryRun {
		return err
	}
	return f.Close()
}

type server struct{ ln *net.Listener }

func (s *server) set(ln net.Listener) { s.ln = &ln }

func (s *server) SafeSet(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	s.set(ln)
	return nil
}
`)
}

// TestLeakAfterLittleText checks the return statement in the text of a finding: a short text for a bufio.Writer waits in the buffer, so the
// first error comes from a loop or from Flush.
func TestLeakAfterLittleText(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleResourceLeak, `package p

import (
	"bufio"
	"encoding/binary"
	"os"
)

func save(name string, sizes []uint16) error {
	f, err := os.Create(name) // want "is not closed if the function returns at p.go:24"
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	if _, err = w.WriteString("ABCD"); err != nil {
		return err
	}
	for _, size := range sizes {
		if err = binary.Write(w, binary.LittleEndian, size); err != nil {
			return err
		}
	}
	if err = w.Flush(); err != nil {
		return err
	}
	return f.Close()
}
`)
}
