package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestIterationError checks a loop over a result set without a check of its error.
func TestIterationError(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleIterationError, `package p

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os/exec"
)

func Bad(db *sql.DB) ([]string, error) {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() { // want "Next also gives false if the read fails or its context ends"
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, nil
}

func scan(rows *sql.Rows) (name string) {
	if rows.Err() != nil {
		return ""
	}
	rows.Scan(&name)
	return name
}

// BadHelper examines the error only while the loop runs.
func BadHelper(db *sql.DB) (names []string) {
	rows, _ := db.Query("SELECT name FROM users")
	defer func() { rows.Close() }()
	for rows.Next() { // want "Next also gives false"
		names = append(names, scan(rows))
	}
	return names
}

type result struct{ *sql.Rows }

func query(db *sql.DB) *result {
	rows, _ := db.Query("SELECT name FROM users")
	return &result{rows}
}

func BadEmbedded(db *sql.DB) (n int) {
	rows := query(db)
	defer rows.Close()
	for rows.Next() { // want "Next also gives false"
		n++
	}
	return n
}

type cursor interface {
	Next(ctx context.Context) bool
	Decode(any) error
	Err() error
}

func BadCursor(ctx context.Context, find func() (cursor, error)) (n int) {
	c, err := find()
	if err != nil {
		return 0
	}
	for c.Next(ctx) { // want "Next also gives false"
		c.Decode(&n)
	}
	return n
}

// BadBefore examines only the error of the start of the query.
func BadBefore(db *sql.DB) (n int, err error) {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return 0, err
	}
	if rows.Err() != nil {
		return 0, rows.Err()
	}
	for rows.Next() { // want "Next also gives false"
		n++
	}
	return n, nil
}

func queryWith(db *sql.DB) (*sql.Rows, func(), error) { return nil, nil, nil }

func BadSecondResult(db *sql.DB) func() {
	rows, cancel, _ := queryWith(db)
	for rows.Next() { // want "Next also gives false"
	}
	return cancel
}

func BadReader(cmd *exec.Cmd) {
	out, _ := cmd.StdoutPipe()
	var r io.Reader = out
	cmd.Start()
	s := bufio.NewScanner(r)
	for s.Scan() { // want "the command then waits forever"
		fmt.Println(s.Text())
	}
}

func Next(rows *sql.Rows) bool { return false }

func GoodFunction(db *sql.DB) {
	rows, _ := db.Query("SELECT name FROM users")
	for Next(rows) {
	}
}

func GoodMethodValue(db *sql.DB) error {
	rows, _ := db.Query("SELECT name FROM users")
	check := rows.Err
	for rows.Next() {
	}
	return check()
}

func finishAny[T interface{ Err() error }](it T) error { return it.Err() }

func GoodGeneric(db *sql.DB) error {
	rows, _ := db.Query("SELECT name FROM users")
	for rows.Next() {
	}
	return finishAny(rows)
}

func GoodDeferredInLoop(db *sql.DB) (err error) {
	for range 3 {
		rows, _ := db.Query("SELECT name FROM users")
		for rows.Next() {
			defer func() { err = rows.Err() }()
		}
	}
	return nil
}

func GoodCheck(db *sql.DB) (n int, err error) {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	for rows.Next() {
		n++
	}
	return n, rows.Err()
}

func GoodDeferred(db *sql.DB) (n int, err error) {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return 0, err
	}
	defer func() {
		rows.Close()
		if err == nil {
			err = rows.Err()
		}
	}()
	for rows.Next() {
		n++
	}
	return n, nil
}

func finish(rows *sql.Rows) error {
	rows.Close()
	return rows.Err()
}

func GoodHelper(db *sql.DB) (n int, err error) {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		n++
	}
	return n, finish(rows)
}

// GoodCaller gives the error to its caller.
func GoodCaller(rows *sql.Rows) (n int) {
	for rows.Next() {
		n++
	}
	return n
}

func GoodReturned(db *sql.DB) (*sql.Rows, int) {
	rows, _ := db.Query("SELECT name FROM users")
	n := 0
	for rows.Next() {
		n++
	}
	return rows, n
}

// GoodFirst reads only one row.
func GoodFirst(db *sql.DB) (name string) {
	rows, _ := db.Query("SELECT name FROM users")
	defer rows.Close()
	if rows.Next() {
		rows.Scan(&name)
	}
	return name
}

func BadCommand(cmd *exec.Cmd) {
	out, _ := cmd.StdoutPipe()
	cmd.Start()
	s := bufio.NewScanner(out)
	for s.Scan() { // want "the command then waits forever"
		fmt.Println(s.Text())
	}
	cmd.Wait()
}

func BadBody(resp *http.Response) (lines []string) {
	s := bufio.NewScanner(resp.Body)
	for s.Scan() { // want "the function then uses only a part of the response"
		lines = append(lines, s.Text())
	}
	return lines
}

func GoodLimit(cmd *exec.Cmd) {
	out, _ := cmd.StdoutPipe()
	cmd.Start()
	s := bufio.NewScanner(out)
	s.Buffer(nil, 1<<30)
	for s.Scan() {
		fmt.Println(s.Text())
	}
	cmd.Wait()
}

// GoodDrained reads the rest of the output, so the command does not wait.
func GoodDrained(cmd *exec.Cmd) {
	out, _ := cmd.StdoutPipe()
	cmd.Start()
	s := bufio.NewScanner(out)
	for s.Scan() {
		fmt.Println(s.Text())
	}
	io.Copy(io.Discard, out)
	cmd.Wait()
}

func GoodDrainedAtEnd(cmd *exec.Cmd) {
	out, _ := cmd.StdoutPipe()
	defer cmd.Wait()
	defer func() { io.Copy(io.Discard, out) }()
	cmd.Start()
	s := bufio.NewScanner(out)
	for s.Scan() {
		fmt.Println(s.Text())
	}
}

// GoodRunes gets parts of at most 4 bytes.
func GoodRunes(cmd *exec.Cmd) {
	out, _ := cmd.StdoutPipe()
	cmd.Start()
	s := bufio.NewScanner(out)
	s.Split(bufio.ScanRunes)
	for s.Scan() {
		fmt.Println(s.Text())
	}
	cmd.Wait()
}

func BadWords(cmd *exec.Cmd) {
	out, _ := cmd.StdoutPipe()
	defer out.Close()
	cmd.Start()
	s := bufio.NewScanner(out)
	s.Split(bufio.ScanWords)
	for s.Scan() { // want "the command then waits forever"
		fmt.Println(s.Text())
	}
	cmd.Wait()
}

func BadClosedLater(cmd *exec.Cmd) {
	out, _ := cmd.StdoutPipe()
	defer closeQuietly(out)
	cmd.Start()
	s := bufio.NewScanner(out)
	for s.Scan() { // want "the command then waits forever"
		fmt.Println(s.Text())
	}
	cmd.Wait()
}

func closeQuietly(c io.Closer) { _ = c.Close() }

func BadSomeBytes(cmd *exec.Cmd, bytes bool) {
	out, _ := cmd.StdoutPipe()
	cmd.Start()
	s := bufio.NewScanner(out)
	if bytes {
		s.Split(bufio.ScanBytes)
	}
	for s.Scan() { // want "the command then waits forever"
		fmt.Println(s.Text())
	}
	cmd.Wait()
}

func BadBodyLimit(resp *http.Response) (n int) {
	s := bufio.NewScanner(resp.Body)
	s.Buffer(nil, 1<<30)
	for s.Scan() { // want "gives false if the connection fails, and the function then uses only a part of the response"
		n++
	}
	return n
}

func GoodBody(resp *http.Response) error {
	s := bufio.NewScanner(resp.Body)
	for s.Scan() {
		fmt.Println(s.Text())
	}
	return s.Err()
}

func GoodScanner(r io.Reader) {
	s := bufio.NewScanner(r)
	for s.Scan() {
		fmt.Println(s.Text())
	}
}

var errNoRow = errors.New("no row")

// GoodOne returns an error if the read of the only row fails.
func GoodOne(db *sql.DB) (oldest int, err error) {
	rows, err := db.Query("SELECT time FROM users ORDER BY time LIMIT 1")
	if err != nil {
		return 0, err
	}
	found := false
	for rows.Next() {
		rows.Scan(&oldest)
		found = true
	}
	if !found {
		return 0, errNoRow
	}
	return oldest, nil
}

// BadOneNone gives a success for a failure before the only row.
func BadOneNone(db *sql.DB) (oldest int, err error) {
	rows, err := db.Query("SELECT time FROM users ORDER BY time LIMIT 1;")
	if err != nil {
		return 0, err
	}
	for rows.Next() { // want "Next also gives false"
		rows.Scan(&oldest)
	}
	return oldest, nil
}

// BadLast can give a row that is not the last one.
func BadLast(db *sql.DB) (newest int, err error) {
	rows, err := db.Query("SELECT time FROM users ORDER BY time")
	if err != nil {
		return 0, err
	}
	found := false
	for rows.Next() { // want "Next also gives false"
		rows.Scan(&newest)
		found = true
	}
	if !found {
		return 0, errNoRow
	}
	return newest, nil
}

func BadLimitInComment(db *sql.DB) (oldest int, err error) {
	rows, _ := db.Query("SELECT time FROM users -- not LIMIT 1")
	found := false
	for rows.Next() { // want "Next also gives false"
		rows.Scan(&oldest)
		found = true
	}
	if !found {
		return 0, errNoRow
	}
	return oldest, nil
}

// GoodSearch finds the row in the loop. Each end of the loop is a failure.
func GoodSearch(db *sql.DB, id int) (name string, err error) {
	rows, err := db.Query("SELECT id, name FROM users")
	if err != nil {
		return "", err
	}
	defer rows.Close()
	for rows.Next() {
		var other int
		if err := rows.Scan(&other, &name); err != nil {
			return "", err
		}
		if other == id {
			return name, nil
		}
	}
	return "", fmt.Errorf("no user %d", id)
}

// BadSearch loses its error, because the deferred function removes it.
func BadSearch(db *sql.DB, id int) (err error) {
	rows, _ := db.Query("SELECT id FROM users")
	defer func() { err = nil }()
	for rows.Next() { // want "Next also gives false"
		var other int
		if rows.Scan(&other); other == id {
			return nil
		}
	}
	return errNoRow
}

func GoodStop(db *sql.DB, id int) {
	rows, _ := db.Query("SELECT id FROM users")
	for rows.Next() {
		var other int
		if rows.Scan(&other); other == id {
			return
		}
	}
	log.Fatalf("no user %d", id)
}

// BadCommandError waits for the command before it gives the error.
func BadCommandError(cmd *exec.Cmd) error {
	out, _ := cmd.StdoutPipe()
	cmd.Start()
	s := bufio.NewScanner(out)
	for s.Scan() { // want "the command then waits forever"
		if s.Text() == "ready" {
			return nil
		}
	}
	cmd.Wait()
	return errors.New("not ready")
}
`)
}
