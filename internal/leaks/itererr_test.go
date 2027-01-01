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
	"strconv"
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
		fmt.Println("a row")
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

var (
	errNotFound = errors.New("not found")
	errInTable  = errors.New("in table")
	ErrNoUser   = errors.New("no user")
)

var statusOf = map[error]int{errInTable: 404}

type missingError struct{ id int }

func (*missingError) Error() string { return "missing" }

type otherError struct{}

func (*otherError) Error() string { return "other" }

var errDead = errors.New("dead")

func dead(err error) bool {
	if false {
		return errors.Is(err, errDead)
	}
	return false
}

func status(err error) int {
	var missing *missingError
	if errors.Is(err, errNotFound) || errors.As(err, &missing) {
		return 404
	}
	return statusOf[err]
}

func notFound(id int) error { return fmt.Errorf("user %d: %w", id, errNotFound) }

type store struct {
	ids     []int
	current int
	last    struct{ id int }
}

func save(id int) error {
	_, err := fmt.Println(id)
	return err
}

// name only calculates its result.
func name(id int) string { return "user " + strconv.Itoa(id) }

var total int

func BadCompared(ctx context.Context, tx *sql.Tx, db *sql.DB) (id int, err error) {
	rows, err := db.Query("SELECT id FROM users LIMIT 1")
	if err != nil {
		return 0, err
	}
	found := false
	for rows.Next() { // want "reports a failure of the read as errNotFound"
		rows.Scan(&id)
		found = true
	}
	if !found {
		return 0, errNotFound
	}
	return id, nil
}

func BadComparedContext(ctx context.Context, tx *sql.Tx, db *sql.DB) (id int, err error) {
	rows, err := db.QueryContext(ctx, "SELECT id FROM users LIMIT 1")
	if err != nil {
		return 0, err
	}
	found := false
	for rows.Next() { // want "reports a failure of the read as errNotFound"
		rows.Scan(&id)
		found = true
	}
	if !found {
		return 0, errNotFound
	}
	return id, nil
}

func BadComparedTx(ctx context.Context, tx *sql.Tx, db *sql.DB) (id int, err error) {
	rows, err := tx.Query("SELECT id FROM users LIMIT 1")
	if err != nil {
		return 0, err
	}
	found := false
	for rows.Next() { // want "reports a failure of the read as errNotFound"
		rows.Scan(&id)
		found = true
	}
	if !found {
		return 0, errNotFound
	}
	return id, nil
}

func BadComparedUnion(ctx context.Context, tx *sql.Tx, db *sql.DB) (id int, err error) {
	rows, err := db.Query("SELECT id FROM a UNION SELECT id FROM b LIMIT 1")
	if err != nil {
		return 0, err
	}
	found := false
	for rows.Next() { // want "reports a failure of the read as errNotFound"
		rows.Scan(&id)
		found = true
	}
	if !found {
		return 0, errNotFound
	}
	return id, nil
}

func BadWrapped(ctx context.Context, tx *sql.Tx, db *sql.DB) (id int, err error) {
	rows, err := db.Query("SELECT id FROM users LIMIT 1")
	if err != nil {
		return 0, err
	}
	found := false
	for rows.Next() { // want "reports a failure of the read as errNotFound"
		rows.Scan(&id)
		found = true
	}
	if !found {
		return 0, notFound(id)
	}
	return id, nil
}

func BadExported(ctx context.Context, tx *sql.Tx, db *sql.DB) (id int, err error) {
	rows, err := db.Query("SELECT id FROM users LIMIT 1")
	if err != nil {
		return 0, err
	}
	found := false
	for rows.Next() { // want "reports a failure of the read as ErrNoUser"
		rows.Scan(&id)
		found = true
	}
	if !found {
		return 0, ErrNoUser
	}
	return id, nil
}

func BadStandard(ctx context.Context, tx *sql.Tx, db *sql.DB) (id int, err error) {
	rows, err := db.Query("SELECT id FROM users LIMIT 1")
	if err != nil {
		return 0, err
	}
	found := false
	for rows.Next() { // want "reports a failure of the read as ErrNoRows"
		rows.Scan(&id)
		found = true
	}
	if !found {
		return 0, sql.ErrNoRows
	}
	return id, nil
}

func BadInTable(ctx context.Context, tx *sql.Tx, db *sql.DB) (id int, err error) {
	rows, err := db.Query("SELECT id FROM users LIMIT 1")
	if err != nil {
		return 0, err
	}
	found := false
	for rows.Next() { // want "reports a failure of the read as errInTable"
		rows.Scan(&id)
		found = true
	}
	if !found {
		return 0, errInTable
	}
	return id, nil
}

func BadType(ctx context.Context, tx *sql.Tx, db *sql.DB) (id int, err error) {
	rows, err := db.Query("SELECT id FROM users LIMIT 1")
	if err != nil {
		return 0, err
	}
	found := false
	for rows.Next() { // want "reports a failure of the read as missingError"
		rows.Scan(&id)
		found = true
	}
	if !found {
		return 0, &missingError{id}
	}
	return id, nil
}

func GoodOtherType(ctx context.Context, tx *sql.Tx, db *sql.DB) (id int, err error) {
	rows, err := db.Query("SELECT id FROM users LIMIT 1")
	if err != nil {
		return 0, err
	}
	found := false
	for rows.Next() {
		rows.Scan(&id)
		found = true
	}
	if !found {
		return 0, &otherError{}
	}
	return id, nil
}

func GoodText(ctx context.Context, tx *sql.Tx, db *sql.DB) (id int, err error) {
	rows, err := db.Query("SELECT id FROM users LIMIT 1")
	if err != nil {
		return 0, err
	}
	found := false
	for rows.Next() {
		rows.Scan(&id)
		found = true
	}
	if !found {
		return 0, fmt.Errorf("find: %v", errNotFound)
	}
	return id, nil
}

func GoodDead(db *sql.DB) (id int, err error) {
	rows, err := db.Query("SELECT id FROM users LIMIT 1")
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		err := rows.Scan(&id)
		return id, err
	}
	return 0, errDead
}

func (l *store) BadField(db *sql.DB, wanted int, ch chan int, m map[int]bool) error {
	rows, err := db.Query("SELECT id FROM users")
	if err != nil {
		return err
	}
	var ids []int
	for rows.Next() { // want "uses only a part of the result"
		var id int
		if err := rows.Scan(&id); err != nil {
			return err
		}
		if id == wanted {
			l.current = id
			return nil
		}
		ids = append(ids, id)
	}
	l.ids = ids
	return errors.New("not found")
}

func (l *store) BadScan(db *sql.DB, wanted int, ch chan int, m map[int]bool) error {
	rows, err := db.Query("SELECT id FROM users")
	if err != nil {
		return err
	}
	
	for rows.Next() { // want "uses only a part of the result"
		var id int
		if err := rows.Scan(&id); err != nil {
			return err
		}
		if id == wanted {
			l.current = id
			return nil
		}
		rows.Scan(&l.last.id)
	}
	
	return errors.New("not found")
}

func (l *store) BadMap(db *sql.DB, wanted int, ch chan int, m map[int]bool) error {
	rows, err := db.Query("SELECT id FROM users")
	if err != nil {
		return err
	}
	
	for rows.Next() { // want "uses only a part of the result"
		var id int
		if err := rows.Scan(&id); err != nil {
			return err
		}
		if id == wanted {
			l.current = id
			return nil
		}
		m[id] = true
	}
	
	return errors.New("not found")
}

func (l *store) BadSend(db *sql.DB, wanted int, ch chan int, m map[int]bool) error {
	rows, err := db.Query("SELECT id FROM users")
	if err != nil {
		return err
	}
	
	for rows.Next() { // want "uses only a part of the result"
		var id int
		if err := rows.Scan(&id); err != nil {
			return err
		}
		if id == wanted {
			l.current = id
			return nil
		}
		ch <- id
	}
	
	return errors.New("not found")
}

func (l *store) BadCall(db *sql.DB, wanted int, ch chan int, m map[int]bool) error {
	rows, err := db.Query("SELECT id FROM users")
	if err != nil {
		return err
	}
	
	for rows.Next() { // want "uses only a part of the result"
		var id int
		if err := rows.Scan(&id); err != nil {
			return err
		}
		if id == wanted {
			l.current = id
			return nil
		}
		save(id)
	}
	
	return errors.New("not found")
}

func (l *store) BadVariable(db *sql.DB, wanted int, ch chan int, m map[int]bool) error {
	rows, err := db.Query("SELECT id FROM users")
	if err != nil {
		return err
	}
	
	for rows.Next() { // want "uses only a part of the result"
		var id int
		if err := rows.Scan(&id); err != nil {
			return err
		}
		if id == wanted {
			l.current = id
			return nil
		}
		total++
	}
	
	return errors.New("not found")
}

func (l *store) BadAlias(db *sql.DB, wanted int, ch chan int, m map[int]bool) error {
	rows, err := db.Query("SELECT id FROM users")
	if err != nil {
		return err
	}
	ids := make([]int, 1); l.ids = ids
	for rows.Next() { // want "uses only a part of the result"
		var id int
		if err := rows.Scan(&id); err != nil {
			return err
		}
		if id == wanted {
			l.current = id
			return nil
		}
		ids[0] = id
	}
	
	return errors.New("not found")
}

func (l *store) BadLiteral(db *sql.DB, wanted int, ch chan int, m map[int]bool) error {
	rows, err := db.Query("SELECT id FROM users")
	if err != nil {
		return err
	}
	n := 0; defer func() { total = n }()
	for rows.Next() { // want "uses only a part of the result"
		var id int
		if err := rows.Scan(&id); err != nil {
			return err
		}
		if id == wanted {
			l.current = id
			return nil
		}
		n += id
	}
	
	return errors.New("not found")
}

func (l *store) BadSentinel(db *sql.DB, wanted int, ch chan int, m map[int]bool) error {
	rows, err := db.Query("SELECT id FROM users")
	if err != nil {
		return err
	}
	
	for rows.Next() { // want "reports a failure of the read as errNotFound"
		var id int
		if err := rows.Scan(&id); err != nil {
			return err
		}
		if id == wanted {
			l.current = id
			return nil
		}
		
	}
	
	return errNotFound
}

func (l *store) GoodLocal(db *sql.DB, wanted int, ch chan int, m map[int]bool) error {
	rows, err := db.Query("SELECT id FROM users")
	if err != nil {
		return err
	}
	var ids []int; seen := make(map[int]bool)
	for rows.Next() {
		var id int
		if err := rows.Scan(&id); err != nil {
			return err
		}
		if id == wanted {
			l.current = id
			return nil
		}
		ids, seen[id] = append(ids, id), true; log.Println(name(id))
	}
	log.Println(len(ids))
	return errors.New("not found")
}

func (l *store) GoodNotFound(db *sql.DB, wanted int, ch chan int, m map[int]bool) error {
	rows, err := db.Query("SELECT id FROM users")
	if err != nil {
		return err
	}
	
	for rows.Next() {
		var id int
		if err := rows.Scan(&id); err != nil {
			return err
		}
		if id == wanted {
			l.current = id
			return nil
		}
		
	}
	
	return errors.New("not found")
}

// The caller takes a part of the rows as all of them. A check shows that err is nil.
func BadNamedNil(db *sql.DB) (names []string, err error) {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return nil, err
	}
	for rows.Next() { // want "Next also gives false"
		var name string
		if err = rows.Scan(&name); err != nil {
			err = nil
		}
		names = append(names, name)
	}
	return
}

func GoodOnlyLog(db *sql.DB, wanted string)  {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return
	}
	defer rows.Close()
	var names []string
	n := 0
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			log.Println(err)
			continue
		}
		names = append(names, name)
	}
	if len(names) > 0 {
		log.Printf("removes %v", names)
	} else {
		log.Println("nothing")
	}
	_, _ = n, names
	return
}

func GoodCountLog(db *sql.DB, wanted string) error {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return nil
	}
	defer rows.Close()
	var names []string
	n := 0
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			log.Println(err)
			continue
		}
		n++; log.Println(name)
	}
	log.Println(n)
	_, _ = n, names
	return nil
}

func BadInsertLog(db *sql.DB, query string, ids []int) error {
	rows, err := db.Query("INSERT INTO users (name) VALUES (1) RETURNING name")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() { // want "Next also gives false"
		var name string
		if err := rows.Scan(&name); err != nil {
			log.Println(err)
			continue
		}
		log.Println(name)
	}
	return nil
}

func BadAnyLog(db *sql.DB, query string, ids []int) error {
	rows, err := db.Query(query)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() { // want "Next also gives false"
		var name string
		if err := rows.Scan(&name); err != nil {
			log.Println(err)
			continue
		}
		log.Println(name)
	}
	return nil
}

func GoodSelectEnd(db *sql.DB, query string, ids []int) error {
	rows, err := db.Query(" select name FROM users; ")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			log.Println(err)
			continue
		}
		log.Println(name)
	}
	return nil
}

func BadTwoLog(db *sql.DB, query string, ids []int) error {
	rows, err := db.Query("SELECT 1; DELETE FROM users RETURNING name")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() { // want "Next also gives false"
		var name string
		if err := rows.Scan(&name); err != nil {
			log.Println(err)
			continue
		}
		log.Println(name)
	}
	return nil
}

func GoodBuiltLog(db *sql.DB, query string, ids []int) error {
	built := "SELECT name FROM users WHERE id IN ("
	for i := range ids {
		built += fmt.Sprintf("$%d,", i+1)
	}
	built = built[:len(built)-1] + ")"
	rows, err := db.Query(built)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			log.Println(err)
			continue
		}
		log.Println(name)
	}
	return nil
}

func BadBuiltLog(db *sql.DB, query string, ids []int) error {
	built := "DELETE name FROM users WHERE id IN ("
	for i := range ids {
		built += fmt.Sprintf("$%d,", i+1)
	}
	built = built[:len(built)-1] + ")"
	rows, err := db.Query(built)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() { // want "Next also gives false"
		var name string
		if err := rows.Scan(&name); err != nil {
			log.Println(err)
			continue
		}
		log.Println(name)
	}
	return nil
}

func BadJoinedLog(db *sql.DB, query string, ids []int) error {
	rows, err := db.Query("SELECT 1;" + query)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() { // want "Next also gives false"
		var name string
		if err := rows.Scan(&name); err != nil {
			log.Println(err)
			continue
		}
		log.Println(name)
	}
	return nil
}

func BadAddedLog(db *sql.DB, query string, ids []int) error {
	added := "SELECT name FROM users"
	if len(ids) > 0 {
		added += "; DELETE FROM users"
	}
	rows, err := db.Query(added)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() { // want "Next also gives false"
		var name string
		if err := rows.Scan(&name); err != nil {
			log.Println(err)
			continue
		}
		log.Println(name)
	}
	return nil
}

func GoodFormatLog(db *sql.DB, query string, ids []int) error {
	rows, err := db.Query(fmt.Sprintf("SELECT name FROM users LIMIT %d", len(ids)))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			log.Println(err)
			continue
		}
		log.Println(name)
	}
	return nil
}

func BadCount(db *sql.DB, wanted string) int {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return 0
	}
	defer rows.Close()
	var names []string
	n := 0
	for rows.Next() { // want "Next also gives false"
		var name string
		if err := rows.Scan(&name); err != nil {
			log.Println(err)
			continue
		}
		n++
	}
	log.Println(n)
	_, _ = n, names
	return n
}

func BadBranch(db *sql.DB, wanted string) bool {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return false
	}
	defer rows.Close()
	var names []string
	n := 0
	for rows.Next() { // want "Next also gives false"
		var name string
		if err := rows.Scan(&name); err != nil {
			log.Println(err)
			continue
		}
		names = append(names, name)
	}
	if len(names) > 0 {
		return true
	}
	_, _ = n, names
	return false
}

func BadBranchVariable(db *sql.DB, wanted string) bool {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return false
	}
	defer rows.Close()
	var names []string
	n := 0
	for rows.Next() { // want "Next also gives false"
		var name string
		if err := rows.Scan(&name); err != nil {
			log.Println(err)
			continue
		}
		names = append(names, name)
	}
	found := false
	if len(names) > 0 {
		found = true
	}
	_, _ = n, names
	return found
}

func BadFound(db *sql.DB, wanted string) bool {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return false
	}
	defer rows.Close()
	var names []string
	n := 0
	for rows.Next() { // want "Next also gives false"
		var name string
		if err := rows.Scan(&name); err != nil {
			log.Println(err)
			continue
		}
		if name == wanted {
			return true
		}
	}
	
	_, _ = n, names
	return false
}

func BadExec(db *sql.DB, wanted string)  {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return
	}
	defer rows.Close()
	var names []string
	n := 0
	for rows.Next() { // want "Next also gives false"
		var name string
		if err := rows.Scan(&name); err != nil {
			log.Println(err)
			continue
		}
		names = append(names, name)
	}
	if len(names) > 0 {
		db.Exec("DELETE FROM users")
	}
	_, _ = n, names
	return
}

func BadPointer(db *sql.DB, wanted string)  {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return
	}
	defer rows.Close()
	var names []string
	n := 0
	for rows.Next() { // want "Next also gives false"
		var name string
		if err := rows.Scan(&name); err != nil {
			log.Println(err)
			continue
		}
		names = append(names, name)
	}
	p := &names
	fmt.Println(*p)
	_, _ = n, names
	return
}

func BadInLoop(db *sql.DB, wanted string)  {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return
	}
	defer rows.Close()
	var names []string
	n := 0
	for rows.Next() { // want "Next also gives false"
		var name string
		if err := rows.Scan(&name); err != nil {
			log.Println(err)
			continue
		}
		db.Exec("UPDATE users")
	}
	
	_, _ = n, names
	return
}
`)
}

// TestIterationsOfReplacedBody tests a scanner that reads a body from memory. Its connection cannot fail.
func TestIterationsOfReplacedBody(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleIterationError, `package p

import (
	"bufio"
	"bytes"
	"io"
	"net/http"
)

func Good(url string) (n int, err error) {
	resp, err := http.Get(url)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(data))
	s := bufio.NewScanner(resp.Body)
	for s.Scan() {
		n++
	}
	return n, nil
}

func Bad(url string) (n int, err error) {
	resp, err := http.Get(url)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	resp.Body = io.NopCloser(io.LimitReader(resp.Body, 1<<20))
	s := bufio.NewScanner(resp.Body)
	for s.Scan() { // want "Scan also gives false if the connection fails"
		n++
	}
	return n, nil
}
`)
}
