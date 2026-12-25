package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestUselessRecover(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleUselessRecover, `package p

import "log"

func BadDirect(work func()) {
	defer recover() // want "the statement runs recover itself"
	work()
}

func handle() {
	if r := recover(); r != nil { // want "the code calls this function without defer"
		log.Println(r)
	}
}

func BadNested(work func()) {
	defer func() { handle() }()
	work()
}

func BadStart(work func()) {
	go func() {
		if r := recover(); r != nil { // want "recover works only directly in a deferred function"
			log.Println(r)
		}
		work()
	}()
}

func handleRight() {
	if r := recover(); r != nil {
		log.Println(r)
	}
}

func Good(work func()) {
	defer handleRight()
	work()
}

func quiet() { defer recover() }

// Quiet is for the defer statements of other packages.
func Quiet() { defer recover() }

func BadSend(done chan int) {
	defer recover() // want "the statement runs recover itself"
	done <- 1
}

func BadGo(work func()) {
	defer func() {
		go recover() // want "the statement runs recover itself"
	}()
	work()
}

// GoodEnd runs recover at the end of a deferred function, which stops the panic.
func GoodEnd(work func()) {
	defer func() { defer recover() }()
	defer quiet()
	work()
}

func GoodLiteral(work func()) {
	defer func() {
		if r := recover(); r != nil {
			log.Println(r)
		}
	}()
	work()
}

func GoodBoth() { handleRight() }

func run(cleanup func()) { defer cleanup() }

func passed() { recover() }

func GoodPassed() { run(passed); run(func() { recover() }) }

func Handle() { recover() }

func GoodExported() { Handle() }

type server struct{}

func (server) recover() { recover() }

func (s server) GoodMethod(work func()) {
	defer s.recover()
	work()
}

func (server) stop() {
	recover() // want "always gives nil here"
}

func (s server) BadMethod(work func()) {
	defer func() {
		s.stop()
	}()
	work()
}
`)
}

func TestUnparsedFlag(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleUnparsedFlag, `package main

import (
	"flag"
	"fmt"
)

var debug = *flag.Bool("debug", false, "") // want "the declaration of a package variable runs before flag.Parse"

var level = flag.Int("level", 1, "")

var name = flag.String("name", "", "")

func main() {
	port := *flag.Int("port", 80, "") // want "the program parses the flags only later"
	host := flag.String("host", "", "")
	fmt.Println(*level) // want "always gives the default value"
	flag.Parse()
	fmt.Println(port, *host, *name, *level, debug)
}

var color = flag.String("color", "red", "")

var defaultColor = *color

func isDefaultColor() bool { return *color == defaultColor }

var file = flag.String("file", "", "")

func replaced() {
	text := "a"
	file = &text
	fmt.Println(*file)
	flag.Parse()
}

func custom() bool {
	size := flag.Int("size", 1, "")
	normal := *size
	flag.Parse()
	return *size != normal
}

func each(yield func(string) bool) { yield("a") }

func inBody() {
	for word := range each {
		fmt.Println(word, *name)
	}
}

func again() {
	for {
		host := flag.String("host", "", "")
		flag.Parse()
		fmt.Println(*host)
	}
}

func twoParses() {
	config := flag.String("config", "", "")
	port := flag.String("port", "80", "")
	flag.Parse()
	if *config != "" {
		_ = flag.Set("port", "90")
	}
	flag.Parse()
	fmt.Println(*port)
}
`)
	// Dereferencing an imported global before reading a local flag global must not
	// poison the initialValue cache and hide unparsed-flag findings.
	runRule(t, report.RuleUnparsedFlag, `package main

import (
	"flag"
	"fmt"
	"net/http"
)

var localLevel = flag.Int("level", 1, "")

func readForeign() http.Client {
	return *http.DefaultClient
}

func main() {
	_ = readForeign()
	fmt.Println(*localLevel) // want "always gives the default value"
	flag.Parse()
	fmt.Println(*localLevel)
}
`)
}

func TestEndlessMarshal(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleEndlessMarshal, `package p

import (
	"encoding/json"
	"encoding/xml"
)

type bad struct{ A int }

func (b *bad) MarshalJSON() ([]byte, error) { return json.Marshal(b) } // want "MarshalJSON for this value"

type value struct{ A int }

func (v value) MarshalJSON() ([]byte, error) { return json.Marshal(&v) } // want "MarshalJSON for this value"

type embedded struct{ A int }

func (e embedded) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct { // want "until the stack overflows"
		embedded
		B int
	}{e, 1})
}

type pointer struct{ A int }

// The encoder cannot take the address of the copy, so it does not call the method.
func (p *pointer) MarshalJSON() ([]byte, error) { return json.Marshal(*p) }

type good struct{ A int }

func (g *good) MarshalJSON() ([]byte, error) {
	type plain good
	return json.Marshal((*plain)(g))
}

type goodEmbedded struct{ A int }

func (g goodEmbedded) MarshalJSON() ([]byte, error) {
	type plain goodEmbedded
	return json.Marshal(struct {
		plain
		B int
	}{plain(g), 1})
}

type flagged struct{ Done bool }

func (f *flagged) MarshalJSON() ([]byte, error) {
	if f.Done {
		return []byte("1"), nil
	}
	f.Done = true
	return json.Marshal(f)
}

type renamed struct{ A int }

func (r *renamed) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	if start.Name.Local == "old" {
		start.Name.Local = "new"
		return e.EncodeElement(r, start)
	}
	return nil
}

type attributed struct{ A int }

func (a *attributed) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	start.Attr = append(start.Attr, xml.Attr{})
	return e.EncodeElement(a, start) // want "MarshalXML for this value"
}

type tree struct {
	Next *tree
	Leaf bool
}

func (t *tree) MarshalJSON() ([]byte, error) { return json.Marshal(t.Next) }

type changed struct{ Done bool }

func (c changed) MarshalJSON() ([]byte, error) {
	if c.Done {
		return []byte("1"), nil
	}
	c.Done = true
	return json.Marshal(c)
}

type self struct{ *self }

func (s self) MarshalJSON() ([]byte, error) {
	var x self
	x.self = &x
	return json.Marshal(x)
}

type prepared struct {
	Ready bool
	Items []int
}

func (p *prepared) prepare() { p.Ready = true }

func (p prepared) MarshalJSON() ([]byte, error) {
	if p.Ready {
		return json.Marshal(p.Items)
	}
	p.prepare()
	return json.Marshal(p)
}

type list struct{ Items []int }

func (l list) MarshalJSON() ([]byte, error) {
	if l.Items[0] == 1 {
		return json.Marshal(l.Items)
	}
	l.Items[0] = 1
	return json.Marshal(l)
}

type input struct{ A int }

func (i *input) UnmarshalJSON(data []byte) error { return json.Unmarshal(data, i) } // want "UnmarshalJSON for this value"

type part struct{ A int }

func (p *part) UnmarshalJSON(data []byte) error {
	if data[0] == '[' {
		return json.Unmarshal(data[1:], p)
	}
	return nil
}

type settings struct{ A int }

func (s *settings) UnmarshalYAML(unmarshal func(any) error) error { return unmarshal(s) } // want "UnmarshalYAML for this value"

type goodSettings struct{ A int }

func (s *goodSettings) UnmarshalYAML(unmarshal func(any) error) error {
	type plain goodSettings
	return unmarshal((*plain)(s))
}

type element struct{ A int }

func (e element) MarshalXML(enc *xml.Encoder, start xml.StartElement) error {
	return enc.EncodeElement(e, start) // want "MarshalXML for this value"
}
`)
}

func TestLostBuffer(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleLostBuffer, `package p

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
)

func BadConn(conn net.Conn) {
	for {
		line, err := bufio.NewReader(conn).ReadString('\n') // want "bufio.Reader reads more data than the code uses"
		if err != nil {
			return
		}
		fmt.Println(line)
	}
}

func BadInput() {
	for {
		in := bufio.NewScanner(os.Stdin) // want "bufio.Scanner reads more data than the code uses"
		in.Scan()
		if in.Text() == "quit" {
			return
		}
	}
}

func GoodPrompt() string {
	for {
		fmt.Print("name: ")
		if name, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil || name != "\n" {
			return name
		}
	}
}

type client struct{ conn net.Conn }

func (c *client) BadField() {
	for {
		r := bufio.NewReader(c.conn) // want "this data is lost"
		if _, err := r.ReadBytes('\n'); err != nil {
			return
		}
	}
}

func (c *client) reconnect() { c.conn, _ = net.Dial("tcp", "x") }

func (c *client) GoodReconnect() {
	for {
		c.reconnect()
		if _, err := bufio.NewReader(c.conn).ReadString('\n'); err != nil {
			return
		}
	}
}

func Good(conn net.Conn) {
	r := bufio.NewReader(conn)
	for {
		if _, err := r.ReadString('\n'); err != nil {
			return
		}
	}
}

func GoodEach(conns []net.Conn) {
	for _, conn := range conns {
		bufio.NewReader(conn).ReadString('\n')
	}
}

func GoodFields(clients []*client) {
	for _, c := range clients {
		bufio.NewReader(c.conn).ReadString('\n')
	}
}

func GoodAccept(l net.Listener) {
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		bufio.NewReader(conn).ReadString('\n')
	}
}

func GoodAll(f *os.File) {
	for {
		s := bufio.NewScanner(f)
		for s.Scan() {
			fmt.Println(s.Text())
		}
		f.Seek(0, io.SeekStart)
	}
}

func GoodCommand(cmd *exec.Cmd, words []string) error {
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	for _, word := range words {
		io.WriteString(stdin, word)
		if _, err := bufio.NewReader(stdout).ReadString('\n'); err != nil {
			return err
		}
	}
	return nil
}

func GoodRequests(conn net.Conn) {
	for {
		fmt.Fprintln(conn, "next")
		if _, err := bufio.NewReader(conn).ReadString('\n'); err != nil {
			return
		}
	}
}
`)
}

func TestImpossibleNotFound(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"gorm.io/gorm/gorm.go": `package gorm

import "errors"

var ErrRecordNotFound = errors.New("record not found")

type DB struct{ Error error }

func (db *DB) Where(any, ...any) *DB { return db }
func (db *DB) Find(any) *DB          { return db }
func (db *DB) First(any) *DB         { return db }
func (db *DB) Updates(any) *DB       { return db }
`,
		"github.com/go-redis/redis/v8/redis.go": `package redis

type RedisError string

func (e RedisError) Error() string { return string(e) }

const Nil = RedisError("redis: nil")

type Cmd struct{ err error }

func (c *Cmd) Err() error              { return c.err }
func (c *Cmd) Result() (string, error) { return "", c.err }

type Client struct{}

func (c *Client) Get(string) *Cmd     { return &Cmd{} }
func (c *Client) HGetAll(string) *Cmd { return &Cmd{} }
`,
		"p/p.go": `package p

import (
	"database/sql"
	"errors"
	"log"
	"net/http"

	"github.com/go-redis/redis/v8"
	"gorm.io/gorm"
)

func Bad(db *sql.DB) (bool, error) {
	rows, err := db.Query("SELECT 1")
	if err == sql.ErrNoRows { // want "which gives no error if there is no entry"
		return false, errors.New("unknown user")
	}
	if err != nil {
		return false, err
	}
	defer rows.Close()
	return rows.Next(), rows.Err()
}

func BadIs(db *sql.DB) error {
	_, err := db.Exec("DELETE FROM users")
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) { // want "this check for sql.ErrNoRows never finds a missing entry"
			return err
		}
		return errors.New("no such user")
	}
	return nil
}

func BadReply(w http.ResponseWriter, db *gorm.DB, users *[]string) {
	err := db.Where("id = ?", 1).Find(users).Error
	if errors.Is(err, gorm.ErrRecordNotFound) { // want "the error comes from Find"
		http.Error(w, "missing", 404)
	}
}

func BadRedis(c *redis.Client) error {
	_, err := c.HGetAll("a").Result()
	if err == redis.Nil { // want "the error comes from HGetAll"
		return err
	}
	return nil
}

// GoodUseless has a useless comparison, but the result is right.
func GoodUseless(db *sql.DB) error {
	rows, err := db.Query("SELECT 1")
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	return rows.Close()
}

func reply(status int) error { return nil }

func GoodEmptyReply(db *sql.DB) error {
	if _, err := db.Query("SELECT 1"); err == sql.ErrNoRows {
		return reply(200)
	}
	return nil
}

func GoodEmpty(db *sql.DB) ([]string, error) {
	rows, err := db.Query("SELECT 1")
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	return nil, rows.Close()
}

// GoodDeferred keeps its results in variables, because it has a deferred call.
func GoodDeferred(db *sql.DB) (names []string, err error) {
	rows, failure := db.Query("SELECT 1")
	if errors.Is(failure, sql.ErrNoRows) {
		return names, nil
	}
	if failure != nil {
		return nil, failure
	}
	defer rows.Close()
	return nil, rows.Err()
}

func BadDeferred(db *sql.DB) (names []string, err error) {
	rows, failure := db.Query("SELECT 1")
	if errors.Is(failure, sql.ErrNoRows) { // want "the error comes from Query"
		return nil, errMissing
	}
	defer rows.Close()
	return nil, rows.Err()
}

var errMissing = errors.New("missing")

func GoodLog(db *sql.DB) ([]string, error) {
	_, err := db.Query("SELECT 1")
	if err == sql.ErrNoRows {
		log.Printf("sql: no rows")
		return nil, nil
	}
	return nil, err
}

func Good(db *sql.DB, name *string) bool {
	if db.QueryRow("SELECT 1").Scan(name) == sql.ErrNoRows {
		println("not found")
	}
	return true
}

func GoodGorm(db *gorm.DB, user *string) bool {
	if errors.Is(db.First(user).Error, gorm.ErrRecordNotFound) {
		println("not found")
	}
	return true
}

func GoodChain(db *gorm.DB, user *string) bool {
	err := db.First(user).Where("a = 1").Updates(user).Error // Updates keeps the error of First
	if errors.Is(err, gorm.ErrRecordNotFound) {
		println("not found")
	}
	return true
}

func GoodRedis(c *redis.Client) bool {
	if c.Get("a").Err() == redis.Nil {
		println("not found")
	}
	return true
}

func GoodBoth(db *sql.DB, one bool, name *string) bool {
	var err error
	if one {
		err = db.QueryRow("SELECT 1").Scan(name)
	} else {
		_, err = db.Exec("DELETE FROM users")
	}
	if err == sql.ErrNoRows {
		println("not found")
	}
	return true
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleImpossibleNotFound: true}})
	analyzertest.Run(t, dir, a, "p")
}

func TestSQLCount(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleSQLCount, `package p

import (
	"context"
	"database/sql"
)

func Bad(ctx context.Context, db *sql.DB, name string, age int, ids []int) error {
	db.Exec("INSERT INTO users (name, age) VALUES (?, ?)", name)                                  // want "the statement needs 2 arguments, but the call gives 1 argument"
	db.ExecContext(ctx, "UPDATE users SET name = $1, age = $2 WHERE name = $1", name, age, name) // want "the statement needs 2 arguments, but the call gives 3 arguments"
	db.Exec("INSERT INTO users (name, age, city) VALUES (?, ?)", name, age)                       // want "the statement names 3 columns, but it gives 2 values"
	db.Query("SELECT name FROM users WHERE id = ?")                                               // want "the statement needs 1 argument, but the call gives 0 arguments"
	db.Exec("DELETE FROM users", name)                                                            // want "the statement needs 0 arguments"
	if err := db.QueryRow("SELECT name, COALESCE(age, 0) FROM users").Scan(&name); err != nil {   // want "gives 2 columns, but Scan gets 1 variable"
		return err
	}
	if err := db.QueryRow("SELECT DISTINCT ON (user_id) a, b FROM events").Scan(&name); err != nil { // want "gives 2 columns, but Scan gets 1 variable"
		return err
	}
	if err := db.QueryRow("SELECT TOP 10 a, b FROM users").Scan(&name); err != nil { // want "gives 2 columns, but Scan gets 1 variable"
		return err
	}
	if err := db.QueryRow("SELECT top, bottom FROM box").Scan(&name); err != nil { // want "gives 2 columns, but Scan gets 1 variable"
		return err
	}
	rows, err := db.Query("INSERT INTO users (name) VALUES (?) RETURNING id, name", name)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := rows.Scan(&age); err != nil { // want "gives 2 columns"
			return err
		}
	}
	return rows.Err()
}

func Good(db *sql.DB, name string, age int, args []any) {
	db.Exec("insertUser", name, age) // the name of a prepared statement
	db.Exec("INSERT INTO users (name, age) VALUES (?, ?)", args...)
	db.Exec("INSERT INTO users (name, age) VALUES (?, ?), (?, ?)", name, age, name, age)
	db.Exec("INSERT INTO `+"`users`"+` (\"name\", at, f) VALUES (?, now(), max(1, 2)) -- why?", name)
	db.Exec("UPDATE users SET name = '?' WHERE age = :age", sql.Named("age", age))
	db.Exec("UPDATE users SET name = @p1", name)
	db.Exec("INSERT INTO users (name, age) VALUES (:1, :2)", name, age)
	db.Query("SELECT 1 FROM users WHERE tags ? col")
	db.Query("SELECT 1 FROM shapes WHERE a ?# b")
	db.Query("SELECT id FROM users # why?\nWHERE name = ?", name)
	db.Query("SELECT a ? 1 : 0 FROM t")
	db.Exec("INSERT INTO docs (body, title) VALUES ($body$a, b$body$, 't')")
	db.QueryRow("INSERT INTO users (name) VALUES ($1) RETURNING name,\n age\nINTO $2, $3", name, age, name).Scan(&name, &age)
	db.QueryRow("WITH q AS (INSERT INTO users (name) VALUES ($1) RETURNING id, name, age) SELECT id FROM q", name).Scan(&age)
	db.Exec("UPDATE users SET age = age - ? WHERE name LIKE ? LIMIT ?", age, name, age)
	db.Query("SELECT 1 FROM users WHERE tags ? 'admin' AND age = $1::int", age)
	db.Query("SELECT 1 FROM users WHERE tags ? 'admin'")
	db.Exec("DELETE FROM a WHERE id = ?; DELETE FROM b WHERE id = ?", age, age)
	db.QueryRow("SELECT * FROM users").Scan(&name, &age)
	db.QueryRow("SELECT u.*, 1 FROM users u").Scan(&name, &age, &age)
	db.QueryRow("SELECT count(*), age * 2 FROM users").Scan(&name, &age)
	db.QueryRow("SELECT ARRAY[a, b], (SELECT x FROM y), a IS DISTINCT FROM b, extract(day FROM z) FROM users").Scan(&name, &name, &name, &age)
	db.QueryRow("SELECT ARRAY[a, b], (SELECT x FROM y), extract(day FROM z) FROM users").Scan(&name, &name, &age)
	db.QueryRow("SELECT DISTINCT ON (user_id) * FROM events").Scan(&name, &age)
	db.QueryRow("SELECT DISTINCT ON (user_id) a, b FROM events").Scan(&name, &age)
	db.QueryRow("SELECT TOP 10 * FROM users").Scan(&name, &age)
	db.QueryRow("SELECT TOP (10) PERCENT WITH TIES * FROM users").Scan(&name, &age)
	db.QueryRow("SELECT TOP 10 a, b FROM users").Scan(&name, &age)
	db.QueryRow("SELECT top, bottom FROM box").Scan(&name, &age)
}
`)
}

func TestShellSyntax(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleShellSyntax, `package p

import (
	"flag"
	"os"
	"os/exec"
	"path/filepath"
)

var config = flag.String("config", "~/.app.json", "the settings")

func Bad(name string) {
	os.Open("~/.config/app.json")                          // want "only a shell understands \"~/.config/app.json\"; the package os does not replace it"
	os.MkdirAll(filepath.Join("~", ".cache", name), 0o755) // want "only a shell understands"
	os.ReadFile("$HOME/" + name)                           // want "only a shell understands"
	os.ReadFile(*config)                                   // want "only a shell understands \"~/.app.json\""
	exec.Command("ps", "aux", "|", "grep", name).Run()     // want "only a shell understands \"|\"; exec.Command does not use a shell"
	exec.Command("make", "all", "2>&1").Run()              // want "only a shell understands \"2>&1\""
	exec.Command("ls", "~/"+name).Run()                    // want "only a shell understands \"~/\""
}

func Good(name string) {
	os.Open(os.ExpandEnv("$HOME/.config"))
	os.Open("~backup")
	os.Remove("a~/b")
	exec.Command("sh", "-c", "ps aux | grep x", "|").Run()
	exec.Command("cut", "-d", "|", "first").Run()
	exec.Command("ssh", name, "ls", "~/", "|", "wc").Run()
	exec.Command("expr", "1", ">", "2").Run()
	exec.Command("paste", "--delimiters", "|", "first").Run()
}

var other = flag.String("other", "~/.other.json", "the settings")

func expand(home string) {
	if *other == "~/.other.json" {
		*other = home + "/.other.json"
	}
}

func GoodExpanded() { os.ReadFile(*other) }

// GoodLoop makes a text from itself.
func GoodLoop(name string) {
	var path string
	func() { path = path + name }()
	os.ReadFile(path)
}
`)
}

func TestJoinedURL(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleJoinedURL, `package p

import (
	"path"
	"path/filepath"
	"strings"
)

const base = "https://example.com"

var other = "http://example.com/api"

func Bad(host, name string) []string {
	return []string{
		path.Join(base, name),               // want "so the URL has no host"
		filepath.Join("http://"+host, name), // want "so the URL has no host"
		path.Join(other, "users", name),     // want "so the URL has no host"
	}
}

func Good(name string) []string {
	return []string{
		base + path.Join("/", name),
		strings.Replace(path.Join(base, name), ":/", "://", 1),
		path.Join("example.com", name),
		path.Join("file:///tmp", name),
		path.Join(base),
	}
}
`)
}

func TestUselessCount(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleUselessCount, `package p

import (
	"fmt"
	"regexp"
	"strings"
)

func Bad(line string, re *regexp.Regexp) {
	fmt.Println(strings.SplitN(line, "=", 1)[0]) // want "the result never has more than one element"
	_ = strings.SplitN(line, "=", 1)       // want "the result never has more than one element"
	_ = strings.Replace(line, "a", "b", 0) // want "the call replaces nothing"
	_ = re.FindAllString(line, 0)          // want "the call finds nothing"
}

func Good(line string, n int, re *regexp.Regexp) {
	fmt.Println(strings.SplitN(line, "=", 1)) // a lesson
	_ = strings.SplitN(line, "=", 2)
	_ = strings.SplitN(line, "=", n)
	_ = strings.Replace(line, "a", "b", 1)
	_ = re.FindAllString(line, -1)
}
`)
}

func TestLocalTimeAsUTC(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleLocalTimeAsUTC, `package p

import "time"

func Bad(seconds int64) []string {
	end := time.Now().Add(time.Hour).Truncate(time.Second)
	return []string{
		time.Now().Format("2006-01-02T15:04:05Z"),            // want "Now at p.go:8 gives a local time, and Format does not change it"
		end.Format("20060102T150405Z"),                       // want "Now at p.go:6 gives a local time"
		time.Unix(seconds, 0).Format("2006-01-02T15:04:05.000Z"), // want "Unix at"
		time.Now().Format("2006-01-02T15:04:05") + "Z",       // want "the Z after the time says that it is in UTC"
		time.Now().UTC().Local().Format("2006-01-02T15:04Z"), // want "Local at"
	}
}

func BadParse() (time.Duration, int64) {
	today, _ := time.Parse("2006-01-02", time.Now().Format("2006-01-02")) // want "but Parse gives a time in UTC if the text has no time zone"
	text := time.Now().Format("2006-01-02 15:04")
	minute, _ := time.Parse("2006-01-02 15:04", text) // want "use ParseInLocation with time.Local"
	return time.Until(today.AddDate(0, 0, 1)), minute.Unix()
}

func BadCompare() bool {
	day, err := time.Parse("2006-01-02", time.Now().Format("2006-01-02")) // want "gives a time in UTC"
	return err == nil && time.Now().After(day.Add(8 * time.Hour))
}

func BadClock() bool {
	today, _ := time.Parse("2006-01-02", time.Now().Format("2006-01-02")) // want "gives a time in UTC"
	if time.Now().Unix()-today.Unix() > 3600 {
		return true
	}
	other, _ := time.Parse("2006-01-02", time.Now().Format("2006-01-02")) // want "gives a time in UTC"
	return time.Since(other) > 24*time.Hour
}

func GoodDays(last string) int64 {
	today, _ := time.Parse("2006-01-02", time.Now().Format("2006-01-02"))
	then, _ := time.Parse("2006-01-02", last)
	return (today.Unix() - then.Unix()) / 86400
}

func GoodParse(other time.Time) (bool, string, int64) {
	today, _ := time.Parse("2006-01-02", time.Now().Format("2006-01-02"))
	utc, _ := time.Parse("2006-01-02", time.Now().UTC().Format("2006-01-02"))
	zoned, _ := time.Parse(time.RFC3339, time.Now().Format(time.RFC3339))
	local, _ := time.ParseInLocation("2006-01-02", time.Now().Format("2006-01-02"), time.Local)
	return today.Before(other), today.AddDate(0, 0, 1).Format("2006-01-02"), utc.Unix() + zoned.Unix() + local.Unix()
}

func Good(at time.Time, zone *time.Location) []string {
	return []string{
		time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		time.Now().UTC().Add(time.Hour).Format("2006-01-02T15:04:05Z"),
		time.Now().In(zone).Format("2006-01-02T15:04:05Z"),
		time.Now().Format("2006-01-02T15:04:05Z07:00"),
		time.Now().Format("2006-01-02T15:04:05Z0700"),
		time.Now().Format("Zone 2006"),
		time.Now().Format("15:04:05Zone"),
		time.Now().Format("15:04:05") + " Zone",
		at.Format("2006-01-02T15:04:05Z"),
	}
}
`)
	runRule(t, report.RuleLocalTimeAsUTC, `package p

import "time"

func init() { time.Local = time.UTC }

func Good() string { return time.Now().Format("2006-01-02T15:04:05Z") }
`)
}

func TestRefusedCommand(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleRefusedCommand, `package p

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"time"
)

func BadLoop(host string) {
	cmd := exec.Command("ping", host)
	for cmd.Run() != nil { // want "an exec.Cmd runs only once, and Run at p.go:13 already ran it"
		time.Sleep(time.Second)
	}
}

func BadAgain(name string) ([]byte, error) {
	cmd := exec.Command(name)
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	return cmd.Output() // want "so Output always fails with \"exec: already started\""
}

func BadOutput(name string) ([]byte, error) {
	cmd := exec.Command(name)
	cmd.Stdout = os.Stdout
	return cmd.Output() // want "Output sets Stdout itself, but the code already set it"
}

func BadCombined(name string) ([]byte, error) {
	var stderr bytes.Buffer
	cmd := exec.Command(name)
	cmd.Stderr = &stderr
	return cmd.CombinedOutput() // want "CombinedOutput sets Stderr itself"
}

func BadPipe(name string) ([]byte, error) {
	cmd := exec.Command(name)
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	defer pipe.Close()
	return cmd.CombinedOutput() // want "StdoutPipe at .* already set Stdout of the command"
}

func retry(f func() error) error {
	for f() != nil {
		time.Sleep(time.Second)
	}
	return nil
}

func BadRetry(name string) error {
	cmd := exec.Command(name)
	return retry(func() error {
		return cmd.Run() // want "make the command in the function"
	})
}

func GoodRetry(name string) error {
	return retry(func() error {
		return exec.Command(name).Run()
	})
}

func Good(name string, show bool) ([]byte, error) {
	var stderr bytes.Buffer
	for range 3 {
		cmd := exec.Command(name)
		if cmd.Run() == nil {
			break
		}
	}
	cmd := exec.Command(name)
	cmd.Stderr = &stderr
	cmd.Stdout = nil
	if show {
		cmd.Stdout = os.Stdout
		return nil, cmd.Run()
	}
	return cmd.Output()
}

func GoodNew(name string) error {
	cmd := exec.Command(name)
	for cmd.Run() != nil {
		cmd = exec.Command(name)
	}
	return nil
}

func GoodPipes(name string) error {
	cmd := exec.Command(name)
	if _, err := cmd.StdoutPipe(); err != nil {
		return err
	}
	if _, err := cmd.StderrPipe(); err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Wait()
}

func GoodReset(name string, show bool) ([]byte, error) {
	cmd := exec.Command(name)
	cmd.Stdout = os.Stdout
	if !show {
		cmd.Stdout = nil
		return cmd.Output()
	}
	return nil, cmd.Run()
}

func GoodParameter(name string, out io.Writer) ([]byte, error) {
	cmd := exec.Command(name)
	cmd.Stdout = out // can be nil
	return cmd.Output()
}

func GoodSameCondition(name string, show bool) ([]byte, error) {
	cmd := exec.Command(name)
	if show {
		cmd.Stdout = os.Stdout
	}
	if show {
		return nil, cmd.Run()
	}
	return cmd.Output()
}
`)
}

func TestWriteToReadOnlyFile(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleWriteToReadOnlyFile, `package p

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
)

func BadAppend(name, line string) error {
	f, err := os.OpenFile(name, os.O_CREATE|os.O_APPEND, 0o644) // want "but each write fails, because the flags do not have os.O_WRONLY"
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(line)
	return err
}

func BadPrint(name string) {
	f, _ := os.Open(name) // want "os.Open opens the file only for reading"
	defer func() { f.Close() }()
	fmt.Fprintln(f, "a")
}

func BadEncode(name string, v any) error {
	f, err := os.OpenFile(name, os.O_CREATE, 0o644) // want "the code writes to the file at p.go:32"
	if err != nil {
		return err
	}
	return json.NewEncoder(f).Encode(v)
}

func BadTruncate(name string) error {
	f, err := os.Open(name) // want "each write fails"
	if err != nil {
		return err
	}
	return f.Truncate(0)
}

func BadInterface(name string, b []byte) error {
	f, err := os.Open(name) // want "os.Open opens the file only for reading"
	if err != nil {
		return err
	}
	var w io.Writer = f
	_, err = w.Write(b)
	return err
}

func Good(name string, flags int) {
	f, _ := os.OpenFile(name, os.O_CREATE|os.O_WRONLY, 0o644)
	f.WriteString("a")
	g, _ := os.OpenFile(name, flags, 0o644)
	g.WriteString("a")
	h, _ := os.Open(name)
	io.Copy(f, h)
	bufio.NewReader(h)
	fmt.Println(h)
	k, _ := os.OpenFile(name, os.O_CREATE|os.O_EXCL, 0o644)
	k.Close()
}
`)
}

func TestWrongLetterCase(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleWrongLetterCase, `package p

import (
	"net/http"
	"strings"
	"unicode"
)

func Bad(role, method string, letter rune) bool {
	if strings.ToLower(role) == "Admin" { // want "ToLower gives a text without upper-case letters, so the text \"Admin\" never matches; use \"admin\""
		return true
	}
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "get": // want "use \"GET\""
		return true
	}
	lower := strings.TrimSpace(strings.ToLower(role))
	return strings.HasPrefix(lower, "Bearer ") || // want "use \"bearer \""
		unicode.ToLower(letter) == 'Y' // want "the text 'Y' never matches; use 'y'"
}

func BadHeader(w http.ResponseWriter, r *http.Request) {
	_, ok := r.Header["ETag"] // want "the keys of http.Header have the canonical form, so the text \"ETag\" never matches; use \"Etag\""
	println(r.Header["x-request-id"][0], ok) // want "use \"X-Request-Id\""
}

func BadResponse(r *http.Response) string {
	return r.Header["x-request-id"][0] // want "use \"X-Request-Id\""
}

// GoodRequest can get a request that the program sends, with keys of a different form.
func GoodRequest(r *http.Request) (string, bool) {
	_, ok := r.Header["ETag"]
	return r.Header["x-request-id"][0], ok
}

func Good(w http.ResponseWriter, r *http.Request, role string) bool {
	lower := strings.ToLower(role)
	if lower == "admin" || lower == "Admin" || strings.ToLower(role) == "a-1 é" {
		return true
	}
	w.Header()["x-raw"] = []string{"a"}
	h := http.Header{}
	h["x-own"] = []string{"b"}
	if len(h["x-other"]) > 0 { // code of a different package can write this key
		return true
	}
	if len(h["x-own"]) > 0 || len(r.Header["Accept"]) > 0 || r.Header.Get("x-a") == "Admin" {
		return true
	}
	if _, ok := r.Header["x-both"]; ok {
		return true
	}
	_, ok := r.Header["X-Both"]
	return ok || strings.EqualFold(strings.ToLower(role), "Admin")
}
`)
}

func TestWrongLetterCaseOfMetadata(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"google.golang.org/grpc/metadata/metadata.go": `package metadata

import "context"

type MD map[string][]string

func FromIncomingContext(context.Context) (MD, bool) { return nil, false }
`,
		"github.com/gin-gonic/gin/gin.go": `package gin

import "net/http"

type Context struct{ Request *http.Request }
`,
		"p/p.go": `package p

import (
	"context"

	"github.com/gin-gonic/gin"
	"google.golang.org/grpc/metadata"
)

func BadGin(c *gin.Context) []string {
	return c.Request.Header["trace-id"] // want "use \"Trace-Id\""
}

func Bad(ctx context.Context) []string {
	md, _ := metadata.FromIncomingContext(ctx)
	return md["Authorization"] // want "the keys of the metadata of gRPC have only lower-case letters, so the text \"Authorization\" never matches; use \"authorization\""
}

func Good(ctx context.Context) []string {
	md, _ := metadata.FromIncomingContext(ctx)
	return md["authorization"]
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleWrongLetterCase: true}})
	analyzertest.Run(t, dir, a, "p")
}

func TestUntrimmedLine(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleUntrimmedLine, `package p

import (
	"bufio"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
)

func Bad(r *bufio.Reader) (int, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return 0, err
	}
	if line == "exit" { // want "the text that ReadString gives at p.go:13 has \"..\" at its end, so it is never equal to \"exit\"; use strings.TrimSpace first"
		return 0, nil
	}
	switch strings.ToLower(line) {
	case "yes": // want "it is never equal to \"yes\""
		return 1, nil
	}
	os.ReadFile(line)        // want "it is not the path of the file"
	return strconv.Atoi(line) // want "Atoi always refuses it"
}

func BadLoop(r *bufio.Reader) {
	for {
		text, _ := r.ReadString(';')
		if text == "quit" { // want "has \";\" at its end"
			return
		}
	}
}

func BadStop(r *bufio.Reader) bool {
	for {
		line, err := r.ReadString('\n')
		if err == io.EOF {
			return false
		}
		if line == "quit" { // want "never equal"
			return true
		}
	}
}

func GoodLastLine(r *bufio.Reader) (int, error) {
	line, err := r.ReadString('\n')
	if err != nil && err != io.EOF {
		return 0, err
	}
	return strconv.Atoi(line)
}

func GoodAfterFailure(r *bufio.Reader) error {
	line, err := r.ReadString('\n')
	if err != nil {
		if line == "exit" {
			return nil
		}
		return err
	}
	return nil
}

func GoodLastWord(r *bufio.Reader) bool {
	for {
		line, err := r.ReadString('\n')
		if errors.Is(err, io.EOF) {
			return line == "quit"
		}
	}
}

func Good(r *bufio.Reader) (int, error) {
	line, err := r.ReadString('\n')
	if err != nil || line == "" || line == "\n" || line == "exit\n" {
		return 0, err
	}
	if line == "quit" || line == "quit\r\n" {
		return 0, nil
	}
	line = strings.TrimSpace(line)
	if line == "stop" {
		return 0, nil
	}
	return strconv.Atoi(line)
}
`)
}

func TestRecursiveGlob(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleRecursiveGlob, `package p

import (
	"io/fs"
	"path/filepath"
)

func Bad(dir string, files fs.FS) {
	filepath.Glob("src/**/*.go")                     // want "Glob gives .. the same meaning as ., so the pattern matches only the files in folders of one level"
	filepath.Glob(dir + "/**/*.go")                  // want "Glob gives"
	filepath.Glob(filepath.Join(dir, "**", "*.go"))  // want "Glob gives"
	filepath.Glob(dir + "/**/" + dir) // want "Glob gives"
	fs.Glob(files, "**/*.tmpl")                      // want "Glob gives"
}

func Good(dir string) {
	filepath.Glob("src/*/*.go")
	filepath.Glob(filepath.Join(dir, "*.go"))
	filepath.Glob("a**b")
	filepath.Glob(dir + "**" + dir)
	filepath.Glob(dir + "/**" + dir)
}
`)
}

func TestIgnoredTagOption(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleIgnoredTagOption, `package p

type Bad struct {
	ID   int
	Name string `+"`json:\"name, omitempty\"`"+` // want "the option . omitempty. in the tag json:.name, omitempty. is not .omitempty., so it has no effect; 2 fields"
	Age  int    `+"`json:\"age,omitemtpy\"`"+`
}

type BadName struct {
	Name string `+"`json:\"omitempty\"`"+` // want "has no comma, so .omitempty. is the name of the field"
}

type BadComma struct {
	Name string `+"`bson:\"name omitempty\"`"+` // want "has no comma before"
}

type BadString struct {
	Size int `+"`json:\"size, string\"`"+` // want "is not .string."
}

type BadAfterString struct {
	Kind string `+"`json:\"kind, omitempty, string\"`"+` // want "the option . omitempty. in the tag"
}

func inner() any {
	return struct {
		Name string `+"`json:\"name,OmitEmpty\"`"+` // want "OmitEmpty"
	}{}
}

type Good struct {
	Embedded `+"`json:\",inline\"`"+`
	Name  string `+"`json:\"name,omitempty\" bson:\",omitempty\" yaml:\"name,flow\" xml:\"name,attr\"`"+`
	Count int    `+"`json:\"count,string,omitempty\"`"+`
	Other string `+"`json:\"-,\"`"+`
	Kind  string `+"`json:\"kind, string\"`"+`
	Next  string `+"`json:\"next, string,omitempty\"`"+`
	small string `+"`json:\"small, omitempty\"`"+`
}

type Embedded struct{}
`)
}

func TestErrorAsJSON(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/gin-gonic/gin/gin.go": `package gin

type H map[string]any

type Context struct{}

func (c *Context) JSON(code int, v any) {}

func (c *Context) ShouldBindJSON(v any) error { return nil }
`,
		"p/p.go": `package p

import (
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/gin-gonic/gin"
)

type Reply struct {
	Err   error
	Inner error ` + "`json:\"-\"`" + `
	Text  string
}

func Bad(c *gin.Context, w io.Writer) {
	if err := c.ShouldBindJSON(nil); err != nil {
		c.JSON(400, gin.H{"error": err}) // want "the code writes an error value as JSON"
		return
	}
	_, err := os.ReadFile("a")
	if err != nil {
		c.JSON(400, err)                                                 // want "writes an error value"
		c.JSON(500, Reply{Err: err})                                     // want "writes an error value"
		json.NewEncoder(w).Encode(&Reply{Err: err})                      // want "writes an error value"
		json.NewEncoder(w).Encode(map[string]interface{}{"message": err}) // want "writes an error value"
	}
	json.Marshal(errors.New("a")) // want "writes an error value"
}

func GoodReplaced() {
	if _, err := os.ReadFile("a"); err != nil {
		reply := map[string]any{"error": err}
		reply["error"] = err.Error()
		json.Marshal(reply)
	}
}

func Good(c *gin.Context, w io.Writer) {
	_, err := os.ReadFile("a")
	c.JSON(200, gin.H{"error": err}) // the error can be nil
	if err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		c.JSON(400, Reply{Inner: err, Text: err.Error()})
		return
	}
	c.JSON(200, gin.H{"error": err})
}
`,
		"q/q.go": `package q

import (
	"encoding/json"
	"os"
)

type Failure struct {
	Code int
	Text string
}

func (f *Failure) Error() string { return f.Text }

func load() error { return &Failure{1, "a"} }

func Good() {
	if err := load(); err != nil {
		json.Marshal(err)
	}
	if err := os.Remove("a"); err != nil {
		json.Marshal(err) // want "writes an error value"
	}
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleErrorAsJSON: true}})
	analyzertest.Run(t, dir, a, "p", "q")
}

func TestMixedTimeUnits(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleMixedTimeUnits, `package p

import "time"

func Bad(start, now time.Time, ttl time.Duration) {
	_ = now.Unix() + int64(24*time.Hour)      // want "the first number is in seconds, but the second number is in nanoseconds"
	_ = int64(24*time.Hour) + now.Unix()      // want "the first number is in nanoseconds, but the second number is in seconds"
	_ = now.UnixNano() - start.Unix()         // want "the first number is in nanoseconds, but the second number is in seconds"
	_ = now.Unix()+ttl.Milliseconds() > 0     // want "seconds, but the second number is in milliseconds"
	_ = time.Unix(now.UnixMilli(), 0)         // want "time.Unix needs a number of seconds here, but gets a number of milliseconds"
	_ = time.Unix(0, now.UnixNano()/1000000)  // want "needs a number of nanoseconds here, but gets a number of milliseconds"
	if ms := now.UnixNano() / 1e6; ms > start.Unix() { // want "milliseconds, but the second number is in seconds"
		return
	}
}

func Good(start, now time.Time, ttl time.Duration, n int64) {
	_ = now.Unix() + int64(ttl.Seconds()) + 3600
	_ = now.Unix() + int64(ttl/time.Second)
	_ = now.UnixNano() + int64(ttl) + int64(time.Hour)
	_ = now.UnixNano()/int64(time.Millisecond) - start.UnixMilli()
	_ = now.Unix()*1000 - start.UnixMilli()
	_ = time.Unix(0, start.UnixMilli()*int64(time.Millisecond))
	_ = time.Unix(start.UnixMilli()/1000, 0)
	_ = now.Unix()/60 - n
	_ = now.UnixNano() - n
}
`)
}

func TestNoContentBody(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/gin-gonic/gin/gin.go": `package gin

type H map[string]any

type Context struct{}

func (c *Context) JSON(code int, v any)                          {}
func (c *Context) String(code int, format string, values ...any) {}
`,
		"github.com/gofiber/fiber/v2/fiber.go": `package fiber

type Ctx struct{}

func (c *Ctx) Status(code int) *Ctx                { return c }
func (c *Ctx) JSON(v any, contentType ...string) error { return nil }
`,
		"p/p.go": `package p

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/gofiber/fiber/v2"
)

func Bad(c *gin.Context, f *fiber.Ctx, w http.ResponseWriter) {
	c.JSON(http.StatusNoContent, gin.H{"message": "deleted"}) // want "the status 204 permits no body"
	c.String(304, "same")                                     // want "the status 304 permits no body"
	f.Status(204).JSON(gin.H{"message": "deleted"})           // want "the status 204"
	w.WriteHeader(http.StatusNoContent)
	json.NewEncoder(w).Encode(1) // want "the status 204"
}

func BadWrite(w http.ResponseWriter) {
	w.WriteHeader(http.StatusNoContent)
	w.Write([]byte("deleted")) // want "the status 204"
}

func Good(c *gin.Context, f *fiber.Ctx, w http.ResponseWriter, found bool) {
	c.JSON(http.StatusNoContent, nil)
	c.JSON(http.StatusNoContent, gin.H{})
	c.JSON(http.StatusNoContent, struct{}{})
	c.String(http.StatusNoContent, "")
	c.JSON(200, gin.H{"message": "deleted"})
	f.Status(204).JSON(nil)
	if !found {
		w.WriteHeader(http.StatusNoContent)
		w.Write(nil)
		w.Write([]byte("{}\n"))
		return
	}
	w.Write([]byte("text"))
}

func GoodNothing(w http.ResponseWriter) {
	w.WriteHeader(http.StatusNoContent)
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", " ")
	fmt.Fprint(w, "")
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleNoContentBody: true}})
	analyzertest.Run(t, dir, a, "p")
}

func TestWrongAddress(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleWrongAddress, `package p

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"time"
)

func Bad(ctx context.Context, port string) {
	http.Get("localhost:8080/status")                             // want "the URL has no scheme"
	http.Get(fmt.Sprintf("example.com/%s", port))                 // want "the URL has no scheme"
	http.NewRequestWithContext(ctx, "GET", "localhost:"+port, nil) // want "the URL has no scheme"
	net.Dial("tcp", "http://localhost:8080")                      // want "always refuses a URL"
	net.DialTimeout("tcp", "localhost", time.Second)              // want "the address has no port"
	http.ListenAndServe("8080", nil)                              // want "the address has no colon before the port"
	http.ListenAndServe("localhost", nil)                         // want "the address has no port, so the server never starts"
	server := &http.Server{Addr: "http://localhost:80"}
	server.ListenAndServe() // want "a server needs a host and a port"
	cond := &http.Server{Addr: "8080"}
	if port != "" {
		cond.Addr = ":" + port
	}
	cond.ListenAndServe() // want "the address has no colon before the port"
	overwrittenBad := &http.Server{Addr: ":8080"}
	overwrittenBad.Addr = "8080"
	overwrittenBad.ListenAndServe() // want "the address has no colon before the port"
}

func Good(ctx context.Context, port, host string) {
	http.Get("http://localhost:8080/status")
	http.Get(fmt.Sprintf("%s:8080", host))
	http.NewRequestWithContext(ctx, "GET", "/status", nil)
	net.Dial("tcp", "localhost:8080")
	net.Dial("unix", "/run/app.sock")
	net.Listen("tcp", ":"+port)
	http.ListenAndServe(":8080", nil)
	http.ListenAndServe("", nil) // the port is 80
	http.ListenAndServe(host, nil)
	server := &http.Server{Addr: "localhost:80"}
	server.ListenAndServe()
	other := &http.Server{Addr: "http://localhost"} // only a name for the logs
	other.Serve(nil)
	normalized := &http.Server{Addr: "8080"}
	normalized.Addr = ":" + normalized.Addr
	normalized.ListenAndServe()
	after := &http.Server{Addr: ":8080"}
	after.ListenAndServe()
	after.Addr = "8080"
}
`)
}

func TestFatalInHandler(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleFatalInHandler, `package p

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
)

func handle(w http.ResponseWriter, r *http.Request) {
	if _, err := os.ReadFile(r.FormValue("name")); err != nil {
		log.Fatal(err) // want "the request handler handle at p.go:11 leads to this call, which ends the process"
	}
	load(r.FormValue("id"))
}

func load(id string) {
	if err := query(id); err != nil {
		log.Fatalf("query: %v", err) // want "the request handler handle at p.go:11 leads to this call"
	}
}

func query(string) error { return errors.New("a") }

func literal() {
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		log.Fatalln("a") // want "leads to this call"
	})
}

func good(w http.ResponseWriter, r *http.Request) {
	if err := query("a"); err != nil {
		http.Error(w, "failure", 500)
		log.Print(err)
	}
}

func check(err error) {
	if err != nil {
		log.Fatal(err) // want "the request handler checked at"
	}
}

func checkName(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func checked(w http.ResponseWriter, r *http.Request) {
	name, err := os.Hostname()
	check(err)
	check(query(name))
}

func end(err error) { log.Fatal(err) }

func goodCaller(w http.ResponseWriter, r *http.Request) {
	if _, err := os.Hostname(); nil != err {
		end(err)
	}
}

func nested(w http.ResponseWriter, r *http.Request) {
	if _, err := os.Hostname(); err != nil {
		if err := query("a"); err != nil {
			log.Fatal(err) // want "the request handler nested"
		}
	}
}

func inner(err error) {
	if err != nil {
		log.Fatal(err) // want "the request handler twoPaths"
	}
}

func middle(err error) { inner(err) }

func twoPaths(w http.ResponseWriter, r *http.Request) {
	_, err := os.Hostname()
	middle(err)
	middle(query("a"))
}

func goodName(w http.ResponseWriter, r *http.Request) {
	name, err := os.Hostname()
	checkName(err)
	data, err := json.Marshal(name)
	if err != nil {
		log.Fatal(err)
	}
	w.Write(data)
}

func main() {
	http.HandleFunc("/a", handle)
	log.Fatal(http.ListenAndServe(":80", nil))
}
`)
}

func TestEmptyJSON(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleEmptyJSON, `package p

import "encoding/json"

type user struct{ name string }

type item struct {
	name string
	ID   int
}

type own struct{ name string }

func (o own) MarshalJSON() ([]byte, error) { return json.Marshal(o.name) }

// reader has a method of encoding/json/v2.
type reader struct{ out *any }

func (r *reader) UnmarshalJSONFrom(dec any) error { return nil }

func (r *reader) MarshalJSONTo(enc any) error { return nil }

type outer struct{ item }

// message is similar to emptypb.Empty.
type message struct{ state int }

func (m *message) ProtoReflect() any { return nil }

func Bad(data []byte) {
	json.Marshal(user{"a"})    // want "no field of user is exported, so the JSON of each value is {}"
	json.Marshal([]*user{})    // want "no field of user is exported"
	var u user
	json.Unmarshal(data, &u)   // want "no field of user is exported, so the call sets no field"
}

func Good(data []byte, any any) {
	json.Marshal(item{})
	json.Marshal(own{})
	json.Marshal(outer{})
	json.Marshal(&message{})
	json.Marshal(struct{}{})
	json.Marshal(any)
	json.Unmarshal(data, &reader{&any})
	json.Marshal(&reader{&any})
}
`)
}

func TestTargetWithoutPointer(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleTargetWithoutPointer, `package p

import "database/sql"

type list []string

func (l list) Scan(src any) error { return nil }

type row struct{ name *string }

func (r row) ScanRow(rows any) error { return nil }

func Bad(rows *sql.Rows, row *sql.Row) {
	var id int
	var name string
	rows.Scan(id, &name) // want "Scan needs a pointer, but it gets a value of the type int, so it always fails"
	row.Scan(name)       // want "gets a value of the type string"
}

func Good(rows *sql.Rows, values []any, value any, l list) {
	var id *int
	rows.Scan(id, &l, l, value)
	rows.Scan(values...)
	rows.Scan(row{})
}
`)
}

func TestTargetsOfPackages(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"gorm.io/gorm/gorm.go": `package gorm

type DB struct{}

func (db *DB) First(dest any, conds ...any) *DB  { return db }
func (db *DB) ToSQL(query func(tx *DB) *DB) string { return "" }
`,
		"gopkg.in/yaml.v3/yaml.go": `package yaml

func Unmarshal(in []byte, out any) error { return nil }
`,
		"github.com/spf13/viper/viper.go": `package viper

type Viper struct{}

func Unmarshal(raw any) error             { return nil }
func (v *Viper) Unmarshal(raw any) error { return nil }
`,
		"github.com/gin-gonic/gin/gin.go": `package gin

type Context struct{}

func (c *Context) ShouldBindJSON(v any) error { return nil }
func (c *Context) JSON(code int, v any)       {}
`,
		"go.mongodb.org/mongo-driver/mongo/mongo.go": `package mongo

import "context"

type SingleResult struct{}
type Cursor struct{}

func (r *SingleResult) Decode(v any) error                     { return nil }
func (c *Cursor) All(ctx context.Context, results any) error { return nil }
`,
		"github.com/jmoiron/sqlx/sqlx.go": `package sqlx

import "context"

type DB struct{}

func (db *DB) Get(dest any, query string, args ...any) error                                 { return nil }
func (db *DB) SelectContext(ctx context.Context, dest any, query string, args ...any) error { return nil }
`,
		"p/p.go": `package p

import (
	"context"

	"github.com/gin-gonic/gin"
	"github.com/jmoiron/sqlx"
	"github.com/spf13/viper"
	"go.mongodb.org/mongo-driver/mongo"
	"gopkg.in/yaml.v3"
	"gorm.io/gorm"
)

type user struct{ Name string }

type part struct{ name *string }

func (p part) UnmarshalYAML(unmarshal func(any) error) error { return unmarshal(p.name) }

func Bad(db *gorm.DB, v *viper.Viper, c *gin.Context, data []byte) {
	var u user
	db.First(u, 1)          // want "First needs a pointer, but it gets a value of the type user"
	yaml.Unmarshal(data, u) // want "Unmarshal needs a pointer"
	viper.Unmarshal(u)      // want "Unmarshal needs a pointer"
	v.Unmarshal(u)          // want "Unmarshal needs a pointer"
	c.ShouldBindJSON(u)     // want "ShouldBindJSON needs a pointer"
	c.JSON(200, part{})     // want "the JSON of each value is"
}

func BadDatabase(ctx context.Context, db *sqlx.DB, one *mongo.SingleResult, all *mongo.Cursor) {
	var u user
	var users []user
	one.Decode(u)                            // want "Decode needs a pointer, but it gets a value of the type user"
	all.All(ctx, users)                      // want "All needs a pointer"
	db.Get(u, "SELECT 1", 1)                 // want "Get needs a pointer"
	db.SelectContext(ctx, users, "SELECT 1") // want "SelectContext needs a pointer"
}

func GoodDatabase(ctx context.Context, tx *gorm.DB, db *sqlx.DB, one *mongo.SingleResult, all *mongo.Cursor) {
	var u user
	var users []user
	one.Decode(&u)
	tx.ToSQL(func(tx *gorm.DB) *gorm.DB { return tx.First(user{}, 1) })
	tx.ToSQL(func(tx *gorm.DB) *gorm.DB { return tx.First(u, 1) })
	one.Decode(map[string]any{})
	all.All(ctx, &users)
	db.Get(&u, "SELECT 1", u.Name)
	db.SelectContext(ctx, &users, "SELECT 1", u.Name)
}

func Good(db *gorm.DB, v *viper.Viper, c *gin.Context, data []byte) {
	var u user
	db.First(&u, 1)
	yaml.Unmarshal(data, &u)
	yaml.Unmarshal(data, part{})
	viper.Unmarshal(&u)
	v.Unmarshal(&u)
	c.ShouldBindJSON(&u)
	c.JSON(200, u)
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleTargetWithoutPointer: true, report.RuleEmptyJSON: true}})
	analyzertest.Run(t, dir, a, "p")
}
