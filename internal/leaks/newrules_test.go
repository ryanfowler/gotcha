package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestUselessRecover(t *testing.T) {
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
`)
}

func TestEndlessMarshal(t *testing.T) {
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
	analysistest.Run(t, dir, diagOnly(a), "p")
}

func TestSQLCount(t *testing.T) {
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
	db.Exec("UPDATE users SET age = age - ? WHERE name LIKE ? LIMIT ?", age, name, age)
	db.Query("SELECT 1 FROM users WHERE tags ? 'admin' AND age = $1::int", age)
	db.Query("SELECT 1 FROM users WHERE tags ? 'admin'")
	db.Exec("DELETE FROM a WHERE id = ?; DELETE FROM b WHERE id = ?", age, age)
	db.QueryRow("SELECT * FROM users").Scan(&name, &age)
	db.QueryRow("SELECT u.*, 1 FROM users u").Scan(&name, &age, &age)
	db.QueryRow("SELECT count(*), age * 2 FROM users").Scan(&name, &age)
	db.QueryRow("SELECT ARRAY[a, b], (SELECT x FROM y), a IS DISTINCT FROM b, extract(day FROM z) FROM users").Scan(&name, &name, &name, &age)
	db.QueryRow("SELECT ARRAY[a, b], (SELECT x FROM y), extract(day FROM z) FROM users").Scan(&name, &name, &age)
}
`)
}

func TestShellSyntax(t *testing.T) {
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
	runRule(t, report.RuleUselessCount, `package p

import (
	"regexp"
	"strings"
)

func Bad(line string, re *regexp.Regexp) {
	_ = strings.SplitN(line, "=", 1)       // want "the result never has more than one element"
	_ = strings.Replace(line, "a", "b", 0) // want "the call replaces nothing"
	_ = re.FindAllString(line, 0)          // want "the call finds nothing"
}

func Good(line string, n int, re *regexp.Regexp) {
	_ = strings.SplitN(line, "=", 2)
	_ = strings.SplitN(line, "=", n)
	_ = strings.Replace(line, "a", "b", 1)
	_ = re.FindAllString(line, -1)
}
`)
}
