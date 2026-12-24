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

func BadDirect() {
	defer recover() // want "the statement runs recover itself"
	panic("x")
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

	"github.com/go-redis/redis/v8"
	"gorm.io/gorm"
)

func Bad(db *sql.DB) (bool, error) {
	rows, err := db.Query("SELECT 1")
	if err == sql.ErrNoRows { // want "which gives no error if there is no entry"
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer rows.Close()
	return rows.Next(), rows.Err()
}

func BadIs(db *sql.DB) bool {
	_, err := db.Exec("DELETE FROM users")
	return errors.Is(err, sql.ErrNoRows) // want "this check for sql.ErrNoRows always has the same result"
}

func BadGorm(db *gorm.DB, users *[]string) bool {
	err := db.Where("id = ?", 1).Find(users).Error
	return errors.Is(err, gorm.ErrRecordNotFound) // want "the error comes from Find"
}

func BadRedis(c *redis.Client) bool {
	_, err := c.HGetAll("a").Result()
	return err == redis.Nil // want "the error comes from HGetAll"
}

func Good(db *sql.DB, name *string) bool {
	return db.QueryRow("SELECT 1").Scan(name) == sql.ErrNoRows
}

func GoodGorm(db *gorm.DB, user *string) bool {
	return errors.Is(db.First(user).Error, gorm.ErrRecordNotFound)
}

func GoodChain(db *gorm.DB, user *string) bool {
	err := db.First(user).Where("a = 1").Updates(user).Error // Updates keeps the error of First
	return errors.Is(err, gorm.ErrRecordNotFound)
}

func GoodRedis(c *redis.Client) bool { return c.Get("a").Err() == redis.Nil }

func GoodBoth(db *sql.DB, one bool, name *string) bool {
	var err error
	if one {
		err = db.QueryRow("SELECT 1").Scan(name)
	} else {
		_, err = db.Exec("DELETE FROM users")
	}
	return err == sql.ErrNoRows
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
