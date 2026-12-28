package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

const websocketStub = `package websocket

import (
	"io"
	"net/http"
)

type Conn struct{}

func (c *Conn) ReadMessage() (kind int, message []byte, err error) { return 0, nil, io.EOF }
func (c *Conn) ReadJSON(v any) error                               { return io.EOF }
func (c *Conn) WriteMessage(kind int, message []byte) error           { return io.EOF }

type Upgrader struct{}

func (u *Upgrader) Upgrade(w http.ResponseWriter, r *http.Request, h http.Header) (*Conn, error) { return nil, nil }

type Dialer struct{}

func (d *Dialer) Dial(url string, h http.Header) (*Conn, *http.Response, error) { return nil, nil, nil }

var DefaultDialer = &Dialer{}
`

func TestClientStopsServer(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleClientStopsServer, map[string]string{
		"github.com/gorilla/websocket/websocket.go": websocketStub,
		"p/p.go": `package p

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"

	"github.com/gorilla/websocket"
)

var upgrader websocket.Upgrader

type client struct{ conn *websocket.Conn }

type event struct {
	Type string
	Data any
}

func use(...any) {}

func serve(w http.ResponseWriter, r *http.Request) {
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	c := &client{conn: conn}
	go c.entry()
	go c.nested()
	go c.field()
	go c.raw()
	go c.join()
	go c.examined()
	go c.examinedByCaller()
	go c.switched()
	go c.recovered()
	go c.safeRaw()
	go c.write()
	go c.fieldOfCaller()
	go c.onlyValue()
	go c.fieldReplaced()
	go c.fieldRefused()
	go c.header()
	go c.decode()
	go func() {
		for {
			_, data, err := c.conn.ReadMessage()
			if err != nil {
				return
			}
			use(strings.Split(string(data), ":")[1]) // want "less than 2 parts"
		}
	}()
	c.inHandler()
}

func (c *client) entry() {
	for {
		var message map[string]any
		if err := c.conn.ReadJSON(&message); err != nil {
			return
		}
		use(message["room"].(string)) // want "no correct value for \"room\""
	}
}

func (c *client) nested() {
	_, data, _ := c.conn.ReadMessage()
	var message map[string]any
	json.Unmarshal(data, &message)
	use(message["data"].(map[string]any)["id"].(float64)) // want "no correct value for \"data\""
}

func (c *client) field() {
	var e event
	for c.conn.ReadJSON(&e) == nil {
		if e.Type == "move" {
			use(e.Data.(map[string]any)) // want "the field Data of the message has a different type"
		}
	}
}

func (c *client) raw() {
	for {
		_, data, err := c.conn.ReadMessage()
		if err != nil {
			return
		}
		data = bytes.TrimSpace(data)
		switch data[0] { // want "the message is too short"
		case 'a':
		}
	}
}

func (c *client) join() {
	for {
		_, data, err := c.conn.ReadMessage()
		if err != nil {
			return
		}
		c.handle(string(data))
	}
}

func (c *client) handle(text string) {
	parts := strings.Split(text, " ")
	switch parts[0] {
	case "join":
		use(parts[1]) // want "less than 2 parts"
	}
}

func (c *client) examined() {
	var message map[string]any
	for c.conn.ReadJSON(&message) == nil {
		if room, ok := message["room"].(string); ok {
			use(room, message["room"].(string))
		}
	}
	var e event
	for c.conn.ReadJSON(&e) == nil {
		if _, ok := e.Data.(string); ok {
			use(e.Data.(string))
		}
	}
	_, data, _ := c.conn.ReadMessage()
	if parts := strings.Split(string(data), " "); len(parts) == 2 {
		use(parts[1])
	}
}

func (c *client) examinedByCaller() {
	_, data, _ := c.conn.ReadMessage()
	if strings.HasPrefix(string(data), "join ") {
		c.examinedText(string(data))
	}
	var message map[string]any
	json.Unmarshal(data, &message)
	if message["room"] != nil {
		c.examinedEntry(message)
	}
}

func (c *client) examinedText(text string) { use(strings.Split(text, " ")[1]) }

func (c *client) examinedEntry(message map[string]any) { use(message["room"].(string)) }

func (c *client) switched() {
	var e event
	for c.conn.ReadJSON(&e) == nil {
		switch data := e.Data.(type) {
		case string:
			use(data)
		}
	}
}

func (c *client) fieldOfCaller() {
	var e event
	if c.conn.ReadJSON(&e) != nil {
		return
	}
	c.useValue(e)
	if _, ok := e.Data.(string); ok {
		c.usePointer(&e)
	}
}

func (c *client) useValue(e event) { use(e.Type, e.Data.(string)) }

func (c *client) usePointer(e *event) { use(e.Data.(string)) }

func (c *client) onlyValue() {
	var e event
	c.conn.ReadJSON(&e)
	c.useOnly(e)
}

func (c *client) useOnly(e event) {
	use(e.Data.(string)) // want "the field Data of the message has a different type"
}

func (c *client) fieldReplaced() {
	var e event
	c.conn.ReadJSON(&e)
	e.Data = "text"
	use(e.Data.(string))
}

func (c *client) fieldRefused() {
	var e event
	c.conn.ReadJSON(&e)
	if isCorrect(e) {
		use(e.Data.(string))
	}
}

func isCorrect(e event) bool {
	_, ok := e.Data.(string)
	return ok
}

func (c *client) header() {
	_, data, err := c.conn.ReadMessage()
	if err != nil {
		return
	}
	use(data[0:4]) // want "the message is too short"
}

func (c *client) recovered() {
	defer func() { recover() }()
	var message map[string]any
	c.conn.ReadJSON(&message)
	c.unsafe(message)
}

func (c *client) unsafe(message map[string]any) { use(message["room"].(string)) }

func (c *client) safeRaw() {
	_, data, _ := c.conn.ReadMessage()
	if len(data) == 0 {
		return
	}
	use(data[0], strings.Split(string(data), " ")[0])
}

// net/http recovers from the panic.
func (c *client) inHandler() {
	var message map[string]any
	c.conn.ReadJSON(&message)
	use(message["room"].(string))
}

func listen() {
	listener, _ := net.Listen("tcp", ":4000")
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go lines(conn)
		go scan(conn)
		go safeLine(conn)
		go echo(conn)
		go packet(conn)
		go commands(conn)
		go checked(conn)
		go local(conn)
	}
}

func lines(conn net.Conn) {
	reader := bufio.NewReader(conn)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		use(line[0])
		use(strings.Fields(line)[0]) // want "the message has no words"
	}
}

func scan(conn net.Conn) {
	scanner := bufio.NewScanner(conn)
	for scanner.Scan() {
		command := strings.SplitN(scanner.Text(), " ", 2)
		use(command[0])
		use(command[1]) // want "less than 2 parts"
	}
}

func echo(conn net.Conn) {
	buffer := make([]byte, 1024)
	for {
		n, err := conn.Read(buffer)
		if err == io.EOF {
			return
		}
		if err != nil {
			log.Fatal(err) // want "ends the process if the client closes the connection"
		}
		use(strings.Split(string(buffer[:n]), " ")[0])
		conn.Write(buffer[:n])
	}
}

func packet(conn net.Conn) {
	buffer := make([]byte, 1024)
	n, err := conn.Read(buffer)
	if err != nil {
		return
	}
	use(buffer[4:])
	use(strings.Split(string(buffer[:n]), " ")[1]) // want "less than 2 parts"
}

func commands(conn net.Conn) {
	decoder := json.NewDecoder(conn)
	for {
		var command map[string]any
		if decoder.Decode(&command) != nil {
			return
		}
		use(command["name"].(string)) // want "no correct value for \"name\""
	}
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func checked(conn net.Conn) {
	_, err := fmt.Fprintln(conn, "hello")
	check(err) // want "panics if the client closes the connection"
}

func local(conn net.Conn) {
	file, err := os.Open("data")
	if err != nil {
		log.Fatal(err)
	}
	if _, err := io.Copy(conn, file); err != nil {
		log.Print(err)
	}
}

// A program for one client.
func once() {
	listener, _ := net.Listen("tcp", ":4001")
	conn, _ := listener.Accept()
	go func() {
		if _, err := conn.Write([]byte("hello")); err != nil {
			log.Fatal(err)
		}
	}()
}

func (c *client) write() {
	defer func() { recover() }()
	if err := c.conn.WriteMessage(1, nil); err != nil {
		fmt.Println(err)
		os.Exit(1) // want "ends the process if the client closes the connection"
	}
}

func (c *client) decode() {
	_, data, err := c.conn.ReadMessage()
	if err != nil {
		return
	}
	var e event
	if err := json.Unmarshal(data, &e); err != nil {
		panic(err) // want "panics if the message of a client is not correct"
	}
}

func safeLine(conn net.Conn) {
	line, _ := bufio.NewReader(conn).ReadString('\n')
	if line = strings.TrimSpace(line); line != "" {
		use(strings.Fields(line)[0])
	}
}
`,
		"q/q.go": `package q

import (
	"net"
	"net/http"

	"bufio"
	"strings"

	"github.com/gorilla/websocket"
)

var upgrader websocket.Upgrader

func proxy(w http.ResponseWriter, r *http.Request) {
	conn, _ := upgrader.Upgrade(w, r, nil)
	other, _, _ := websocket.DefaultDialer.Dial("ws://server", nil)
	go read(conn)
	go read(other)
	server, _ := net.Dial("tcp", "server:4000")
	go line(server)
}

func read(conn *websocket.Conn) {
	var message map[string]any
	conn.ReadJSON(&message)
	println(message["room"].(string))
}

func line(conn net.Conn) {
	text, _ := bufio.NewReader(conn).ReadString('\n')
	println(strings.Split(text, " ")[1])
}
`,
		"rtest/r.go": `package rtest

import (
	"log"
	"net/http"
	"net/http/httptest"

	"github.com/gorilla/websocket"
)

func start() *httptest.Server { return httptest.NewServer(http.HandlerFunc(serve)) }

// A server for the tests of a different package.
func serve(w http.ResponseWriter, r *http.Request) {
	conn, _ := new(websocket.Upgrader).Upgrade(w, r, nil)
	go func() {
		if _, _, err := conn.ReadMessage(); err != nil {
			log.Fatal(err)
		}
	}()
}
`,
	}, "p", "q", "rtest")
}

// A second call of Scanner.Text gives the same text only if no code uses the scanner between the calls.
func TestClientStopsServerScanner(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleClientStopsServer, map[string]string{"p/p.go": `package p

import (
	"bufio"
	"log"
	"net"
	"strings"
)

func Serve(l net.Listener) {
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		go contains(conn)
		go count(conn)
		go parts(conn)
		go unchecked(conn)
		go next(conn)
		go helper(conn)
		go twoScanners(conn)
		go (&reader{bufio.NewScanner(conn)}).read()
	}
}

func contains(conn net.Conn) {
	s := bufio.NewScanner(conn)
	for s.Scan() {
		if !strings.Contains(s.Text(), " ") {
			continue
		}
		log.Print(strings.Split(s.Text(), " ")[1])
	}
}

func count(conn net.Conn) {
	s := bufio.NewScanner(conn)
	for s.Scan() {
		if strings.Count(s.Text(), ":") != 1 {
			continue
		}
		log.Print(strings.Split(s.Text(), ":")[1])
	}
}

func parts(conn net.Conn) {
	s := bufio.NewScanner(conn)
	for s.Scan() {
		if len(strings.Split(s.Text(), ":")) == 2 {
			log.Print(strings.Split(s.Text(), ":")[1])
		}
	}
}

func unchecked(conn net.Conn) {
	s := bufio.NewScanner(conn)
	for s.Scan() {
		log.Print(s.Text())
		log.Print(strings.Split(s.Text(), " ")[1]) // want "client"
	}
}

func next(conn net.Conn) {
	s := bufio.NewScanner(conn)
	for s.Scan() {
		if !strings.Contains(s.Text(), " ") {
			continue
		}
		s.Scan()
		log.Print(strings.Split(s.Text(), " ")[1]) // want "client"
	}
}

func skip(s *bufio.Scanner) { s.Scan() }

func helper(conn net.Conn) {
	s := bufio.NewScanner(conn)
	for s.Scan() {
		if !strings.Contains(s.Text(), " ") {
			continue
		}
		skip(s)
		log.Print(strings.Split(s.Text(), " ")[1]) // want "client"
	}
}

type reader struct{ s *bufio.Scanner }

func (r *reader) next() { r.s.Scan() }

func (r *reader) read() {
	for r.s.Scan() {
		if !strings.Contains(r.s.Text(), " ") {
			continue
		}
		r.next()
		log.Print(strings.Split(r.s.Text(), " ")[1]) // want "client"
	}
}

func twoScanners(conn net.Conn) {
	s, other := bufio.NewScanner(conn), bufio.NewScanner(conn)
	for s.Scan() && other.Scan() {
		if !strings.Contains(other.Text(), " ") {
			continue
		}
		log.Print(strings.Split(s.Text(), " ")[1]) // want "client"
	}
}
`}, "p")
}
