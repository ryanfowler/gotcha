package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestNeverFails checks that a path that needs the error of a function that never fails gives no finding.
func TestNeverFails(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleResourceLeak, map[string]string{
		"keys/keys.go": `package keys

import "crypto/rand"

func New() ([]byte, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return key, nil
}
`,
		"p/p.go": `package p

import (
	"bytes"
	"crypto/rand"
	"errors"
	"net"
	"os"

	"keys"
)

func use(...any) {}

func GoodRand() (net.Listener, error) {
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		return nil, err
	}
	if _, err := rand.Read(make([]byte, 8)); err != nil {
		return nil, err
	}
	return ln, nil
}

func GoodOtherPackage() (net.Listener, []byte, error) {
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		return nil, nil, err
	}
	key, err := keys.New()
	if err != nil {
		return nil, nil, err
	}
	return ln, key, nil
}

func GoodBuffer(buf *bytes.Buffer) (*os.File, error) {
	f, err := os.Open("name")
	if err != nil {
		return nil, err
	}
	if _, err := buf.WriteString("x"); err != nil {
		return nil, err
	}
	return f, nil
}

const strict = false

func excluded(n int) error {
	if strict {
		return errors.New("strict")
	}
	use(n)
	return nil
}

func GoodExcluded() (*os.File, error) {
	f, err := os.Open("name")
	if err != nil {
		return nil, err
	}
	if err := excluded(1); err != nil {
		return nil, err
	}
	return f, nil
}

// A deferred call reads the result.
func logged(n int) (err error) {
	defer func() { use(err) }()
	use(n)
	return nil
}

// The function gives the error of a recovered panic.
func recovered(f func()) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = errors.New("panic")
		}
	}()
	f()
	return nil
}

func BadRecovered(f func()) (*os.File, error) {
	file, err := os.Open("name") // want "is not closed"
	if err != nil {
		return nil, err
	}
	if err := recovered(f); err != nil {
		return nil, err
	}
	return file, nil
}

func remove(err *error) { *err = os.Remove("name") }

// The deferred call gets the address of the result.
func deferred(n int) (err error) {
	defer remove(&err)
	use(n)
	return nil
}

func BadDeferred() (*os.File, error) {
	file, err := os.Open("name") // want "is not closed"
	if err != nil {
		return nil, err
	}
	if err := deferred(1); err != nil {
		return nil, err
	}
	return file, nil
}

func GoodLogged() (*os.File, error) {
	file, err := os.Open("name")
	if err != nil {
		return nil, err
	}
	if err := logged(1); err != nil {
		return nil, err
	}
	return file, nil
}

// A panic of f skips the last store.
func partial(f func()) (err error) {
	defer func() { recover() }()
	err = errors.New("not complete")
	f()
	err = nil
	return err
}

func BadPartial(f func()) (*os.File, error) {
	file, err := os.Open("name") // want "is not closed"
	if err != nil {
		return nil, err
	}
	if err := partial(f); err != nil {
		return nil, err
	}
	return file, nil
}

type typedError struct{}

func (*typedError) Error() string { return "" }

// The error is not nil: it holds a nil pointer.
func typed() error {
	var err *typedError
	return err
}

func BadTyped() (*os.File, error) {
	f, err := os.Open("name") // want "is not closed"
	if err != nil {
		return nil, err
	}
	if err := typed(); err != nil {
		return nil, err
	}
	return f, nil
}

type writer interface{ Write([]byte) (int, error) }

// The dynamic type of w can fail.
func BadInterface(w writer) (*os.File, error) {
	f, err := os.Open("name") // want "is not closed"
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(nil); err != nil {
		return nil, err
	}
	return f, nil
}

func first(n int) error { return second(n - 1) }

func second(n int) error {
	if n < 0 {
		return errors.New("negative")
	}
	return first(n)
}

func BadRecursive() (*os.File, error) {
	f, err := os.Open("name") // want "is not closed"
	if err != nil {
		return nil, err
	}
	if err := first(1); err != nil {
		return nil, err
	}
	return f, nil
}

// The variable err gets the error of a second call.
func BadSecond(buf *bytes.Buffer) (*os.File, error) {
	f, err := os.Open("name") // want "is not closed"
	if err != nil {
		return nil, err
	}
	_, err = buf.WriteString("x")
	if err == nil {
		err = os.Remove("name")
	}
	if err != nil {
		return nil, err
	}
	return f, nil
}
`,
	}, "p")
}

// TestNeverFailsWith checks the calls whose arguments show that they never fail.
func TestNeverFailsWith(t *testing.T) {
	t.Parallel()
	options := `package server

import "errors"

type Server struct{ name string }

type Option func(*Server) error

func New(id int, opts ...Option) (*Server, error) {
	s := &Server{}
	for _, opt := range opts {
		if err := opt(s); err != nil {
			return s, err
		}
	}
	return s, nil
}

func Changes(opts ...Option) error {
	opts[0] = func(*Server) error { return errors.New("changed") }
	for _, opt := range opts {
		if err := opt(nil); err != nil {
			return err
		}
	}
	return nil
}

func Run(f func() error) error { return f() }

func Name(name string) Option {
	return func(s *Server) error {
		s.name = name
		return nil
	}
}

func Checked(name string) Option {
	return func(s *Server) error {
		if name == "" {
			return errors.New("no name")
		}
		return nil
	}
}
`
	open := func(name, want, call string) string {
		if want != "" {
			want = " // want \"" + want + "\""
		}
		return `
func ` + name + `(opts []server.Option, own server.Option) (*os.File, error) {
	f, err := os.Open("name")` + want + `
	if err != nil {
		return nil, err
	}
	if ` + call + `; err != nil {
		return nil, err
	}
	return f, nil
}
`
	}
	const closed = "is not closed"
	runFiles(t, report.RuleResourceLeak, map[string]string{
		"server/server.go": options,
		"p/p.go": `package p

import (
	"encoding/json"
	"errors"
	"os"
	"time"

	"server"
)

type user struct {
	Name   string
	Roles  []string
	Limits map[int]uint8
	Next   *struct{ ID int }
	Skip   chan int ` + "`json:\"-\"`" + `
	hidden func()
}

type node struct{ Next *node }

type special struct{ text string }

func (*special) MarshalText() ([]byte, error) { return nil, errors.New("special") }

type hasSpecial struct{ special }
` +
			open("GoodNone", "", "_, err := server.New(1)") +
			open("GoodOption", "", `_, err := server.New(1, server.Name("a"), server.Name("b"))`) +
			open("GoodRun", "", "err := server.Run(func() error { return nil })") +
			open("BadOption", closed, `_, err := server.New(1, server.Name("a"), server.Checked("b"))`) +
			open("BadOptions", closed, "_, err := server.New(1, opts...)") +
			open("BadPart", closed, `_, err := server.New(1, append(opts, server.Name("a"))...)`) +
			open("BadCopied", closed, "_, err := server.New(1, opts[1:]...)") +
			open("BadOwn", closed, "_, err := server.New(1, own)") +
			open("BadChanges", closed, `err := server.Changes(server.Name("a"))`) +
			open("BadRun", closed, `err := server.Run(func() error { return os.Remove("name") })`) +
			open("GoodStruct", "", "_, err := json.Marshal(user{})") +
			open("GoodIndent", "", `_, err := json.MarshalIndent([]*user{}, "", " ")`) +
			open("BadFloat", closed, "_, err := json.Marshal([]float64{1})") +
			open("BadAny", closed, "_, err := json.Marshal(map[string]any{})") +
			open("BadNode", closed, "_, err := json.Marshal(&node{})") +
			open("BadTime", closed, "_, err := json.Marshal(time.Now())") +
			open("BadMethod", closed, "_, err := json.Marshal(hasSpecial{})") +
			open("BadNumber", closed, `_, err := json.Marshal(json.Number("x"))`),
	}, "p")
}

// TestNeverFailsHandlers checks the rules about handlers and ignored errors.
func TestNeverFailsHandlers(t *testing.T) {
	t.Parallel()
	const start = "package p\n\nimport (\n\t\"encoding/json\"\n\t\"log\"\n\t\"net/http\"\n)\n\nvar _ = json.Marshal\nvar _ = log.Fatal\n"
	runFiles(t, report.RuleHeaderAfterReply, map[string]string{"p/p.go": start + `
func Good(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusForbidden)
	body, err := json.Marshal(map[string]string{"a": "b"})
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Write(body)
}

func Bad(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusForbidden)
	body, err := json.Marshal(map[string]string{"a": "b"})
	if err == nil {
		w.Header().Set("Content-Type", "application/json") // want "does not get"
		return
	}
	w.Write(body)
}
`}, "p")
	runFiles(t, report.RuleFatalInHandler, map[string]string{"p/p.go": start + `
func subscribe(ch chan int) error {
	ch <- 1
	return nil
}

func good(w http.ResponseWriter, r *http.Request) {
	if err := subscribe(make(chan int, 1)); err != nil {
		log.Fatal(err)
	}
}

func bad(w http.ResponseWriter, r *http.Request) {
	if _, err := http.Get("http://localhost"); err != nil {
		log.Fatal(err) // want "handler"
	}
}

func init() {
	http.HandleFunc("/good", good)
	http.HandleFunc("/bad", bad)
}
`}, "p")
	runFiles(t, report.RuleStaleError, map[string]string{"p/p.go": start + `
func Good(v map[string]int, w http.ResponseWriter, err error) error {
	if err != nil {
		return err
	}
	json.Marshal(v)
	if err != nil {
		return err
	}
	return nil
}

func Bad(data []byte, v any, err error) error {
	if err != nil {
		return err
	}
	json.Unmarshal(data, v)
	if err != nil { // want "always nil"
		return err
	}
	return nil
}
`}, "p")
}

// TestNeverFailsConstants checks calls that read constant texts.
func TestNeverFailsConstants(t *testing.T) {
	t.Parallel()
	const imports = `package p

import (
	"context"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"time"
)

const service = "https://example.com/api"

var _ context.Context
var _ io.Reader
var _ = log.Println
var _ = os.Open
var _ = time.Second
var _ = url.Parse
var _ = http.NewRequest
`
	runRule(t, report.RuleUseAfterError, imports+`
func GoodParse() string {
	u, err := url.Parse(service)
	if err != nil {
		log.Println(err)
	}
	return u.Path
}

func GoodRequest(body io.Reader) *http.Request {
	uri := "https://example.com/token"
	r, err := http.NewRequest(http.MethodPost, uri, body)
	if err != nil {
		log.Println(err)
	}
	r.Header.Set("Accept", "text/plain")
	return r
}

func GoodContext(ctx context.Context) *http.Request {
	r, err := http.NewRequestWithContext(ctx, "GET", service, nil)
	if err != nil {
		log.Println(err)
	}
	r.Header.Set("Accept", "text/plain")
	return r
}

func BadContext() *http.Request {
	r, err := http.NewRequestWithContext(nil, "GET", service, nil)
	if err != nil {
		log.Println(err)
	}
	r.Header.Set("Accept", "text/plain") // want "from NewRequestWithContext is nil"
	return r
}

func BadContextOnPath(set bool) *http.Request {
	var ctx context.Context
	if set {
		ctx = context.Background()
	}
	r, err := http.NewRequestWithContext(ctx, "GET", service, nil)
	if err != nil {
		log.Println(err)
	}
	r.Header.Set("Accept", "text/plain") // want "from NewRequestWithContext is nil"
	return r
}

func BadContextOnPaths(first, second bool) *http.Request {
	var ctx context.Context
	if first {
		ctx = context.Background()
	}
	if second {
		ctx = context.TODO()
	}
	r, err := http.NewRequestWithContext(ctx, "GET", service, nil)
	if err != nil {
		log.Println(err)
	}
	r.Header.Set("Accept", "text/plain") // want "from NewRequestWithContext is nil"
	return r
}

func GoodContextInLoop(ctx context.Context, keys []string) *http.Request {
	for _, key := range keys {
		if key != "" {
			ctx = context.WithValue(ctx, key, true)
		}
	}
	r, err := http.NewRequestWithContext(ctx, "GET", service, nil)
	if err != nil {
		log.Println(err)
	}
	r.Header.Set("Accept", "text/plain")
	return r
}

func BadText() string {
	u, err := url.Parse("https://example.com/%zz")
	if err != nil {
		log.Println(err)
	}
	return u.Path // want "from Parse is nil"
}

func BadMethod() *http.Request {
	r, err := http.NewRequest("GET it", service, nil)
	if err != nil {
		log.Println(err)
	}
	r.Header.Set("Accept", "text/plain") // want "from NewRequest is nil"
	return r
}

func BadPart(region string) *http.Request {
	r, err := http.NewRequest("GET", "https://"+region+".example.com", nil)
	if err != nil {
		log.Println(err)
	}
	r.Header.Set("Accept", "text/plain") // want "from NewRequest is nil"
	return r
}

func BadSetting(set bool) string {
	address := service
	if set {
		address = os.Getenv("ADDRESS")
	}
	u, err := url.Parse(address)
	if err != nil {
		log.Println(err)
	}
	return u.Path // want "from Parse is nil"
}
`)
	runRule(t, report.RuleEarlyUse, imports+`
func Good() (*http.Request, error) {
	r, err := http.NewRequest("GET", service, nil)
	r.Header.Set("Accept", "text/plain")
	if err != nil {
		return nil, err
	}
	return r, nil
}

func Bad(address string) (*http.Request, error) {
	r, err := http.NewRequest("GET", address, nil)
	r.Header.Set("Accept", "text/plain") // want "from NewRequest is nil"
	if err != nil {
		return nil, err
	}
	return r, nil
}
`)
	runRule(t, report.RuleResourceLeak, imports+`
func Good() (*os.File, time.Duration, error) {
	f, err := os.Open("name")
	if err != nil {
		return nil, 0, err
	}
	d, err := time.ParseDuration("5m")
	if err != nil {
		return nil, 0, err
	}
	return f, d, nil
}

func Bad() (*os.File, time.Duration, error) {
	f, err := os.Open("name") // want "is not closed"
	if err != nil {
		return nil, 0, err
	}
	d, err := time.ParseDuration("5 minutes")
	if err != nil {
		return nil, 0, err
	}
	return f, d, nil
}
`)
}

// TestNeverFailsForObject checks calls of functions that fail only for a nil argument.
func TestNeverFailsForObject(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleUseAfterError, map[string]string{
		"message/message.go": `package message

import "errors"

type Message struct{ ID int }

var ErrNil = errors.New("no message")

func Convert(m *Message) (*Message, error) {
	if m == nil {
		return nil, ErrNil
	}
	return &Message{m.ID}, nil
}

func ConvertTwice(m *Message) (*Message, error) { return Convert(m) }

func ConvertChecked(m *Message) (*Message, error) {
	if m == nil || m.ID == 0 {
		return nil, ErrNil
	}
	return &Message{m.ID}, nil
}

func ConvertBoth(m, other *Message) (*Message, error) {
	if m == nil || other == nil {
		return nil, ErrNil
	}
	return &Message{m.ID + other.ID}, nil
}

func ConvertDefault(m *Message) (*Message, error) {
	if m == nil {
		m = &Message{}
	}
	return m, nil
}

func ConvertOnlyNil(m *Message) (*Message, error) {
	if m != nil {
		return nil, ErrNil
	}
	return &Message{}, nil
}
`,
		"p/p.go": `package p

import (
	"log"

	"message"
)

func GoodAddress(id int) int {
	var m message.Message
	m.ID = id
	reply, err := message.Convert(&m)
	if err != nil {
		log.Println(err)
	}
	return reply.ID
}

func GoodTwice() int {
	reply, err := message.ConvertTwice(&message.Message{})
	if err != nil {
		log.Println(err)
	}
	return reply.ID
}

func BadTwice(m *message.Message) int {
	reply, err := message.ConvertTwice(m)
	if err != nil {
		log.Println(err)
	}
	return reply.ID // want "from ConvertTwice is nil"
}

func GoodDefault(m *message.Message) int {
	reply, err := message.ConvertDefault(m)
	if err != nil {
		log.Println(err)
	}
	return reply.ID
}

func GoodBoth() int {
	reply, err := message.ConvertBoth(&message.Message{}, &message.Message{})
	if err != nil {
		log.Println(err)
	}
	return reply.ID
}

func BadGiven(find func() *message.Message) int {
	reply, err := message.Convert(find())
	if err != nil {
		log.Println(err)
	}
	return reply.ID // want "from Convert is nil"
}

func BadChecked() int {
	reply, err := message.ConvertChecked(&message.Message{})
	if err != nil {
		log.Println(err)
	}
	return reply.ID // want "from ConvertChecked is nil"
}

func BadBoth(other *message.Message) int {
	reply, err := message.ConvertBoth(&message.Message{}, other)
	if err != nil {
		log.Println(err)
	}
	return reply.ID // want "from ConvertBoth is nil"
}

func BadOnlyNil() int {
	reply, err := message.ConvertOnlyNil(&message.Message{})
	if err != nil {
		log.Println(err)
	}
	return reply.ID // want "from ConvertOnlyNil is nil"
}
`,
	}, "p")
}

// TestAddressOfListener checks that the address of a TCP listener always has a host and a port, and one type.
func TestAddressOfListener(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleResourceLeak, `package p

import (
	"errors"
	"net"
)

func GoodSplit(host string) (net.Listener, string, error) {
	l, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		return nil, "", err
	}
	_, port, err := net.SplitHostPort(l.Addr().String())
	if err != nil {
		return nil, "", err
	}
	return l, port, nil
}

func GoodType() (net.Listener, int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, 0, err
	}
	addr, ok := l.Addr().(*net.TCPAddr)
	if !ok {
		return nil, 0, errors.New("no TCP address")
	}
	return l, addr.Port, nil
}

func BadNetwork(network, address string) (net.Listener, string, error) {
	l, err := net.Listen(network, address) // want "not closed"
	if err != nil {
		return nil, "", err
	}
	_, port, err := net.SplitHostPort(l.Addr().String())
	if err != nil {
		return nil, "", err
	}
	return l, port, nil
}

func BadUnix(path string) (net.Listener, int, error) {
	l, err := net.Listen("unix", path) // want "not closed"
	if err != nil {
		return nil, 0, err
	}
	addr, ok := l.Addr().(*net.TCPAddr)
	if !ok {
		return nil, 0, errors.New("no TCP address")
	}
	return l, addr.Port, nil
}

func BadText(address string) (net.Listener, string, error) {
	l, err := net.Listen("tcp", address) // want "not closed"
	if err != nil {
		return nil, "", err
	}
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, "", err
	}
	return l, port, nil
}
`)
}
