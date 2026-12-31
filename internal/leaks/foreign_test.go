package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestForeignResources checks the resources of packages outside the standard library.
func TestForeignResources(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleResourceLeak, map[string]string{
		"google.golang.org/grpc/grpc.go": `package grpc

type ClientConnInterface interface{ Invoke(method string) error }
type ClientConn struct{}

func (c *ClientConn) Invoke(method string) error { return nil }
func (c *ClientConn) Close() error               { return nil }

func NewClient(target string) (*ClientConn, error) { return nil, nil }
`,
		"pb/pb.go": `package pb

import "google.golang.org/grpc"

type UserClient interface {
	Get(id int) (string, error)
	Watch() (Stream, error)
}
type Stream interface{ Recv() (string, error) }
type userClient struct{ cc grpc.ClientConnInterface }

func (c *userClient) Get(id int) (string, error) { return "", c.cc.Invoke("get") }

func (c *userClient) Watch() (Stream, error) { return nil, c.cc.Invoke("watch") }

func NewUserClient(cc grpc.ClientConnInterface) UserClient { return &userClient{cc} }
`,
		"github.com/gorilla/websocket/websocket.go": `package websocket

import "net/http"

type Conn struct{}
type Dialer struct{}

func (c *Conn) WriteMessage(kind int, data []byte) error
func (c *Conn) Close() error                             { return nil }

func (d *Dialer) Dial(url string, header http.Header) (*Conn, *http.Response, error) {
	return nil, nil, nil
}
`,
		"github.com/jackc/pgx/v5/pgx.go": `package pgx

type Rows interface {
	Next() bool
	Scan(dest ...any) error
	Err() error
	Close()
}

type Tx interface {
	Exec(query string) error
	Commit() error
	Rollback() error
	Conn() any
}
`,
		"github.com/jackc/pgx/v5/pgxpool/pool.go": `package pgxpool

import "github.com/jackc/pgx/v5"

type Pool struct{}

func (p *Pool) Query(query string) (pgx.Rows, error) { return nil, nil }
func (p *Pool) Begin() (pgx.Tx, error)               { return nil, nil }
`,
		"golang.org/x/crypto/ssh/ssh.go": `package ssh

type Conn interface{ Close() error }
type Client struct{ Conn }
type PublicKey interface{ Type() string }
type ClientConfig struct {
	User            string
	HostKeyCallback func(host string, key PublicKey) error
}

func (c *Client) Run(command string) error

func Dial(network, addr string, config *ClientConfig) (*Client, error) { return nil, nil }
`,
		"github.com/rabbitmq/amqp091-go/amqp.go": `package amqp091

import "time"

type Connection struct{}
type Channel struct{}

func Dial(url string) (*Connection, error)            { return nil, nil }
func (c *Connection) Channel() (*Channel, error)      { return nil, nil }
func (c *Connection) Close() error                    { return nil }
func (c *Connection) CloseDeadline(t time.Time) error { return nil }
func (c *Connection) Ping() error
func (c *Channel) Publish(name string) error
func (c *Channel) Close() error                       { return nil }
`,
		"github.com/sirupsen/logrus/logrus.go": `package logrus

type Entry struct{}

func WithError(err error) *Entry          { return nil }
func (e *Entry) Panic(args ...any)        {}
func (e *Entry) Error(args ...any)        {}
`,
		"p/broker.go": `package p

import (
	"time"

	amqp "github.com/rabbitmq/amqp091-go"
	"github.com/sirupsen/logrus"
)

// The close of a connection also closes its channels.
func GoodChannelOfConnection(url string) error {
	conn, err := amqp.Dial(url)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Channel()
	return err
}

func GoodCloseDeadline(url string) (*amqp.Connection, error) {
	conn, err := amqp.Dial(url)
	if err != nil {
		return nil, err
	}
	if err := conn.Ping(); err != nil {
		conn.CloseDeadline(time.Now())
		return nil, err
	}
	return conn, nil
}

func GoodChannelCloseWithArgument(url string) (err error) {
	conn, err := amqp.Dial(url)
	if err != nil {
		return err
	}
	defer func(conn *amqp.Connection) {
		if closeErr := conn.Close(); closeErr != nil {
			err = closeErr
		}
	}(conn)
	ch, err := conn.Channel()
	if err != nil {
		return err
	}
	return ch.Publish("a")
}

func GoodChannelCloseInClosure(url string) (err error) {
	conn, err := amqp.Dial(url)
	if err != nil {
		return err
	}
	defer func() { err = conn.Close() }()
	ch, err := conn.Channel()
	if err != nil {
		return err
	}
	return ch.Publish("a")
}

func BadChannelClosureUsesConnection(url string, conn *amqp.Connection) error {
	defer func() { println(conn) }()
	ch, err := conn.Channel() // want "the channel of the message broker from Channel is not closed"
	if err != nil {
		return err
	}
	return ch.Publish("a")
}

// The close of a different connection does not close the channel.
func BadChannelOfOther(conn, other *amqp.Connection) error {
	defer func(c *amqp.Connection) { c.Close() }(other)
	ch, err := conn.Channel() // want "the channel of the message broker from Channel is not closed"
	if err != nil {
		return err
	}
	return ch.Publish("a")
}

func GoodPanic(url string) *amqp.Connection {
	conn, err := amqp.Dial(url)
	if err != nil {
		return nil
	}
	if err := conn.Ping(); err != nil {
		logrus.WithError(err).Panic("no channel")
		return nil
	}
	return conn
}

func BadNoPanic(url string) *amqp.Connection {
	conn, err := amqp.Dial(url) // want "the connection to the message broker from Dial is not closed"
	if err != nil {
		return nil
	}
	if err := conn.Ping(); err != nil {
		logrus.WithError(err).Error("no answer")
		return nil
	}
	return conn
}
`,
		"p/p.go": `package p

import (
	"errors"
	"io"
	"net/http"

	"github.com/gorilla/websocket"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc"
	"pb"
)

func GoodRemote(addr string) error {
	client, err := ssh.Dial("tcp", addr, nil)
	if err != nil {
		return err
	}
	defer client.Close()
	return client.Run("true")
}

func GoodRemoteInLiteral(addr string) error {
	client, err := ssh.Dial("tcp", addr, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err := client.Close(); err != nil {
			println("close")
		}
	}()
	return client.Run("true")
}

// The login never succeeds.
func GoodKeyOnly(addr string) (found ssh.PublicKey) {
	_, _ = ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User: "test",
		HostKeyCallback: func(_ string, key ssh.PublicKey) error {
			found = key
			return errors.New("only the key is wanted")
		},
	})
	return found
}

func BadChangedConfig(addr string) {
	config := &ssh.ClientConfig{HostKeyCallback: func(_ string, _ ssh.PublicKey) error { return errors.New("refuse") }}
	allow(config)
	_, _ = ssh.Dial("tcp", addr, config) // want "the SSH connection from Dial is not closed"
}

func allow(config *ssh.ClientConfig) { config.HostKeyCallback = nil }

func BadKey(addr string) (found ssh.PublicKey) {
	_, _ = ssh.Dial("tcp", addr, &ssh.ClientConfig{ // want "the SSH connection from Dial is not closed"
		HostKeyCallback: func(_ string, key ssh.PublicKey) error {
			found = key
			return nil
		},
	})
	return found
}

func BadRemote(addr string) error {
	client, err := ssh.Dial("tcp", addr, nil) // want "the SSH connection from Dial is not closed"
	if err != nil {
		return err
	}
	if err := client.Run("true"); err != nil {
		return err
	}
	return client.Close()
}

func BadClient(target string) (string, error) {
	conn, err := grpc.NewClient(target) // want "the gRPC connection from NewClient is not closed"
	if err != nil {
		return "", err
	}
	client := pb.NewUserClient(conn)
	return client.Get(1)
}

func GoodClient(target string) (string, error) {
	conn, err := grpc.NewClient(target)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	return pb.NewUserClient(conn).Get(1)
}

// The caller reads from the stream, which uses the connection.
func GoodStream(target string) (pb.Stream, error) {
	conn, err := grpc.NewClient(target)
	if err != nil {
		return nil, err
	}
	return pb.NewUserClient(conn).Watch()
}

// The caller uses the connection for as long as the program runs.
func GoodReturnedClient(target string) (pb.UserClient, error) {
	conn, err := grpc.NewClient(target)
	if err != nil {
		return nil, err
	}
	return pb.NewUserClient(conn), nil
}

type service struct{ users pb.UserClient }

func (s *service) GoodKeptClient(target string) error {
	conn, err := grpc.NewClient(target)
	if err != nil {
		return err
	}
	s.users = pb.NewUserClient(conn)
	return nil
}

func BadSocket(url string) error {
	conn, _, err := new(websocket.Dialer).Dial(url, nil) // want "the WebSocket connection from Dial is not closed"
	if err != nil {
		return err
	}
	if err := conn.WriteMessage(1, []byte("hello")); err != nil {
		return err
	}
	return conn.Close()
}

func GoodSocket(url string) error {
	conn, resp, err := new(websocket.Dialer).Dial(url, nil)
	if err != nil {
		if resp != nil {
			println(resp.Status)
		}
		return err
	}
	defer conn.Close()
	return conn.WriteMessage(1, []byte("hello"))
}

func BadUpload(r *http.Request) ([]byte, error) {
	f, header, err := r.FormFile("file") // want "the uploaded file from FormFile is not closed"
	if err != nil {
		return nil, err
	}
	println(header.Filename)
	return io.ReadAll(f)
}

func GoodUpload(r *http.Request) ([]byte, error) {
	f, _, err := r.FormFile("file")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	return io.ReadAll(f)
}

func BadRows(db *pgxpool.Pool) (int, error) {
	rows, err := db.Query("select n") // want "the result set from Query is not closed"
	if err != nil {
		return 0, err
	}
	n := 0
	for rows.Next() {
		if err := rows.Scan(&n); err != nil {
			return 0, err
		}
		if n < 0 {
			return 0, errors.New("n is negative")
		}
	}
	return n, rows.Err()
}

// A Scan that fails closes the result set.
func GoodScan(db *pgxpool.Pool) (int, error) {
	rows, err := db.Query("select n")
	if err != nil {
		return 0, err
	}
	n := 0
	for rows.Next() {
		if err := rows.Scan(&n); err != nil {
			return 0, err
		}
	}
	return n, rows.Err()
}

// A dialer that gives a connection always gives the status 101.
func GoodStatus(d *websocket.Dialer, url string) error {
	conn, resp, err := d.Dial(url, nil)
	if err != nil {
		return err
	} else if resp.StatusCode != 101 {
		return errors.New(resp.Status)
	}
	defer conn.Close()
	return conn.WriteMessage(1, nil)
}

func BadStatus(d *websocket.Dialer, url string) error {
	conn, resp, err := d.Dial(url, nil) // want "the WebSocket connection from Dial is not closed"
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusSwitchingProtocols {
		return errors.New(resp.Status)
	}
	return conn.Close()
}

// The last call of Next closes the result set.
func GoodRows(db *pgxpool.Pool) (int, error) {
	rows, err := db.Query("select n")
	if err != nil {
		return 0, err
	}
	n := 0
	for rows.Next() {
		n++
	}
	return n, rows.Err()
}

func BadTx(db *pgxpool.Pool) error {
	tx, err := db.Begin() // want "the transaction from Begin is not closed"
	if err != nil {
		return err
	}
	if err := tx.Exec("delete"); err != nil {
		return err
	}
	return tx.Commit()
}

func GoodTx(db *pgxpool.Pool) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := tx.Exec("delete"); err != nil {
		return err
	}
	return tx.Commit()
}

func GoodConn(db *pgxpool.Pool) (any, error) {
	tx, err := db.Begin()
	if err != nil {
		return nil, err
	}
	return tx.Conn(), nil
}
`}, "p")
}

// TestOpenReaders checks the calls that return an io.ReadCloser and an error.
func TestOpenReaders(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleResourceLeak, map[string]string{
		"example.com/store/store.go": `package store

import "io"

type Store interface {
	Open(key string) (io.ReadCloser, error)
}

func Logs(name string) (io.ReadCloser, error) { return nil, nil }

// Cmd has methods of an exec.Cmd.
type Cmd interface {
	StdoutPipe() (io.ReadCloser, error)
	Wait() error
}
`,
		"example.com/codec/zstd/zstd.go": `package zstd

import "io"

func NewReader(r io.Reader) (io.ReadCloser, error) { return nil, nil }
`,
		"example.com/codec/zip/zip.go": `package zip

import "io"

type File struct{ Name string }

func (f *File) Open() (io.ReadCloser, error) { return nil, nil }
`,
		"example.com/p/p.go": `package p

import (
	"io"

	"example.com/codec/zip"
	"example.com/codec/zstd"
	"example.com/store"
)

func BadLogs(name string) ([]byte, error) {
	logs, err := store.Logs(name) // want "the reader from Logs is not closed"
	if err != nil {
		return nil, err
	}
	return io.ReadAll(logs)
}

func BadObject(s store.Store, key string) ([]byte, error) {
	r, err := s.Open(key) // want "the reader from Open is not closed"
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	return data, r.Close()
}

func GoodObject(s store.Store, key string) ([]byte, error) {
	r, err := s.Open(key)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}

// Wait closes the pipe.
func GoodWait(cmd store.Cmd) ([]byte, error) {
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	defer cmd.Wait()
	return io.ReadAll(out)
}

func BadNoWait(cmd, other store.Cmd) ([]byte, error) {
	out, err := cmd.StdoutPipe() // want "the reader from StdoutPipe is not closed"
	if err != nil {
		return nil, err
	}
	defer other.Wait()
	return io.ReadAll(out)
}

func BadEarlyReturn(cmd store.Cmd) error {
	out, err := cmd.StdoutPipe() // want "the reader from StdoutPipe is not closed if the function returns at p.go:65"
	if err != nil {
		return err
	}
	if _, err := io.ReadAll(out); err != nil {
		return err
	}
	return cmd.Wait()
}

func GoodDiscarded(name string) error {
	_, err := store.Logs(name)
	return err
}

func body(data io.Reader) (io.ReadCloser, error) { return io.NopCloser(data), nil }

func GoodInMemory(data io.Reader) ([]byte, error) {
	r, err := body(data)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func GoodReturned(s store.Store, key string) (io.Reader, error) {
	return s.Open(key)
}

// This reader only has data in memory.
func GoodDecompressed(r io.Reader) ([]byte, error) {
	z, err := zstd.NewReader(r)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(z)
}

func GoodArchived(f *zip.File) ([]byte, error) {
	r, err := f.Open()
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

type request struct{ body io.ReadCloser }

func GoodKept(s store.Store, key string) (*request, error) {
	r, err := s.Open(key)
	if err != nil {
		return nil, err
	}
	return &request{body: r}, nil
}
`,
	}, "example.com/p")
}

// TestSentinelError checks that an error that is equal to a sentinel error is not nil.
func TestSentinelError(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleResourceLeak, `package p

import (
	"errors"
	"os"
)

var errStop = errors.New("stop")

func GoodSentinel(path string) (*os.File, error) {
	f, err := os.Open(path)
	if err == errStop {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return f, nil
}
`)
}
