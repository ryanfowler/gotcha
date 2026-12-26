package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestUnlimitedMessageLength(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleUnlimitedMessage, `package p

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
)

const maxMessage = 1 << 20

var errSize = errors.New("the message is too large")

type header struct {
	Kind uint16
	Size uint32
}

type session struct {
	conn net.Conn
	r    *bufio.Reader
}

func serve(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go simple(conn)
		go limited(conn)
		go structure(conn)
		go func(c net.Conn) {
			defer c.Close()
			frame(c)
			short(c)
			small(c)
			checked(c)
			fixed(c)
			capped(c)
			other(c)
		}(conn)
		s := &session{conn: conn, r: bufio.NewReader(conn)}
		go s.read()
	}
}

func simple(conn net.Conn) {
	header := make([]byte, 4)
	io.ReadFull(conn, header)
	length := binary.BigEndian.Uint32(header)
	message := make([]byte, length) // want "this buffer has the size that the client sends"
	io.ReadFull(conn, message)
}

func structure(conn net.Conn) {
	var h header
	if err := binary.Read(conn, binary.LittleEndian, &h); err != nil {
		return
	}
	message := make([]byte, h.Size) // want "this buffer has the size that the client sends"
	io.ReadFull(conn, message)
}

func frame(r io.Reader) ([]byte, error) {
	var length [8]byte
	if _, err := io.ReadFull(r, length[:]); err != nil {
		return nil, err
	}
	message := make([]byte, int(binary.LittleEndian.Uint64(length[:]))) // want "this buffer has the size that the client sends"
	_, err := io.ReadFull(r, message)
	return message, err
}

func (s *session) read() {
	var length int32
	binary.Read(s.r, binary.BigEndian, &length)
	if length < 4 {
		return
	}
	message := make([]byte, length-4) // want "this buffer has the size that the client sends"
	io.ReadFull(s.r, message)
}

// Correct code.

func limited(conn net.Conn) error {
	header := make([]byte, 4)
	io.ReadFull(conn, header)
	length := int(binary.BigEndian.Uint32(header))
	if length > maxMessage {
		return errSize
	}
	_ = make([]byte, length)
	return nil
}

func short(conn net.Conn) {
	header := make([]byte, 2)
	io.ReadFull(conn, header)
	_ = make([]byte, binary.BigEndian.Uint16(header))
}

func small(conn net.Conn) {
	var length uint8
	binary.Read(conn, binary.BigEndian, &length)
	_ = make([]byte, length)
}

func check(length uint32) error { return nil }

func checked(conn net.Conn) {
	header := make([]byte, 4)
	io.ReadFull(conn, header)
	length := binary.BigEndian.Uint32(header)
	if check(length) != nil {
		return
	}
	_ = make([]byte, length)
}

func fixed(conn net.Conn) {
	var h header
	binary.Read(conn, binary.LittleEndian, &h)
	if h.Size+4 > maxMessage {
		return
	}
	_ = make([]byte, h.Size)
}

func capped(conn net.Conn) {
	header := make([]byte, 4)
	io.ReadFull(conn, header)
	_ = make([]byte, min(binary.BigEndian.Uint32(header), 512))
}

func other(conn net.Conn) {
	header, stored := make([]byte, 4), make([]byte, 4)
	io.ReadFull(conn, header)
	_ = make([]byte, binary.BigEndian.Uint32(stored))
}

func client() {
	conn, _ := net.Dial("tcp", "localhost:80")
	header := make([]byte, 4)
	io.ReadFull(conn, header)
	_ = make([]byte, binary.BigEndian.Uint32(header))
}
`)
	runRule(t, report.RuleUnlimitedMessage, `package p

import (
	"encoding/binary"
	"io"
	"net"
)

func serve() {
	ln, _ := net.Listen("unix", "/run/p.sock")
	conn, _ := ln.Accept()
	header := make([]byte, 4)
	io.ReadFull(conn, header)
	_ = make([]byte, binary.BigEndian.Uint32(header))
}
`)
	runRule(t, report.RuleUnlimitedMessage, `package p

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
)

var errSize = errors.New("the size is not correct")

type header struct {
	Kind uint16
	Size uint32
}

func serve(ln net.Listener) {
	conn, _ := ln.Accept()
	read(conn)
	unrelated(conn, 1, 2, 3, 4, 5, 6, 7)
	late(conn)
	notOne(conn)
	minimum(conn)
	aligned(conn)
	capacity(conn)
	constantFirst(conn)
	written(conn)
	smallLimit(conn)
	fixedSizes(conn)
	listed(conn)
	examinedStruct(conn)
	examinedBytes(conn)
	inside(conn)
	space(conn, 1<<20)
	combined(conn, true)
}

func read(conn net.Conn) {
	header := make([]byte, 4)
	conn.Read(header)
	_ = make([]byte, binary.BigEndian.Uint32(header)) // want "this buffer has the size that the client sends"
}

func unrelated(conn net.Conn, a, b, c, d, e, f, g int) {
	if a+b+c+d+e+f+g == 100 {
		return
	}
	header := make([]byte, 4)
	io.ReadFull(conn, header)
	_ = make([]byte, binary.BigEndian.Uint32(header)) // want "this buffer has the size that the client sends"
}

func late(conn net.Conn) {
	var length uint32
	binary.Read(conn, binary.BigEndian, &length)
	message := make([]byte, length) // want "this buffer has the size that the client sends"
	if length > 1<<20 {
		return
	}
	io.ReadFull(conn, message)
}

func notOne(conn net.Conn) {
	var length uint32
	binary.Read(conn, binary.BigEndian, &length)
	if length == 100 {
		return
	}
	_ = make([]byte, length) // want "this buffer has the size that the client sends"
}

func minimum(conn net.Conn) {
	var length uint32
	binary.Read(conn, binary.BigEndian, &length)
	if 64 > length {
		return
	}
	_ = make([]byte, length) // want "this buffer has the size that the client sends"
}

func aligned(conn net.Conn) {
	var length uint32
	binary.Read(conn, binary.BigEndian, &length)
	if length%64 != 0 {
		return
	}
	_ = make([]byte, length) // want "this buffer has the size that the client sends"
}

func capacity(conn net.Conn) {
	var length uint32
	binary.Read(conn, binary.BigEndian, &length)
	_ = make([]byte, 0, length) // want "this buffer has the size that the client sends"
}

func constantFirst(conn net.Conn) {
	var length uint32
	binary.Read(conn, binary.BigEndian, &length)
	_ = make([]byte, 4+length) // want "this buffer has the size that the client sends"
}

func written(conn net.Conn) {
	header := make([]byte, 4)
	io.ReadAtLeast(conn, header, 4)
	if _, err := conn.Write(header); err != nil {
		return
	}
	_ = make([]byte, binary.BigEndian.Uint32(header)) // want "this buffer has the size that the client sends"
}

// Correct code.

func smallLimit(conn net.Conn) {
	var length uint32
	binary.Read(conn, binary.BigEndian, &length)
	if length > 16 {
		return
	}
	_ = make([]byte, length)
}

func fixedSizes(conn net.Conn) {
	var length uint32
	binary.Read(conn, binary.BigEndian, &length)
	switch length {
	case 4, 8, 16:
		_ = make([]byte, length)
	}
}

var sizes = map[uint32]bool{4: true, 1024: true}

func listed(conn net.Conn) {
	var length uint32
	binary.Read(conn, binary.BigEndian, &length)
	if !sizes[length] {
		return
	}
	_ = make([]byte, length)
}

func (h header) validate() error { return errSize }

func examinedStruct(conn net.Conn) {
	var h header
	binary.Read(conn, binary.LittleEndian, &h)
	if h.validate() != nil {
		return
	}
	_ = make([]byte, h.Size)
}

func examine(header []byte) error { return errSize }

func examinedBytes(conn net.Conn) {
	header := make([]byte, 4)
	io.ReadFull(conn, header)
	if examine(header) != nil {
		return
	}
	_ = make([]byte, binary.BigEndian.Uint32(header))
}

func inside(conn net.Conn) {
	var length uint32
	binary.Read(conn, binary.BigEndian, &length)
	if length >= 4 && length <= 1<<20 {
		_ = make([]byte, length)
	}
}

func space(conn net.Conn, free int64) {
	var length int64
	binary.Read(conn, binary.BigEndian, &length)
	if free-length < 0 {
		return
	}
	_ = make([]byte, length)
}

func combined(conn net.Conn, strict bool) {
	var length uint32
	binary.Read(conn, binary.BigEndian, &length)
	if length > 1<<20 && strict {
		return
	}
	_ = make([]byte, length)
}
`)
	runRule(t, report.RuleUnlimitedMessage, `package p

import (
	"encoding/binary"
	"io"
	"net"
)

func serve(address *net.UnixAddr) {
	var ln net.Listener
	ln, _ = net.ListenUnix("unix", address)
	conn, _ := ln.Accept()
	header := make([]byte, 4)
	io.ReadFull(conn, header)
	_ = make([]byte, binary.BigEndian.Uint32(header))
}
`)
	runFiles(t, report.RuleUnlimitedMessage, map[string]string{
		"github.com/mdlayher/vsock/vsock.go": `package vsock

import "net"

type Config struct{}

func Listen(port uint32, config *Config) (net.Listener, error) { return nil, nil }
`,
		"p/p.go": `package p

import (
	"encoding/binary"

	"github.com/mdlayher/vsock"
)

func serve() {
	ln, _ := vsock.Listen(1024, nil)
	conn, _ := ln.Accept()
	var length uint32
	binary.Read(conn, binary.BigEndian, &length)
	_ = make([]byte, length)
}
`}, "p")
}

func TestUnlimitedMessageLengthOfOtherPackage(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleUnlimitedMessage, map[string]string{
		"p/proto/proto.go": `package proto

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
)

func ReadFrame(name string, r io.Reader) []byte {
	header := make([]byte, 4)
	io.ReadFull(r, header)
	return make([]byte, binary.BigEndian.Uint32(header))
}

func ReadLimited(r io.Reader) ([]byte, error) {
	header := make([]byte, 4)
	io.ReadFull(r, header)
	length := binary.BigEndian.Uint32(header)
	if length > 1<<20 {
		return nil, errors.New("too large")
	}
	return make([]byte, length), nil
}

type Decoder struct{ r *bufio.Reader }

func NewDecoder(r io.Reader) *Decoder { return &Decoder{r: bufio.NewReader(r)} }

func (d *Decoder) Decode() []byte {
	var length uint32
	binary.Read(d.r, binary.BigEndian, &length)
	return make([]byte, length)
}
`,
		"p/codec/codec.go": `package codec

import (
	"encoding/binary"
	"io"
)

type Codec struct{ r io.Reader }

func New(r io.Reader) *Codec { return &Codec{r: r} }

func (c *Codec) Kind() (kind uint8) {
	binary.Read(c.r, binary.BigEndian, &kind)
	return kind
}

func (c *Codec) Next() []byte { return c.next() }

func (c *Codec) next() []byte {
	var length uint32
	binary.Read(c.r, binary.BigEndian, &length)
	return make([]byte, length)
}
`,
		"p/kinds/kinds.go": `package kinds

import (
	"net"

	"p/codec"
)

func serve(ln net.Listener) {
	conn, _ := ln.Accept()
	codec.New(conn).Kind() // not Next
}
`,
		"p/messages/messages.go": `package messages

import (
	"net"

	"p/codec"
)

type reader interface{ Next() []byte }

func serve(ln net.Listener) {
	conn, _ := ln.Accept()
	read(codec.New(conn)) // want "the function New gets the connection of a client, and the buffer at codec/codec.go:22 has the size"
}

func read(r reader) { r.Next() }
`,
		"p/handler/handler.go": `package handler

import (
	"net"

	"p/proto"
)

func Handle(conn net.Conn) { serve(conn) }

func serve(conn net.Conn) { proto.ReadFrame("", conn) }
`,
		"p/p.go": `package p

import (
	"net"

	"p/handler"
	"p/proto"
)

func serve(ln net.Listener) {
	conn, _ := ln.Accept()
	proto.ReadFrame("a", conn) // want "the function ReadFrame gets the connection of a client, and the buffer at proto/proto.go:13 has the size"
	proto.ReadLimited(conn)
	proto.NewDecoder(conn).Decode() // want "the function NewDecoder gets the connection of a client, and the buffer at proto/proto.go:33 has the size"
}

func client() {
	conn, _ := net.Dial("tcp", "localhost:80")
	proto.ReadFrame("b", conn)
}

type server struct{}

func (s *server) run(ln net.Listener) {
	conn, _ := ln.Accept()
	go handler.Handle(conn) // the finding above is about the same buffer
}
`,
		"p/q/q.go": `package q

import (
	"net"

	"p/handler"
)

func serve(ln net.Listener) {
	conn, _ := ln.Accept()
	go handler.Handle(conn) // want "the function Handle gets the connection of a client, and the buffer at proto/proto.go:13 has the size"
}
`,
	}, "p", "p/q", "p/kinds", "p/messages")
}
