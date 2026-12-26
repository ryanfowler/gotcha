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
}
