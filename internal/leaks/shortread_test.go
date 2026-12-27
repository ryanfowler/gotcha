package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestShortRead checks the calls of Read whose number of bytes the code ignores.
func TestShortRead(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleShortRead, `package p

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"os"
)

func BadHeader(conn net.Conn) (uint64, error) {
	header := make([]byte, 8)
	if _, err := conn.Read(header); err != nil { // want "one call of Read can fill only a part of the buffer, and the code uses the buffer at p.go:19; use io.ReadFull"
		return 0, err
	}
	return binary.BigEndian.Uint64(header), nil
}

func BadBothIgnored(conn net.Conn) string {
	buf := make([]byte, 1024)
	conn.Read(buf) // want "can fill only a part of the buffer"
	return string(buf)
}

func BadBody(resp *http.Response) string {
	var head [512]byte
	resp.Body.Read(head[:]) // want "can fill only a part of the buffer"
	return http.DetectContentType(head[:])
}

func BadIndex(r *bufio.Reader, size int) byte {
	buf := make([]byte, size)
	r.Read(buf) // want "can fill only a part of the buffer"
	return buf[3]
}

func BadCaptured(r io.Reader) ([]byte, func()) {
	buf := make([]byte, 16)
	r.Read(buf) // want "can fill only a part of the buffer"
	return buf, func() { clear(buf) }
}

func GoodFull(conn net.Conn) (uint64, error) {
	header := make([]byte, 8)
	if _, err := io.ReadFull(conn, header); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint64(header), nil
}

func GoodCount(conn net.Conn) []byte {
	buf := make([]byte, 1024)
	n, _ := conn.Read(buf)
	return buf[:n]
}

// GoodOneByte gets the byte or an error.
func GoodOneByte(conn net.Conn) (byte, error) {
	buf := make([]byte, 1)
	_, err := conn.Read(buf)
	return buf[0], err
}

func GoodFirst(conn net.Conn) (byte, error) {
	var buf [64]byte
	_, err := conn.Read(buf[:])
	return buf[0], err
}

func GoodPart(conn net.Conn) ([]byte, error) {
	buf := make([]byte, 8)
	if _, err := conn.Read(buf[1:2]); err != nil {
		return nil, err
	}
	return buf, nil
}

func GoodFirstPart(conn net.Conn) ([]byte, error) {
	buf := make([]byte, 8)
	if _, err := conn.Read(buf); err != nil {
		return nil, err
	}
	return buf[0:1], nil
}

func GoodCrypto() []byte {
	buf := make([]byte, 32)
	rand.Reader.Read(buf)
	return buf
}

func BadLoop(f *os.File) (sum uint64) {
	r := bufio.NewReader(f)
	buf := make([]byte, 8)
	for range 4 {
		if _, err := r.Read(buf); err != nil { // want "can fill only a part of the buffer"
			return 0
		}
		sum += binary.BigEndian.Uint64(buf)
	}
	return sum
}

func CreateBridge(conn net.Conn) uint64 {
	buf := make([]byte, 8)
	conn.Read(buf) // want "can fill only a part of the buffer"
	return binary.BigEndian.Uint64(buf)
}

// BadTCP reads with a method that *net.TCPConn has from a part of it.
func BadTCP(conn *net.TCPConn) uint64 {
	buf := make([]byte, 8)
	conn.Read(buf) // want "can fill only a part of the buffer"
	return binary.BigEndian.Uint64(buf)
}

func BadOverlap(conn net.Conn) uint16 {
	buf := make([]byte, 8)
	conn.Read(buf[2:6]) // want "can fill only a part of the buffer"
	return binary.BigEndian.Uint16(buf[5:])
}

func GoodOtherPart(conn net.Conn) uint16 {
	buf := make([]byte, 8)
	copy(buf, "request:")
	conn.Read(buf[4:])
	return binary.BigEndian.Uint16(buf[:4]) + binary.BigEndian.Uint16(buf[3:5])
}

func GoodUDP(conn *net.UDPConn) uint64 {
	buf := make([]byte, 8)
	conn.Read(buf)
	return binary.BigEndian.Uint64(buf)
}

// GoodWait waits for the other side to close the connection.
func GoodWait(conn net.Conn) {
	buf := make([]byte, 64)
	for {
		if _, err := conn.Read(buf); err != nil {
			return
		}
	}
}

// GoodPacket gets one packet for each call.
func GoodPacket() ([]byte, error) {
	conn, err := net.Dial("udp", "localhost:1")
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	buf := make([]byte, 48)
	_, err = conn.Read(buf)
	return buf, err
}

func GoodMemory(data []byte) []byte {
	buf := make([]byte, 8)
	bytes.NewReader(data).Read(buf)
	return buf
}

func GoodFile(f *os.File) []byte {
	buf := make([]byte, 8)
	f.Read(buf)
	return buf
}

func GoodFirstRead(f *os.File) []byte {
	buf := make([]byte, 8)
	r := bufio.NewReader(f)
	r.Read(buf)
	return buf
}

func BadSecondRead(f *os.File) []byte {
	buf := make([]byte, 8)
	r := bufio.NewReader(f)
	if _, err := r.ReadString(' '); err != nil {
		return nil
	}
	r.Read(buf) // want "can fill only a part of the buffer"
	return buf
}

func GoodRandom(rand io.Reader) []byte {
	buf := make([]byte, 8)
	rand.Read(buf)
	return buf
}

func GenerateKey(reader io.Reader) ([]byte, error) {
	key := make([]byte, 32)
	_, err := reader.Read(key)
	return key, err
}

type keygen struct{ reader io.Reader }

func (k *keygen) NewKey() []byte {
	key := make([]byte, 32)
	k.reader.Read(key)
	return key
}

func GoodBuffered(r *bufio.Reader) []byte {
	buf := make([]byte, r.Buffered())
	r.Read(buf)
	return buf
}

func BadBuffered(r *bufio.Reader, conn net.Conn) uint64 {
	buf := make([]byte, r.Buffered())
	conn.Read(buf) // want "can fill only a part of the buffer"
	return binary.BigEndian.Uint64(buf)
}

func GoodBefore(conn net.Conn) {
	buf := make([]byte, 8)
	copy(buf, "request")
	conn.Write(buf)
	conn.Read(buf)
}
`)
}

// TestShortReadRandomPackage checks that a reader of a package that makes random data is a
// source of random data.
func TestShortReadRandomPackage(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleShortRead, `package drbg

import (
	"io"
	"net"
)

var testingReader io.Reader

func Read(b []byte) {
	buf := make([]byte, len(b))
	testingReader.Read(buf)
	copy(b, buf)
}

func BadServer(conn net.Conn) string {
	buf := make([]byte, 16)
	conn.Read(buf) // want "can fill only a part of the buffer"
	return string(buf)
}
`)
}

// TestShortReadPackets checks that a read of a packet, or of data in memory, is not a short read.
func TestShortReadPackets(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleShortRead, `package p

import (
	"bytes"
	"io"
	"net"
	"os"
)

type voice struct {
	conn net.Conn
	ctrl net.Conn
}

func (v *voice) open() (err error) {
	v.ctrl, err = net.Dial("tcp", "localhost:1")
	if err != nil {
		return err
	}
	v.conn, err = net.Dial("udp", "localhost:1")
	return err
}

func (v *voice) GoodField() string {
	buf := make([]byte, 16)
	v.conn.Read(buf)
	return string(buf)
}

func (v *voice) BadField() string {
	buf := make([]byte, 16)
	v.ctrl.Read(buf) // want "can fill only a part of the buffer"
	return string(buf)
}

type UDPSession struct{ c net.Conn }

func (s *UDPSession) Good() string {
	buf := make([]byte, 16)
	s.c.Read(buf)
	return string(buf)
}

func GoodMemory(b []byte) (string, error) {
	f, err := os.Open("a")
	if err != nil {
		return "", err
	}
	defer f.Close()
	return magic(bytes.NewReader(b)) + magic(f), nil
}

func magic(r io.Reader) string {
	buf := make([]byte, 4)
	r.Read(buf)
	return string(buf)
}

func Both(conn net.Conn, b []byte) string {
	return header(bytes.NewReader(b)) + header(conn)
}

func header(r io.Reader) string {
	buf := make([]byte, 4)
	r.Read(buf) // want "can fill only a part of the buffer"
	return string(buf)
}
`)
}
