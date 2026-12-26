package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestReusedBuffer checks the slices of a read buffer that other code keeps.
func TestReusedBuffer(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleOverwrittenElement, `package p

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"sync"
)

func BadScanner(r io.Reader) (lines [][]byte) {
	s := bufio.NewScanner(r)
	for s.Scan() {
		lines = append(lines, s.Bytes()) // want "the list gets a slice that shares its memory"
	}
	return lines
}

func BadTrim(r io.Reader, ch chan<- []byte) {
	s := bufio.NewScanner(r)
	for s.Scan() {
		line := bytes.TrimSpace(s.Bytes())
		if len(line) == 0 {
			continue
		}
		ch <- line // want "the receiver of ch gets a slice"
	}
}

func BadRead(conn net.Conn, ch chan []byte) error {
	buf := make([]byte, 1024)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return err
		}
		ch <- buf[:n] // want "the read at p.go:34 changes this memory"
	}
}

func BadArray(conn *net.UDPConn) {
	var buf [1500]byte
	for {
		n, _, err := conn.ReadFromUDP(buf[:])
		if err != nil {
			return
		}
		go handle(buf[:n]) // want "the new goroutine gets a slice"
	}
}

func handle([]byte) {}

type packet struct {
	data []byte
	from net.Addr
}

func BadStruct(conn net.PacketConn, size int, ch chan packet, done chan struct{}) {
	buf := make([]byte, size)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		select { // want "the receiver of ch gets a slice"
		case ch <- packet{buf[:n], from}:
		case <-done:
			return
		}
	}
}

func BadPointer(conn net.PacketConn, size int, ch chan *packet) {
	buf := make([]byte, size)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		ch <- &packet{data: buf[:n], from: from} // want "the receiver of ch gets a slice"
	}
}

type store struct{ lines [][]byte }

func (s *store) BadField(r *bufio.Reader) {
	for {
		line, _, err := r.ReadLine()
		if err != nil {
			return
		}
		s.lines = append(s.lines, line) // want "the list gets a slice"
	}
}

func BadMap(r io.Reader) map[string][]byte {
	m := map[string][]byte{}
	s := bufio.NewScanner(r)
	for s.Scan() {
		m[s.Text()] = s.Bytes() // want "the map gets a slice"
	}
	return m
}

func BadClosure(ctx context.Context, conn net.Conn) {
	buf := make([]byte, 1024)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		data := buf[:n]
		go func() { handle(data) }() // want "the new goroutine gets a slice"
	}
}

func BadUnnamed(r io.Reader, size int, chs []chan []byte) {
	buf := make([]byte, size)
	for i := range chs {
		if _, err := io.ReadFull(r, buf); err != nil {
			return
		}
		chs[i] <- buf // want "the receiver gets a slice"
	}
}

func BadSlice(r *bufio.Reader, ch chan []byte) error {
	for {
		line, err := r.ReadSlice('\n')
		if err != nil {
			return err
		}
		if rest, ok := bytes.CutPrefix(line, []byte("#")); ok {
			ch <- rest // want "the receiver of ch gets a slice"
		}
	}
}

type stream interface{ Read([]byte) (int, error) }

func BadMethod(s stream) (chunks [][]byte) {
	buf := make([]byte, 1024)
	for {
		n, err := s.Read(buf)
		if err != nil {
			return chunks
		}
		chunks = append(chunks, buf[:n]) // want "the list gets a slice"
	}
}

func GoodReset(r io.Reader, s *store) {
	lines := bufio.NewScanner(r)
	for lines.Scan() {
		s.lines = append(s.lines, lines.Bytes())
		handle(s.lines[0])
		s.lines = nil
	}
}

type keys struct{}

func (keys) Read(key []byte) ([]byte, error) { return nil, nil }

func GoodKey(k keys, size int, ch chan []byte) {
	key := make([]byte, size)
	for {
		ch <- key
		k.Read(key)
	}
}

func GoodClone(r io.Reader) (lines [][]byte) {
	s := bufio.NewScanner(r)
	for s.Scan() {
		lines = append(lines, bytes.Clone(s.Bytes()))
	}
	return lines
}

func splitCopy(data []byte, atEOF bool) (int, []byte, error) {
	i := bytes.IndexByte(data, 0)
	if i < 0 {
		return 0, nil, nil
	}
	return i + 1, append([]byte(nil), data[:i]...), nil
}

// The split function copies each token.
func GoodSplit(r io.Reader, ch chan []byte) {
	s := bufio.NewScanner(r)
	s.Split(splitCopy)
	for s.Scan() {
		ch <- s.Bytes()
	}
}

func splitMake(data []byte, atEOF bool) (int, []byte, error) {
	i := bytes.IndexByte(data, 0)
	if i < 0 {
		return 0, nil, nil
	}
	token := make([]byte, i+1)
	n := copy(token, data[:i])
	return i + 1, token[:n], nil
}

func GoodSplitMake(r io.Reader, ch chan []byte) {
	s := bufio.NewScanner(r)
	s.Split(splitMake)
	for s.Scan() {
		ch <- s.Bytes()
	}
}

// All tokens use the same array.
func BadSplitArray(r io.Reader, ch chan []byte) {
	var token [16]byte
	s := bufio.NewScanner(r)
	s.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		n := copy(token[:], data)
		return n, token[:n], nil
	})
	for s.Scan() {
		ch <- s.Bytes() // want "the receiver of ch gets a slice"
	}
}

func BadSplitTwo(r io.Reader, ch chan []byte, part bool) {
	s := bufio.NewScanner(r)
	s.Split(splitCopy)
	if part {
		s.Split(splitPart)
	}
	for s.Scan() {
		ch <- s.Bytes() // want "the receiver of ch gets a slice"
	}
}

func splitPart(data []byte, atEOF bool) (int, []byte, error) {
	i := bytes.IndexByte(data, 0)
	if i < 0 {
		return 0, nil, nil
	}
	return i + 1, data[:i], nil
}

func BadSplit(r io.Reader, ch chan []byte) {
	s := bufio.NewScanner(r)
	s.Split(splitPart)
	for s.Scan() {
		ch <- s.Bytes() // want "the receiver of ch gets a slice"
	}
}

func GoodSpread(r io.Reader) (all []byte) {
	s := bufio.NewScanner(r)
	for s.Scan() {
		all = append(all, s.Bytes()...)
	}
	return all
}

func GoodText(r io.Reader, ch chan string) {
	s := bufio.NewScanner(r)
	for s.Scan() {
		ch <- string(s.Bytes())
	}
}

func GoodNew(conn net.Conn, ch chan []byte) error {
	for {
		buf := make([]byte, 1024)
		n, err := conn.Read(buf)
		if err != nil {
			return err
		}
		ch <- buf[:n]
	}
}

func GoodNewLater(conn net.Conn, ch chan []byte) error {
	buf := make([]byte, 1024)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return err
		}
		ch <- buf[:n]
		buf = make([]byte, 1024)
	}
}

func GoodOne(conn net.Conn, ch chan []byte) error {
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		return err
	}
	ch <- buf[:n]
	return nil
}

func GoodOffset(r io.Reader, size int, ch chan []byte) {
	buf := make([]byte, size)
	off := 0
	for off < size {
		n, err := r.Read(buf[off:])
		if err != nil {
			return
		}
		ch <- buf[off : off+n]
		off += n
	}
}

func GoodAnswer(conn net.Conn, ch chan []byte, done chan bool) {
	buf := make([]byte, 1024)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		ch <- buf[:n]
		<-done
	}
}

func GoodWait(conn net.Conn) {
	buf := make([]byte, 1024)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		var wg sync.WaitGroup
		wg.Add(1)
		go func(data []byte) { defer wg.Done(); handle(data) }(buf[:n])
		wg.Wait()
	}
}

func GoodParts(r io.Reader, w net.Buffers) {
	s := bufio.NewScanner(r)
	for s.Scan() {
		parts := net.Buffers{}
		parts = append(parts, s.Bytes(), []byte("\n"))
		parts.WriteTo(io.Discard)
	}
}
`)
}
