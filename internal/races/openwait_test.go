package races_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestOpenWaits checks calls that wait for the goroutine, but have a path without a wait. A name that starts with ok is a program in which
// each run has the order. A name that starts with likely is a program in which only some runs have it, or in which only the kernel gives it.
func TestOpenWaits(t *testing.T) {
	t.Parallel()
	const transfer = `func NAME() int {
	SETUP
	x := 0
	go func() {
		x = 1
		_, _ = a.Write([]byte("1\n"))
		_ = a.Close()
	}()
	WAIT
	return x
}
`
	var code strings.Builder
	add := func(name, setup, wait string) {
		code.WriteString(strings.NewReplacer("NAME", name, "SETUP", setup, "WAIT", wait).Replace(transfer))
	}
	want := make(map[string]string)
	const pipe = "a, b := net.Pipe()"
	add("okReadFull", pipe, "_, _ = io.ReadFull(b, make([]byte, 1))")
	add("okReadAtLeast", pipe, "_, _ = io.ReadAtLeast(b, make([]byte, 1), 1)")
	add("okCopyN", pipe, "_, _ = io.CopyN(io.Discard, b, 1)")
	add("okScanner", pipe, "bufio.NewScanner(b).Scan()")
	add("okDecoder", pipe, "_ = json.NewDecoder(b).Decode(new(int))")
	add("okPipe", "b, a := io.Pipe()", "_, _ = io.ReadFull(b, make([]byte, 1))")
	add("likelyFile", "b, a, _ := os.Pipe()", "_, _ = b.Read(make([]byte, 1))")
	add("likelyFileFull", "b, a, _ := os.Pipe()", "_, _ = io.ReadFull(b, make([]byte, 1))")
	add("likelyConnection", `l, _ := net.Listen("tcp", "127.0.0.1:0")
	a, _ := net.Dial("tcp", l.Addr().String())
	b, _ := l.Accept()`, "_, _ = io.ReadFull(b, make([]byte, 1))")
	add("likelyCommand", `cmd := exec.Command("cat")
	a, _ := cmd.StdinPipe()
	_ = cmd.Start()`, "_ = cmd.Wait()")
	add("okBuffer", pipe+"\n\tvar buf [4]byte", "_, _ = io.ReadAtLeast(b, buf[:], 1)")
	add("okDefer", pipe+"\n\tdefer a.Close()\n\tdefer b.Close()", "_, _ = io.ReadFull(b, make([]byte, 1))\n\t_ = a.Close()")
	const read = "_, _ = io.ReadFull(b, make([]byte, 1))"
	add("likelyEmpty", pipe, "_, _ = io.ReadFull(b, nil)")
	add("likelyShort", pipe, "_, _ = io.ReadAtLeast(b, make([]byte, 1), 2)")
	add("likelyLength", pipe+"\n\tk := len(os.Args)", "_, _ = io.ReadFull(b, make([]byte, k))")
	add("likelyDeadline", pipe+"\n\t_ = b.SetReadDeadline(time.Now())", read)
	add("likelyClosed", pipe+"\n\t_ = b.Close()", read)
	add("likelyEarlier", "b, a := io.Pipe()\n\tgo a.Write([]byte(\"0\"))", read)
	add("likelyStored", pipe+"\n\tends[1] = a", read)
	add("likelyExit", `cmd := exec.Command("true")
	a, _ := cmd.StdinPipe()
	_ = cmd.Start()`, "_ = cmd.Wait()")
	add("likelyScan", pipe+"\n\ts := bufio.NewScanner(b)\n\tgo a.Write([]byte(\"0\\n\"))\n\ts.Scan()", "s.Scan()")
	code.WriteString(`
var ends = make(map[int]net.Conn)

// A file on a disk never waits for the other side.
func likelyDisk(f *os.File) {
	n := 0
	go func() {
		buf := make([]byte, 4)
		_, _ = f.Read(buf)
		println(n)
	}()
	n = 1
	_, _ = f.Write([]byte("abcd"))
}

func likelyDiskFull() {
	f, _ := os.Create("name")
	n := 0
	go func() {
		_, _ = io.ReadFull(f, make([]byte, 4))
		println(n)
	}()
	n = 1
	_, _ = f.Write([]byte("abcd"))
}

func likelyDiskClose() {
	f, _ := os.Create("name")
	n := 0
	go func() {
		_, _ = io.ReadFull(f, make([]byte, 4))
		println(n)
	}()
	n = 1
	_ = f.Close()
}

func likelyReader(r io.Reader, w io.Closer) int {
	n := 0
	go func() { n = 1; _ = w.Close() }()
	_, _ = io.ReadFull(r, make([]byte, 1))
	return n
}

// The goroutine writes again after the message. The finding for the first write is the only sign of it.
func likelyAgain(t *T) int {
	a, b := net.Pipe()
	go func() {
		t.set(1)
		_, _ = a.Write([]byte("1"))
		t.set(2)
	}()
	_, _ = io.ReadFull(b, make([]byte, 1))
	return t.n
}

func likelyTwoStarts() int {
	a, b := net.Pipe()
	n := 0
	f := func() { n = 1; _, _ = a.Write([]byte("1")) }
	go f()
	go f()
	_, _ = io.ReadFull(b, make([]byte, 1))
	return n
}

func likelyLoop() {
	a, b := net.Pipe()
	n := 0
	for range 2 {
		go func() { n = 1; _, _ = a.Write([]byte("1")) }()
		_, _ = io.ReadFull(b, make([]byte, 1))
		println(n)
	}
}

type T struct{ n, m int }

func (t *T) set(n int) { t.n = n }

func okOtherField(t *T) int {
	a, b := net.Pipe()
	go func() {
		t.set(1)
		t.set(2)
		_, _ = a.Write([]byte("1"))
		t.m = 3
	}()
	_, _ = io.ReadFull(b, make([]byte, 1))
	return t.n
}

func okLoop() {
	for range 2 {
		a, b := net.Pipe()
		n := 0
		go func() { n = 1; _, _ = a.Write([]byte("1")) }()
		_, _ = io.ReadFull(b, make([]byte, 1))
		println(n)
	}
}

func okTwo() {
	a, b := net.Pipe()
	n := 0
	go func() { n = 1; _, _ = a.Write([]byte("1")) }()
	go func() {
		_, _ = io.ReadFull(b, make([]byte, 1))
		println(n)
	}()
}

func okGoroutine() {
	a, b := net.Pipe()
	x := 0
	go func() {
		_, _ = io.ReadFull(b, make([]byte, 1))
		println(x)
	}()
	x = 1
	_, _ = a.Write([]byte("1"))
}

func print() int {
	x := 0
	go func() { x = 1 }()
	fmt.Fprintln(io.Discard, "a")
	return x
}

// The kernel answers net.Interfaces, and not the goroutine.
func kernel(ch chan int) int {
	x := 0
	go func() { x = 1; ch <- 1 }()
	_, _ = net.Interfaces()
	return x
}

// Both sides use the same text, but a text gives no order.
func text() int {
	name := strings.ToLower(os.Getenv("A"))
	x := 0
	go func() { x = 1; _, _ = url.Parse(name) }()
	_, _ = url.Parse(name)
	return x
}

// The goroutine writes to a different connection.
func different(a, b net.Conn) int {
	x := 0
	go func() { x = 1; _, _ = a.Write([]byte("1")) }()
	_, _ = io.ReadFull(b, make([]byte, 1))
	return x
}

// receive waits, but not if n is 0.
func receive(ch chan int, n int) {
	if n > 0 {
		<-ch
	}
}

func own() int {
	ch := make(chan int, 1)
	x := 0
	go func() { x = 1; ch <- 1 }()
	receive(ch, 0)
	return x
}

func elsewhere() int {
	ch := make(chan int, 1)
	x := 0
	go func() { x = 1; ch <- 1 }()
	other.Receive(ch, 0)
	return x
}

func goroutine() {
	ch := make(chan int, 1)
	x := 0
	go func() {
		other.Receive(ch, 0)
		println(x)
	}()
	x = 1
	ch <- 1
}

func unrelated() int {
	ch, second := make(chan int, 1), make(chan int, 1)
	x := 0
	go func() { x = 1; ch <- 1 }()
	receive(second, 0)
	return x
}
`)
	// Each text comes from the one before it on two ways, so there are 2^26 ways to the listener.
	code.WriteString("\nfunc join(a, b string) string { return a + b }\n\nfunc likelyWide(l net.Listener, r io.ReadCloser) int {\n\ttext0 := l.Addr().String()\n")
	for i := range 26 {
		fmt.Fprintf(&code, "\ttext%[2]d := join(text%[1]d, text%[1]d)\n", i, i+1)
	}
	code.WriteString(`	n := 0
	go func() { n = 1; _ = r.Close() }()
	_, _ = io.ReadFull(io.MultiReader(r, strings.NewReader(text26)), make([]byte, 3))
	return n
}
`)
	want["print"], want["unrelated"] = report.ConfidenceProven, report.ConfidenceProven
	want["text"] = report.ConfidenceProven
	want["kernel"], want["different"] = report.ConfidenceProven, report.ConfidenceLikely
	want["own"], want["elsewhere"], want["goroutine"] = report.ConfidenceLikely, report.ConfidenceLikely, report.ConfidenceLikely
	dir := analyzertest.WriteFiles(t, map[string]string{
		"other/other.go": `package other

// Receive waits, but not if n is 0.
func Receive(ch chan int, n int) {
	if n > 0 {
		<-ch
	}
}
`,
		"p/p.go": `package p

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"other"
	"strings"
	"time"
)

` + code.String(),
	})
	got := make(map[string]string)
	analyzer := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true}})
	for _, r := range analyzertest.Run(discard{t}, dir, analyzer, "p") {
		for _, f := range r.Result.(*races.Result).Findings {
			got[strings.TrimPrefix(f.Func, "p.")] = f.Confidence
		}
	}
	for name := range strings.SplitSeq(code.String(), "\nfunc ") {
		if name, _, _ = strings.Cut(name, "("); strings.HasPrefix(name, "likely") {
			want[name] = report.ConfidenceLikely
		}
	}
	for name := range got {
		if want[name] == "" {
			t.Errorf("%s: the finding is %q, want none", name, got[name])
		}
	}
	for name, confidence := range want {
		if got[name] != confidence {
			t.Errorf("%s: the finding is %q, want %q", name, got[name], confidence)
		}
	}
}
