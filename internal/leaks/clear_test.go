package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestInclusiveIndex(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleIndexPastCheck, `package p

func BadCheck(names []string, i int) string {
	if i < 0 || i > len(names) {
		return ""
	}
	return names[i] // want "the check at p.go:4 lets the index be equal to the length"
}

func BadLoop(text string) (n int) {
	for i := 0; i <= len(text); i++ {
		if text[i] == 'a' { // want "lets the index be equal to the length"
			n++
		}
	}
	return n
}

func BadMirrored(names []string, i int) string {
	if len(names) >= i {
		return names[i] // want "lets the index be equal to the length"
	}
	return ""
}

func Good(names []string, i int) string {
	if i >= len(names) {
		return ""
	}
	return names[i]
}

func GoodLast(text string) (n int) {
	for i := 0; i <= len(text); i++ {
		if i == len(text) || text[i] == ' ' {
			n++
		}
	}
	return n
}

func GoodBreak(text string) (n int) {
	for i := 0; i <= len(text); i++ {
		if i == len(text) {
			break
		}
		if text[i] == ' ' {
			n++
		}
	}
	return n
}

type buffer struct{ data []byte }

func BadField(b *buffer, i int) byte {
	if i > len(b.data) {
		return 0
	}
	return b.data[i] // want "lets the index be equal to the length"
}

func GoodGrows(b *buffer, i int) byte {
	if i > len(b.data) {
		return 0
	}
	b.data = append(b.data, 0)
	return b.data[i]
}

func (b *buffer) grow() { b.data = append(b.data, 0) }

func GoodGrowsInCall(b *buffer, i int) byte {
	if i > len(b.data) {
		return 0
	}
	b.grow()
	return b.data[i]
}

type holder struct{ buf *buffer }

func (h *holder) GoodOuter(i int) byte {
	if i > len(h.buf.data) {
		return 0
	}
	h.buf = &buffer{make([]byte, i+1)}
	return h.buf.data[i]
}

func (h *holder) BadOuter(i int) byte {
	if 0 <= i && i <= len(h.buf.data) {
		return h.buf.data[i] // want "lets the index be equal to the length"
	}
	return 0
}

func GoodOther(a, b *buffer) byte {
	if len(a.data) == 0 {
		return 0
	}
	return b.data[1]
}

func GoodBefore(text string) (n int) {
	for i := 1; i <= len(text); i++ {
		if text[i-1] == ' ' {
			n++
		}
	}
	return n
}
`)
}

func TestUncheckedSearch(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleUncheckedSearch, `package p

import (
	"bytes"
	"net/http"
	"os"
	"strings"
)

func Bad(r *http.Request) string {
	token := r.Header.Get("X-Token")
	return token[:strings.Index(token, ".")] // want "Index gives -1 if it finds nothing, and the slice expression then panics; examine the result first, or use strings.Cut"
}

func BadLow() []byte {
	data, err := os.ReadFile("a")
	if err != nil {
		return nil
	}
	data = bytes.TrimSpace(data)
	i := bytes.IndexByte(data, ' ')
	return data[i:] // want "IndexByte gives -1 if it finds nothing.*bytes.Cut"
}

func BadArgument() string {
	return os.Args[1][:strings.Index(os.Args[1], "=")] // want "Index gives -1"
}

func GoodNext(r *http.Request) string {
	token := r.FormValue("token")
	return token[strings.Index(token, ".")+1:]
}

func Good(r *http.Request) string {
	token := r.FormValue("token")
	i := strings.Index(token, ".")
	if i < 0 {
		return token
	}
	return token[:i]
}

func GoodContains(r *http.Request) string {
	token := r.FormValue("token")
	if !strings.Contains(token, ".") {
		return token
	}
	return token[:strings.Index(token, ".")]
}

func GoodBeforeTrim(r *http.Request) string {
	token := r.FormValue("token")
	if !strings.Contains(token, ".") {
		return token
	}
	token = strings.TrimSpace(token)
	return token[:strings.Index(token, ".")]
}

func GoodKnown(name string) string {
	return name[:strings.Index(name, ".")]
}
`)
}

func TestDurationProduct(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleDurationProduct, `package p

import (
	"flag"
	"time"
)

var wait = flag.Duration("wait", time.Second, "")

func Bad(text string) time.Duration {
	d, err := time.ParseDuration(text)
	if err != nil {
		return *wait * time.Millisecond // want "the value from flag.Duration is already a duration"
	}
	return d * time.Second // want "the value from time.ParseDuration is already a duration with a unit, so the product with the unit 1s is much too large"
}

func BadFlag() time.Duration {
	limit := flag.Duration("limit", 5, "")
	flag.Parse()
	return time.Minute * *limit // want "the value from flag.Duration"
}

func Good(n int, start time.Time) time.Duration {
	total := time.Duration(n) * 1000 * time.Millisecond
	return total + time.Since(start)*2 + time.Duration(n)*time.Second
}

func GoodNumber(d time.Duration) time.Duration { return d * time.Second }
`)
}

func TestWrappedErrorTest(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleWrappedErrorTest, `package p

import (
	"errors"
	"fmt"
	"io"
	"os"
)

func load(name string) ([]byte, error) {
	data, err := os.ReadFile(name)
	if err != nil {
		return nil, fmt.Errorf("load: %w", err)
	}
	if len(data) == 0 {
		return nil, errors.New("empty")
	}
	return data, nil
}

func direct(name string) error {
	if name == "" {
		return fmt.Errorf("no name: %w", io.EOF)
	}
	return os.Remove(name)
}

func Bad(name string) []byte {
	data, err := load(name)
	if os.IsNotExist(err) { // want "os.IsNotExist never finds its error, because the called function makes a new error at p.go:13 for each failure; use errors.Is, and the verb %w"
		return nil
	}
	if err == io.EOF { // want "the comparison with io.EOF never finds its error"
		return nil
	}
	if _, ok := err.(*os.PathError); ok { // want "the type assertion never finds its error.*errors.As"
		return nil
	}
	return data
}

func Good(name string) bool {
	_, err := load(name)
	if errors.Is(err, os.ErrNotExist) || err == nil {
		return true
	}
	return os.IsNotExist(direct(name))
}
`)
}
