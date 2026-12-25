package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestShadowedError checks the returns of an outer error variable that an inner one hides.
func TestShadowedError(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleShadowedError, `package p

import (
	"errors"
	"io"
	"log"
	"os"
	"strconv"
)

var errConflict = errors.New("conflict")

func update(i int) (int, error) { return i, errConflict }

func isConflict(err error) bool { return errors.Is(err, errConflict) }

func BadRetry() error {
	var err error
	for i := 0; i < 3; i++ {
		_, err := update(i)
		if err == nil {
			break
		}
		if isConflict(err) {
			continue
		}
	}
	return err // want "err is always nil here, because the inner variable err at p.go:20 has the same name"
}

func BadBreak(names []string) (sizes []int64, err error) {
	for _, name := range names {
		info, err := os.Stat(name)
		if err != nil {
			break
		}
		sizes = append(sizes, info.Size())
	}
	return sizes, err // want "err is always nil here"
}

// The code examined the outer error before.
func BadLater(names []string) error {
	err := os.Remove("a")
	if err != nil {
		return err
	}
	for _, name := range names {
		if _, err := os.Stat(name); err != nil {
			break
		}
	}
	return err // want "err is always nil here"
}

type cert struct{ pem string }

func (c *cert) BadIf() (string, error) {
	var err error
	if c.pem == "" {
		data, err := os.ReadFile("a")
		if err == nil {
			c.pem = string(data)
		}
	}
	return c.pem, err // want "err is always nil here"
}

// The flag tells that the call failed.
func (c *cert) GoodFlag() error {
	err := os.Remove("a")
	if err != nil {
		return err
	}
	found := false
	if c.pem == "" {
		_, err := os.Stat("b")
		if err == nil {
			found = true
		}
	}
	if !found {
		return errConflict
	}
	return err
}

func GoodAssign() error {
	var err error
	for i := 0; i < 3; i++ {
		_, err = update(i)
		if err == nil {
			break
		}
	}
	return err
}

func GoodReturn(names []string) (err error) {
	for _, name := range names {
		_, err := os.Stat(name)
		if err != nil {
			return err
		}
	}
	return err
}

func GoodLog(names []string) (err error) {
	for _, name := range names {
		_, err := os.Stat(name)
		if err != nil {
			log.Println(err)
			break
		}
	}
	return err
}

// The code ignores a file that it cannot read.
func GoodSkip(names []string) (sizes []int64, err error) {
	for _, name := range names {
		info, err := os.Stat(name)
		if err == nil {
			sizes = append(sizes, info.Size())
		}
	}
	return sizes, err
}

// The value is optional.
func GoodOptional(s string) (n int, err error) {
	if v, err := strconv.Atoi(s); err == nil {
		n = v
	}
	return n, err
}

func GoodOptionalResult(use bool, s string) (n int, err error) {
	if use {
		v, err := strconv.Atoi(s)
		if err == nil {
			n = v
		}
	}
	return n, err
}

func GoodOuter(r io.Reader) error {
	buf := make([]byte, 8)
	var last error
	for {
		_, err := r.Read(buf)
		if err != nil {
			last = err
			break
		}
	}
	return last
}

func GoodNil(names []string) error {
	for _, name := range names {
		_, err := os.Stat(name)
		if err != nil {
			break
		}
	}
	return nil
}

// The code after the inner loop handles the error.
func GoodAfter(names []string) (err error) {
	{
		_, err := os.Stat("a")
		for _, name := range names {
			_, err = os.Stat(name)
			if err != nil {
				break
			}
		}
		if err != nil {
			return err
		}
	}
	return err
}

func GoodOther(names []string) (err error) {
	for _, name := range names {
		_, err := os.Stat(name)
		if err != nil {
			break
		}
	}
	err = os.Remove("a")
	return err
}

func BadFiles(paths []string) (n int, _ error) {
	var err error
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			break
		}
		n += len(data)
	}
	return n, err // want "err is always nil here"
}

type reader struct{}

func (reader) ReadLine() (string, error) { return "", io.EOF }

// GoodEnd leaves the loop at the end of the data.
func GoodEnd(r reader) (int, error) {
	n, err := update(0)
	if err != nil {
		return 0, err
	}
	for {
		_, err := r.ReadLine()
		if err != nil {
			break
		}
		n++
	}
	return n, err
}

func BadRangeIntRetry() error {
	var err error
	for range 3 {
		_, err := update(0)
		if err == nil {
			break
		}
	}
	return err // want "err is always nil here"
}

func BadRangeIntVarRetry(n int) error {
	var err error
	for i := range n {
		_, err := update(i)
		if err == nil {
			break
		}
	}
	return err // want "err is always nil here"
}

func BadNakedReturn(names []string) (sizes []int64, err error) {
	for _, name := range names {
		info, err := os.Stat(name)
		if err != nil {
			break
		}
		sizes = append(sizes, info.Size())
	}
	return // want "err is always nil here"
}

func GoodNakedOptional(s string) (n int, err error) {
	if v, err := strconv.Atoi(s); err == nil {
		n = v
	}
	return
}

func GoodNakedSkip(names []string) (sizes []int64, err error) {
	for _, name := range names {
		info, err := os.Stat(name)
		if err == nil {
			sizes = append(sizes, info.Size())
		}
	}
	return
}

func GoodNakedDefer(names []string) (err error) {
	defer func() {
		if err == nil {
			err = errConflict
		}
	}()
	for _, name := range names {
		_, err := os.Stat(name)
		if err != nil {
			break
		}
	}
	return
}

func BadRangeIntNakedReturn() (err error) {
	for range 3 {
		_, err := update(0)
		if err == nil {
			break
		}
	}
	return // want "err is always nil here"
}
`)
}
