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

func GoodElse(name string, args []string) string {
	if len(args) == 0 {
		return ""
	}
	if name == "" && len(args) < 2 {
		println()
	} else if name == "" {
		return args[1]
	}
	return name
}

func BadLater(name string, args []string) string {
	if len(args) == 0 {
		return ""
	}
	name += args[1] // want "shows only that the length is at least 1"
	if len(args) < 2 {
		return ""
	}
	return name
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

func join(name string) error {
	if err := os.Remove(name); err != nil {
		return errors.Join(errors.New("remove"), err)
	}
	return nil
}

func joinAll(names []string) error {
	var all error
	for _, name := range names {
		all = errors.Join(all, os.Remove(name))
	}
	return all
}

func joinEach(each func(yield func(string) bool)) error {
	var all error
	for name := range each {
		all = errors.Join(all, os.Remove(name))
	}
	return all
}

func BadJoin(name string) bool {
	return join(name) == os.ErrNotExist // want "the comparison with os.ErrNotExist never finds its error"
}

func BadJoinAll(names []string) bool {
	return os.IsNotExist(joinAll(names)) // want "never finds its error"
}

// The body of the loop is a function literal that changes the variable, so the value is not known.
func UnknownJoinEach(each func(yield func(string) bool)) bool {
	return os.IsNotExist(joinEach(each))
}

func BadCaptured(name string) error {
	var err error
	defer func() {
		if err != nil {
			fmt.Println(err)
		}
	}()
	_, err = load(name)
	if err == os.ErrNotExist { // want "never finds its error"
		return nil
	}
	return err
}

func BadReplaced(name string) bool {
	err := os.Remove(name)
	defer func() { fmt.Println(err) }()
	err = join(name)
	return err == os.ErrNotExist // want "never finds its error"
}

func BadEither(name string, all bool) bool {
	err := join(name)
	if all {
		_, err = load(name)
	}
	return err == os.ErrNotExist // want "never finds its error"
}

func GoodEither(name string, all bool) bool {
	err := join(name)
	if all {
		err = os.Remove(name)
	}
	return err == os.ErrNotExist
}

func GoodCapturedEither(name string, all bool) bool {
	var err error
	defer func() { fmt.Println(err) }()
	err = join(name)
	if all {
		err = os.Remove(name)
	}
	return err == os.ErrNotExist
}

func GoodLoop(names []string) bool {
	var err error
	defer func() { fmt.Println(err) }()
	for _, name := range names {
		if err == os.ErrNotExist {
			return true
		}
		err = join(name)
		if name == "" {
			err = os.Remove(name)
		}
	}
	return false
}

func GoodChanged(name string) bool {
	var err error
	set := func() { err = os.Remove(name) }
	err = join(name)
	set()
	return err == os.ErrNotExist
}

func GoodGoroutine(name string) bool {
	err := join(name)
	go func() { err = os.ErrNotExist }()
	return err == os.ErrNotExist
}

// The goroutine can change the variable after the assignment.
func GoodEarlierGoroutine(name string) bool {
	var err error
	go func() { err = os.ErrNotExist }()
	err = join(name)
	return err == os.ErrNotExist
}

func GoodGoroutineAddress(name string) bool {
	err := join(name)
	go change(&err)
	return err == os.ErrNotExist
}

func BadReadingGoroutine(name string) bool {
	err := join(name)
	go func() { fmt.Println(err) }()
	return err == os.ErrNotExist // want "never finds its error"
}

func GoodAddress(name string) bool {
	err := join(name)
	change(&err)
	return err == os.ErrNotExist
}

func change(err *error) { *err = os.ErrNotExist }

func GoodParameter(err error, name string) bool {
	defer func() { fmt.Println(err) }()
	if name != "" {
		err = join(name)
	}
	return err == os.ErrNotExist
}

func joinOrPlain(name string) (err error) {
	if name == "" {
		err = errors.Join(io.EOF, os.ErrNotExist)
	} else {
		err = os.Remove(name)
	}
	return err
}

func GoodJoinOrPlain(name string) bool { return joinOrPlain(name) == os.ErrNotExist }
`)
}
