package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestStaleErrorCheck checks an error check that does not examine the last call.
func TestStaleErrorCheck(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleStaleError, `package p

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
)

type value struct{ name string }

func Bad(path string) (*value, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var v value
	json.Unmarshal(data, &v)
	if err != nil { // want "this error is always nil here, because the code already examined it at p.go:16; the code ignores the error of Unmarshal at p.go:20, and this check cannot see its failure"
		return nil, err
	}
	return &v, nil
}

func BadName(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out, jsonErr := json.Marshal([]any{string(data)})
	if err != nil { // want "the code ignores the error of Marshal"
		return nil, jsonErr
	}
	return out, nil
}

func BadBlank(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out, _ := json.Marshal([]any{string(data)})
	log.Print("done")
	if err != nil { // want "the code ignores the error of Marshal"
		return nil, err
	}
	return out, nil
}

func BadNever(path string) error {
	var err error
	os.Remove(path)
	if err != nil { // want "this error is always nil here, because no code assigns it; the code ignores the error of Remove"
		return err
	}
	return nil
}

func BadNamed(path string) (err error) {
	defer func() { log.Print(err) }()
	err = os.Remove(path)
	if err != nil {
		return err
	}
	os.Remove(path + ".old")
	if err != nil { // want "the code ignores the error of Remove"
		return err
	}
	return nil
}

func Good(path string) error {
	err := os.Remove(path)
	if err != nil {
		return err
	}
	err = os.Remove(path + ".old")
	if err != nil {
		return err
	}
	return nil
}

// GoodDead has a check that has no effect, but the last call gives no error.
func GoodDead(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	name := strings.TrimSpace(string(data))
	if err != nil {
		return "", err
	}
	return name, nil
}

// GoodLater examines the error first and stops later.
func GoodLater(path string) error {
	err := os.Remove(path)
	if err != nil {
		log.Print(err)
	}
	os.Remove(path + ".old")
	if err != nil {
		return err
	}
	return nil
}

func login(user string) {}

func GoodLogin(path string) error {
	err := os.Remove(path)
	if err != nil {
		return err
	}
	os.Remove(path + ".old")
	login("a")
	if err != nil {
		return err
	}
	return nil
}

func GoodPrint(path string) error {
	err := os.Remove(path)
	if err != nil {
		return err
	}
	fmt.Println("removed")
	if err != nil {
		return err
	}
	return nil
}

// GoodOther examines both errors.
func GoodOther(path string) error {
	err := os.Remove(path)
	if err != nil {
		return err
	}
	err2 := os.Remove(path + ".old")
	if err != nil || err2 != nil {
		return errors.Join(err, err2)
	}
	return nil
}

func GoodLoop(paths []string) error {
	var err error
	for _, path := range paths {
		if err != nil {
			return err
		}
		err = os.Remove(path)
	}
	return err
}
`)
}

// TestOtherErrorCheck checks a call whose error only the code for an older error reads.
func TestOtherErrorCheck(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleStaleError, `package p

import (
	"errors"
	"log"
	"os"
)

func Bad(a, b string) error {
	err := os.Remove(a)
	if e := os.Remove(b); err != nil { // want "this check examines an older error, and not the error of Remove at p.go:11; if only Remove fails, the code loses its error"
		err = errors.Join(err, e)
	}
	return err
}

// The first error is more important than the second one.
func First(a, b string) error {
	err := os.Remove(a)
	if e := os.Remove(b); err == nil {
		err = e
	}
	return err
}

func Later(a, b string) error {
	err := os.Remove(a)
	e := os.Remove(b)
	if err != nil {
		return errors.Join(err, e)
	}
	return e
}

func Own(a string) error {
	if e := os.Remove(a); e != nil {
		return e
	}
	return nil
}

func Ignored(a, b string) error {
	err := os.Remove(a)
	os.Remove(b)
	if err != nil {
		return err
	}
	return nil
}

func Closed(f *os.File) error {
	_, err := f.Write(nil)
	if e := f.Close(); err != nil {
		log.Print(e)
	}
	return err
}

// One of the two files is enough.
func Both(a, b string) error {
	err := os.Remove(a)
	e := os.Remove(b)
	if err != nil && e != nil {
		log.Print(err, e)
		return err
	}
	return nil
}

// The code examines the second error in a different way than with nil.
func ExaminedIs(a, b string) error {
	err := os.Remove(a)
	if e := os.Remove(b); err != nil && errors.Is(e, os.ErrNotExist) {
		return err
	}
	return nil
}

func ExaminedAs(a, b string) error {
	err := os.Remove(a)
	var path *os.PathError
	if e := os.Remove(b); err != nil && errors.As(e, &path) {
		return err
	}
	return nil
}

func ExaminedAsType(a, b string) error {
	err := os.Remove(a)
	if e := os.Remove(b); err != nil {
		if path, ok := errors.AsType[*os.PathError](e); ok {
			log.Print(path.Path)
		}
	}
	return err
}

func ExaminedSwitch(a, b string) error {
	err := os.Remove(a)
	if e := os.Remove(b); err != nil {
		switch e.(type) {
		case *os.PathError:
			log.Print("path")
		}
	}
	return err
}

func ExaminedAssertion(a, b string) error {
	err := os.Remove(a)
	if e := os.Remove(b); err != nil {
		if _, ok := e.(*os.PathError); ok {
			log.Print("path")
		}
	}
	return err
}

func Always(b string) error {
	err := errors.New("bad")
	if e := os.Remove(b); err != nil {
		err = errors.Join(err, e)
	}
	return err
}
`)
}
