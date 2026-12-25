package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestNilErrorReturn checks a function that returns an old error after a failure.
func TestNilErrorReturn(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleNilError, `package p

import (
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"os"
)

func get(url string) (any, error) { return url, nil }

func BadStatus(url string) (*http.Response, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, err // want "the error of this return statement is always nil, because the code examined it at p.go:17; the caller sees a success after the failure at p.go:20"
	}
	return resp, nil
}

func BadRange(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return err // want "the caller sees a success"
	}
	return nil
}

func BadOther(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, readErr := io.ReadAll(f)
	if readErr != nil {
		return nil, err // want "the caller sees a success"
	}
	return data, nil
}

func BadLog(path string) (os.FileInfo, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		slog.Error("the path is a directory")
		return nil, err // want "after the failure at p.go:58"
	}
	return info, nil
}

func BadType(url string) (string, error) {
	v, err := get(url)
	if err != nil {
		return "", err
	}
	s, ok := v.(string)
	if !ok {
		return "", err // want "the caller sees a success after the failure at p.go:69"
	}
	return s, nil
}

func BadSameCondition(url string) (*http.Response, error) {
	resp, err := http.Get(url)
	if err != nil || resp.StatusCode != http.StatusOK {
		return nil, err // want "the error of this return statement is nil if only the condition at p.go:78 is true"
	}
	return resp, nil
}

func BadBoth(path string) error {
	_, err := os.Stat(path)
	_, err2 := os.Lstat(path)
	if err != nil || err2 != nil {
		return err // want "is nil if only the condition"
	}
	return nil
}

type apiResponse struct{ *http.Response }

func callAPI(url string) (*apiResponse, error) { return nil, errors.New(url) }

// BadClient uses a type of this package, which does not show that the client examines the status.
func BadClient(url string) error {
	resp, err := callAPI(url)
	if err != nil || resp.StatusCode != http.StatusOK {
		return err // want "is nil if only the condition"
	}
	return nil
}

// GoodSameFlag tells the caller about the failure with its first result.
func GoodSameFlag(url string) (bool, error) {
	resp, err := http.Get(url)
	if err != nil || resp.StatusCode != http.StatusOK {
		return false, err
	}
	return true, nil
}

func GoodSameCondition(url string) (*http.Response, error) {
	resp, err := http.Get(url)
	if err != nil || resp.StatusCode == http.StatusNotFound {
		return nil, err
	}
	return resp, nil
}

func GoodNew(url string) (*http.Response, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %s", resp.Status)
	}
	return resp, err
}

// GoodMissing gives nil if the server has no object.
func GoodMissing(url string) (*http.Response, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, err
	}
	return resp, nil
}

func GoodEmpty(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, err
	}
	return data, nil
}

// GoodResponse gives the response to the caller.
func GoodResponse(url string) (*http.Response, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return resp, err
	}
	return resp, nil
}

func GoodDeferred(url string) (err error) {
	failed := false
	defer func() {
		if failed {
			err = errors.New("failed")
		}
	}()
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		failed = true
		return err
	}
	return nil
}

// GoodStale has a check that is always false. The rule stale-error-check reports it.
func GoodStale(path string) error {
	err := os.Remove(path)
	if err != nil {
		return err
	}
	os.Remove(path + ".old")
	if err != nil {
		return err
	}
	return nil
}

func BadReversed(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	if http.StatusOK != resp.StatusCode {
		return err // want "the caller sees a success"
	}
	return nil
}

func BadLow(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 {
		return err // want "the caller sees a success"
	}
	return nil
}

func BadFlag(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	if _, readErr := io.ReadAll(f); readErr != nil {
		return false, err // want "the caller sees a success"
	}
	return true, nil
}

// GoodFlag tells the caller about the failure with its first result.
func GoodFlag(url string) (bool, error) {
	resp, err := http.Get(url)
	if err != nil {
		return false, err
	}
	if resp.StatusCode != http.StatusOK {
		return false, err
	}
	return true, nil
}

func GoodHigh(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 200 {
		return err
	}
	return errors.New("bad status")
}

func GoodFatal(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		log.Fatal("no data")
		return nil, err
	}
	return data, nil
}

type field struct{ err error }

func Error(err error) field { return field{err} }

// GoodField only makes a field for a log entry.
func GoodField(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		slog.Info("no data", "error", Error(nil))
		return nil, err
	}
	return data, nil
}

func GoodJoined(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		_, err = io.Copy(io.Discard, resp.Body)
		return err
	}
	return nil
}

// GoodFlush needs no Flusher.
func GoodFlush(w io.Writer, data []byte) error {
	_, err := w.Write(data)
	if err == nil {
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	}
	return err
}
`)
}

// TestNilErrorWrapped checks the functions that add a text to an error, and give nil for a nil
// error.
func TestNilErrorWrapped(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/pkg/errors/errors.go": `package errors

func Wrap(err error, text string) error { return err }
func WithStack(err error) error         { return err }
`,
		"p/p.go": `package p

import (
	"os"

	"github.com/pkg/errors"
)

func BadEmpty(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.Wrap(err, "read")
	}
	if len(data) == 0 {
		return nil, errors.Wrap(err, "the file is empty") // want "the error of this return statement is always nil, because the code examined it at p.go:11; the caller sees a success after the failure at p.go:15"
	}
	return data, nil
}

func BadOther(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	if closeErr := f.Close(); closeErr != nil {
		return errors.WithStack(errors.Wrap(err, "close")) // want "the caller sees a success"
	}
	return nil
}

func GoodLast(path string, again bool) error {
	err := os.Remove(path)
	if err != nil {
		return err
	}
	if again {
		err = os.Remove(path + ".old")
	}
	return errors.Wrap(err, "remove")
}

func GoodEnd(paths []string) error {
	err := os.Remove("a")
	if err != nil {
		return err
	}
	for range paths {
		println("removed")
	}
	return errors.Wrap(err, "remove")
}

// GoodStack has no text that describes a failure.
func GoodStack(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, errors.WithStack(err)
	}
	return data, nil
}

func GoodFlag(path string) (bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	if len(data) == 0 {
		return false, errors.Wrap(err, "empty")
	}
	return true, nil
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleNilError: true}})
	analyzertest.Run(t, dir, a, "p")
}
