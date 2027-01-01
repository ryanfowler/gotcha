package integration

import (
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
)

// sureRuns has functions with a defect that needs data from outside of the program. The comment tells the confidence of the finding.
const sureRuns = `package demo

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/csv"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

func FetchLate(url string) (*http.Response, error) { // proven
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	return http.DefaultClient.Do(req)
}

func fetchWith(client interface {
	Do(*http.Request) (*http.Response, error)
}, url string) (*http.Response, error) { // likely
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	return client.Do(req)
}

func fetch(url string) (*http.Response, error) { // proven
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	return http.DefaultClient.Do(req)
}

func Read(url string) ([]byte, error) {
	resp, err := fetch(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

func ReadLate(url string) ([]byte, error) { // proven
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		cancel()
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	cancel()
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

func Compress(data []byte) []byte { // proven
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	defer w.Close()
	w.Write(data)
	return buf.Bytes()
}

func Encode64(data []byte) string { // proven
	var buf bytes.Buffer
	enc := base64.NewEncoder(base64.StdEncoding, &buf)
	enc.Write(data)
	return buf.String()
}

// The encoder keeps no part of 48 bytes.
func EncodeHash(data []byte) string { // likely
	var buf bytes.Buffer
	enc := base64.NewEncoder(base64.StdEncoding, &buf)
	hash := sha512.Sum384(data)
	enc.Write(hash[:])
	return buf.String()
}

func EncodeText() string { // likely
	var buf bytes.Buffer
	enc := base64.NewEncoder(base64.StdEncoding, &buf)
	enc.Write([]byte("abc"))
	return buf.String()
}

func encode(data []byte) string { // likely
	var buf bytes.Buffer
	enc := base64.NewEncoder(base64.StdEncoding, &buf)
	enc.Write(data)
	return buf.String()
}

func EncodeSum(data []byte) string {
	h := sha512.New384()
	h.Write(data)
	return encode(h.Sum(nil))
}

func EncodeFile(name string) (string, error) { // proven
	data, err := os.ReadFile(name)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	enc := base64.NewEncoder(base64.StdEncoding, &buf)
	enc.Write(data)
	return buf.String(), nil
}

// The function gives an error with a part of the data.
func EncodeRows(rows [][]string) (string, error) { // likely
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	for _, row := range rows {
		if err := w.Write(row); err != nil {
			return buf.String(), err
		}
	}
	w.Flush()
	return buf.String(), nil
}

// A response with the status 204 has no body.
func fetchEmpty(url string) (*http.Response, error) { // likely
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusNoContent {
		resp.Body.Close()
		return nil, errors.New(resp.Status)
	}
	return resp, nil
}

func ReadEmpty(url string) ([]byte, error) {
	resp, err := fetchEmpty(url)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(resp.Body)
}

func Save(f *os.File, text string) error { // proven
	_, err := bufio.NewWriter(f).WriteString(text)
	return err
}

func Walk(dir string) (dirs int, err error) { // proven
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if d.IsDir() {
			dirs++
		}
		return nil
	})
	return dirs, err
}

func walk(dir string) (dirs int, err error) { // likely
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if d.IsDir() {
			dirs++
		}
		return nil
	})
	return dirs, err
}

func WalkHere() (int, error) { return walk(".") }

type Options struct{ Mode int }

// The next functions need two modes. A run gets to the inner code only if other code changes the mode at this time.
func FetchInMode(url string, o *Options) (*http.Response, error) { // likely
	if o.Mode == 1 {
		if o.Mode == 2 {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
			if err != nil {
				return nil, err
			}
			return http.DefaultClient.Do(req)
		}
	}
	return nil, nil
}

func SaveInMode(f *os.File, text string, o *Options) error { // likely
	if o.Mode == 1 {
		if o.Mode == 2 {
			_, err := bufio.NewWriter(f).WriteString(text)
			return err
		}
	}
	return nil
}

func WalkInMode(dir string, o *Options) (dirs int, err error) { // likely
	if o.Mode == 1 {
		if o.Mode == 2 {
			err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
				if d.IsDir() {
					dirs++
				}
				return nil
			})
		}
	}
	return dirs, err
}
`

// TestSureRuns checks the findings for which the server, the size of the data, or the caller selects the run with the defect.
func TestSureRuns(t *testing.T) {
	t.Parallel()
	compareConfidence(t, "demo.go", sureRuns, "use-after-cancel,unflushed-writer,unchecked-walk-error")
}

// internalRuns has functions that only this module can call. Possibly all its callers give an existing directory and read no body.
const internalRuns = `package hidden

import (
	"context"
	"io/fs"
	"net/http"
	"path/filepath"
	"time"
)

func Walk(dir string) (dirs int, err error) { // likely
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if d.IsDir() {
			dirs++
		}
		return nil
	})
	return dirs, err
}

func FetchLate(url string) (*http.Response, error) { // likely
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	return http.DefaultClient.Do(req)
}
`

func TestInternalRuns(t *testing.T) {
	t.Parallel()
	compareConfidence(t, "internal/hidden/hidden.go", internalRuns, "use-after-cancel,unchecked-walk-error")
}

// compareConfidence compares the findings of the rules in source with the comments of the functions, such as "// proven".
func compareConfidence(t *testing.T, file, source, rules string) {
	t.Helper()
	compareConfidenceIn(t, map[string]string{file: source}, file, rules)
}

// compareConfidenceIn is compareConfidence for a module with more files. Only file has findings.
func compareConfidenceIn(t *testing.T, files map[string]string, file, rules string) {
	t.Helper()
	source := files[file]
	dir := clitest.WriteModule(t, files)
	report := clitest.JSONReportIn(t, dir, "--enable="+rules, "./...")
	lines := strings.Split(source, "\n")
	want := make(map[string]string)
	name := ""
	for _, line := range lines {
		if after, ok := strings.CutPrefix(line, "func "); ok {
			name, _, _ = strings.Cut(after, "(")
		}
		if _, confidence, ok := strings.Cut(line, " { // "); ok {
			want[name] = confidence
		}
	}
	for _, f := range report.Findings {
		name := ""
		for _, line := range lines[:f.Line] {
			if after, ok := strings.CutPrefix(line, "func "); ok {
				name, _, _ = strings.Cut(after, "(")
			}
		}
		if f.Confidence != want[name] {
			t.Errorf("%s: %s with %q, want %q", name, f.Confidence, f.Assumptions, want[name])
		}
		delete(want, name)
	}
	for name := range want {
		t.Errorf("%s has no finding", name)
	}
}
