package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestForeignHelper tests the helper functions of a different package. The package api
// also calls a helper of a third package.
func TestForeignHelper(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"disk/disk.go": `package disk

import "os"

type Dir string

func (d Dir) Open(name string) (*os.File, error) { return os.Open(string(d) + name) }

var last *os.File

func (d Dir) OpenKept(name string) (*os.File, error) {
	f, err := os.Open(string(d) + name)
	if err != nil {
		return nil, err
	}
	last = f
	return f, nil
}

func (d Dir) Find(name string) (*os.File, bool, error) {
	f, err := os.Open(string(d) + name)
	if os.IsNotExist(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return f, true, nil
}
`,
		"api/api.go": `package api

import (
	"bytes"
	"io"
	"net/http"
	"os"

	"disk"
)

func Config() (*os.File, error) { return disk.Dir("/etc/").Open("app") }

// Files has the method of an embedded type.
type Files struct{ disk.Dir }

func OpenAs[T ~string](name T) (*os.File, error) { return os.Open(string(name)) }

func Send(method, url string) (*http.Response, error) {
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		return nil, err
	}
	return http.DefaultClient.Do(req)
}

func Get(url string) (*http.Response, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	return http.DefaultClient.Do(req)
}

// GetAll reads the body for its caller.
func GetAll(url string) (*http.Response, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(data))
	return resp, nil
}
`,
		"p/p.go": `package p

import (
	"io"
	"net/http"

	"api"
	"disk"
)

// --- Positives ---

func Read(d disk.Dir) ([]byte, error) {
	f, err := d.Open("x") // want "the file from Open is not closed"
	if err != nil {
		return nil, err
	}
	return io.ReadAll(f)
}

func ReadConfig() ([]byte, error) {
	f, err := api.Config() // want "the file from Config is not closed"
	if err != nil {
		return nil, err
	}
	return io.ReadAll(f)
}

func ReadPromoted(files api.Files) ([]byte, error) {
	f, err := files.Open("x") // want "the file from Open is not closed"
	if err != nil {
		return nil, err
	}
	return io.ReadAll(f)
}

func ReadGeneric() ([]byte, error) {
	f, err := api.OpenAs("x") // want "the file from OpenAs is not closed"
	if err != nil {
		return nil, err
	}
	return io.ReadAll(f)
}

func Status(url string) (int, error) {
	resp, err := api.Get(url) // want "HTTP response body"
	if err != nil {
		return 0, err
	}
	return resp.StatusCode, nil
}

func FindNoClose(d disk.Dir) (bool, error) {
	f, ok, err := d.Find("x") // want "the file from Find is not closed"
	if err != nil {
		return false, err
	}
	if !ok {
		return false, nil
	}
	return f.Name() == "x", nil
}

// --- Negatives ---

func Find(d disk.Dir) (io.ReadCloser, error) {
	f, ok, err := d.Find("x")
	if err != nil {
		return nil, err
	}
	if ok {
		return f, nil
	}
	return nil, io.EOF
}

func ReadClose(d disk.Dir) ([]byte, error) {
	f, err := d.Open("x")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

func ReadKept(d disk.Dir) ([]byte, error) {
	f, err := d.OpenKept("x")
	if err != nil {
		return nil, err
	}
	return io.ReadAll(f)
}

func Exists(url string) (bool, error) {
	resp, err := api.Send("HEAD", url)
	if err != nil {
		return false, err
	}
	return resp.StatusCode == 200, nil
}

func StatusAll(url string) (int, error) {
	resp, err := api.GetAll(url)
	if err != nil {
		return 0, err
	}
	return resp.StatusCode, nil
}

func Pass(url string) (*http.Response, error) { return api.Get(url) }
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{
		report.RuleResourceLeak: true,
		report.RuleHTTPBodyLeak: true,
	}}), "p")
}
