package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestUnclosedPipe(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleUnclosedPipe, `package p

import (
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
)

func Bad(url, name string) (*http.Response, error) {
	pr, pw := io.Pipe()
	go func() {
		f, err := os.Open(name)
		if err != nil {
			return // want "the goroutine can end here without a call of Close or CloseWithError on the writer of the pipe from p.go:13"
		}
		defer f.Close()
		io.Copy(pw, f)
		pw.Close()
	}()
	return http.Post(url, "text/plain", pr)
}

func BadForm(url, name string) (*http.Response, error) {
	pr, pw := io.Pipe()
	form := multipart.NewWriter(pw)
	go func() {
		defer form.Close()
		part, err := form.CreateFormFile("file", name)
		if err != nil {
			return
		}
		f, err := os.Open(name)
		if err != nil {
			fmt.Println(err)
			return // want "the goroutine can end here"
		}
		defer f.Close()
		if _, err := io.Copy(part, f); err != nil {
			pw.CloseWithError(err)
			return
		}
		pw.Close()
	}()
	return http.Post(url, form.FormDataContentType(), pr)
}

func send(w *io.PipeWriter, names []string) {
	for _, name := range names {
		data, err := os.ReadFile(name)
		if err != nil {
			return // want "the goroutine can end here"
		}
		w.Write(data)
	}
	w.Close()
}

func BadNamed(names []string) io.Reader {
	pr, pw := io.Pipe()
	go send(pw, names)
	return pr
}

func GoodDefer(name string) io.Reader {
	pr, pw := io.Pipe()
	go func() {
		defer pw.Close()
		f, err := os.Open(name)
		if err != nil {
			return
		}
		defer f.Close()
		io.Copy(pw, f)
	}()
	return pr
}

func GoodDeferLiteral(name string) io.Reader {
	pr, pw := io.Pipe()
	go func() {
		var err error
		defer func() { pw.CloseWithError(err) }()
		var data []byte
		if data, err = os.ReadFile(name); err != nil {
			return
		}
		pw.Write(data)
	}()
	return pr
}

// GoodWrite returns only if the reader is closed.
func GoodWrite(v any) io.Reader {
	pr, pw := io.Pipe()
	go func() {
		if _, err := pw.Write([]byte("[")); err != nil {
			return
		}
		if err := json.NewEncoder(pw).Encode(v); err != nil {
			return
		}
		pw.Close()
	}()
	return pr
}

func copyFile(w io.WriteCloser, name string) error {
	defer w.Close()
	data, err := os.ReadFile(name)
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

// GoodHelper gives the writer to a function that closes it.
func GoodHelper(name string) io.Reader {
	pr, pw := io.Pipe()
	go func() {
		if err := copyFile(pw, name); err != nil {
			return
		}
	}()
	return pr
}

// GoodReader starts the reader after the return.
func GoodReader(name string) {
	pr, pw := io.Pipe()
	go func() {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		defer f.Close()
		go io.Copy(os.Stdout, pr)
		io.Copy(pw, f)
		pw.Close()
	}()
}

// GoodOther closes the pipe in the function that starts the goroutine.
func GoodOther(name string, done chan bool) io.Reader {
	pr, pw := io.Pipe()
	go func() {
		data, _ := os.ReadFile(name)
		pw.Write(data)
		close(done)
	}()
	<-done
	pw.Close()
	return pr
}

func BadOtherFile(name string) io.Reader {
	pr, pw := io.Pipe()
	go func() {
		f, err := os.Open(name)
		if err != nil {
			pw.CloseWithError(err)
			return
		}
		data, _ := io.ReadAll(f)
		if err := f.Close(); err != nil {
			return // want "."
		}
		pw.Write(data)
		pw.Close()
	}()
	return pr
}

func BadDeferLog(name string) io.Reader {
	pr, pw := io.Pipe()
	go func() {
		defer func() { fmt.Println(pw) }()
		f, err := os.Open(name)
		if err != nil {
			return // want "the goroutine can end here"
		}
		defer f.Close()
		io.Copy(pw, f)
		pw.Close()
	}()
	return pr
}

func GoodDeferCloseClosure(name string) io.Reader {
	pr, pw := io.Pipe()
	go func() {
		defer func() { pw.Close() }()
		f, err := os.Open(name)
		if err != nil {
			return
		}
		defer f.Close()
		io.Copy(pw, f)
	}()
	return pr
}
`)
}
