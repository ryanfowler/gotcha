package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestUnlimitedDecompression(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleUnlimitedDecompression, `package p

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
)

func direct(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 10<<20)
	zr, err := gzip.NewReader(r.Body)
	if err != nil {
		return
	}
	defer zr.Close()
	io.ReadAll(zr) // want "the code decompresses the body of the request, and keeps all data in memory, without a limit"
}

func byHeader(w http.ResponseWriter, r *http.Request) {
	var reader io.Reader = r.Body
	switch r.Header.Get("Content-Encoding") {
	case "gzip":
		zr, err := gzip.NewReader(reader)
		if err != nil {
			return
		}
		reader = zr
	case "deflate":
		reader = flate.NewReader(bufio.NewReader(r.Body))
	}
	var in struct{ Name string }
	json.NewDecoder(reader).Decode(&in) // want "the code decompresses the body of the request"
}

func buffers(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil || len(body) < 2 {
		return
	}
	zr, _ := zlib.NewReader(bytes.NewReader(body))
	var a bytes.Buffer
	io.Copy(&a, zr) // want "the code decompresses the body of the request"
	other, _ := gzip.NewReader(bytes.NewBuffer(body))
	var b bytes.Buffer
	b.ReadFrom(other) // want "the code decompresses the body of the request"
	third, _ := gzip.NewReader(strings.NewReader(string(body)))
	io.Copy(w, third)
	io.Copy(io.Discard, third)
}

func gunzip(data []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(zr)
}

func throughFunction(w http.ResponseWriter, r *http.Request, stored []byte) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 50<<20))
	if len(body) >= 2 && body[0] == 0x1f && body[1] == 0x8b {
		gunzip(body) // want "gunzip decompresses the body of the request, and keeps all data in memory at p.go:"
	}
	gunzip(stored)
}

// Limits.

func limited(w http.ResponseWriter, r *http.Request) {
	zr, _ := gzip.NewReader(r.Body)
	io.ReadAll(io.LimitReader(zr, 10<<20))
	io.ReadAll(http.MaxBytesReader(w, zr, 10<<20))
	var b bytes.Buffer
	io.CopyN(&b, zr, 100)
	var reader io.Reader = zr
	reader = io.LimitReader(reader, 100)
	json.NewDecoder(reader).Decode(&b)
}

func shortBody(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	zr, _ := gzip.NewReader(r.Body)
	io.ReadAll(zr)
}

func shortData(w http.ResponseWriter, r *http.Request, max int64) {
	a, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	gunzip(a)
	b, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, max))
	gunzip(b)
}

func examined(r *http.Request) error {
	body, _ := io.ReadAll(r.Body)
	if len(body) > 1<<16 {
		return errors.New("too long")
	}
	_, err := gunzip(body)
	return err
}

func client(url string) {
	resp, err := http.Get(url)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	zr, _ := gzip.NewReader(resp.Body)
	io.ReadAll(zr)
	req, _ := http.NewRequest("POST", url, nil)
	sent, _ := gzip.NewReader(req.Body)
	io.ReadAll(sent)
}

type transport struct{}

func (transport) RoundTrip(req *http.Request) (*http.Response, error) {
	zr, _ := gzip.NewReader(req.Body)
	io.ReadAll(zr)
	return nil, nil
}
`)
}

func TestUnlimitedDecompressionInOtherPackage(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleUnlimitedDecompression, map[string]string{
		"z/z.go": `package z

import (
	"compress/gzip"
	"io"
)

type Codec interface{ Decode(r io.Reader) ([]byte, error) }

type Gzip struct{}

func (Gzip) Decode(r io.Reader) ([]byte, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(zr)
}
`,
		"p/p.go": `package p

import (
	"net/http"

	"z"
)

func serve(w http.ResponseWriter, r *http.Request, codec z.Codec) {
	z.Gzip{}.Decode(r.Body) // want "Decode decompresses the body of the request, and keeps all data in memory at z.go:"
	codec.Decode(r.Body)    // want "Decode decompresses the body of the request"
}
`,
	}, "p")
}
