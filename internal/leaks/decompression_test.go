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

func limitedBody(r *http.Request) {
	r.Body = io.NopCloser(io.LimitReader(r.Body, 1<<20))
	zr, _ := gzip.NewReader(r.Body)
	io.ReadAll(zr)
}

func knownLength(r *http.Request) {
	if r.ContentLength < 0 || r.ContentLength > 1<<20 {
		return
	}
	zr, _ := gzip.NewReader(r.Body)
	io.ReadAll(zr)
}

func compressedLength(r *http.Request, max int64) {
	if r.ContentLength > max {
		return
	}
	zr, _ := gzip.NewReader(r.Body)
	io.ReadAll(zr) // want "the code decompresses the body of the request"
}

func convertedLength(r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if int64(len(body)) > 1<<20 {
		return
	}
	gunzip(body)
}

func gunzipAndCopy(data []byte, length int) {
	gunzip([]byte(string(rune(length))))
	_ = make([]byte, length)
	gunzip(data)
}

type number int64

func (number) Read(p []byte) (int, error) { return 0, io.EOF }

func readNumber(n number) {
	zr, _ := gzip.NewReader(n)
	io.ReadAll(zr)
}

func manyPaths(data []byte, c []bool) {
	var a, b io.Reader = bytes.NewReader(data), bytes.NewReader(data)
	if c[0] {
		a, b = b, a
	}
	if c[1] {
		a, b = b, a
	}
	if c[2] {
		a, b = b, a
	}
	if c[3] {
		a, b = b, a
	}
	if c[4] {
		a, b = b, a
	}
	if c[5] {
		a, b = b, a
	}
	if c[6] {
		a, b = b, a
	}
	if c[7] {
		a, b = b, a
	}
	if c[8] {
		a, b = b, a
	}
	if c[9] {
		a, b = b, a
	}
	if c[10] {
		a, b = b, a
	}
	if c[11] {
		a, b = b, a
	}
	if c[12] {
		a, b = b, a
	}
	if c[13] {
		a, b = b, a
	}
	if c[14] {
		a, b = b, a
	}
	if c[15] {
		a, b = b, a
	}
	if c[16] {
		a, b = b, a
	}
	if c[17] {
		a, b = b, a
	}
	if c[18] {
		a, b = b, a
	}
	if c[19] {
		a, b = b, a
	}
	if c[20] {
		a, b = b, a
	}
	if c[21] {
		a, b = b, a
	}
	if c[22] {
		a, b = b, a
	}
	if c[23] {
		a, b = b, a
	}
	zr, _ := gzip.NewReader(a)
	io.ReadAll(zr)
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

func TestUnlimitedZipFile(t *testing.T) {
	t.Parallel()
	const head = `package p

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"io"
	"io/fs"
	"net/http"
	"strings"
)

var _ = fs.ReadFile
var _ = strings.NewReader
var _ = gzip.NewReader
var _ = bytes.NewReader

`
	runRule(t, report.RuleUnlimitedDecompression, head+`
func upload(w http.ResponseWriter, r *http.Request) {
	file, header, err := r.FormFile("file")
	if err != nil {
		return
	}
	archive, err := zip.NewReader(file, header.Size)
	if err != nil {
		return
	}
	for _, f := range archive.File {
		rc, err := f.Open()
		if err != nil {
			continue
		}
		data, _ := io.ReadAll(rc) // want "the code decompresses a file of the request, and keeps all data in memory"
		w.Write(data)
	}
}

func inMemory(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	archive, _ := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	rc, _ := archive.Open("a.txt")
	io.ReadAll(rc) // want "the code decompresses the body of the request"
}

func readFile(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	return io.ReadAll(rc)
}

func readFiles(data []byte) {
	archive, _ := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	for _, f := range archive.File {
		readFile(f)
	}
}

func throughFunctions(w http.ResponseWriter, r *http.Request) {
	file, _, _ := r.FormFile("file")
	data, _ := io.ReadAll(file)
	readFiles(data) // want "readFiles decompresses a file of the request, and keeps all data in memory at p.go:"
}

func gzipFile(w http.ResponseWriter, r *http.Request) {
	file, _, _ := r.FormFile("file")
	zr, _ := gzip.NewReader(file)
	io.ReadAll(zr) // want "the code decompresses a file of the request"
}

func smallFile(w http.ResponseWriter, r *http.Request) {
	file, header, _ := r.FormFile("file")
	if header.Size > 1<<20 {
		return
	}
	zr, _ := gzip.NewReader(file)
	io.ReadAll(zr)
}

func smallBody(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	file, _, _ := r.FormFile("file")
	zr, _ := gzip.NewReader(file)
	io.ReadAll(zr)
}

func limited(w http.ResponseWriter, r *http.Request) {
	file, header, _ := r.FormFile("file")
	archive, _ := zip.NewReader(file, header.Size)
	for _, f := range archive.File {
		rc, _ := f.Open()
		io.ReadAll(io.LimitReader(rc, 10<<20))
	}
}

func byName(w http.ResponseWriter, r *http.Request) {
	file, header, _ := r.FormFile("file")
	archive, _ := zip.NewReader(file, header.Size)
	fs.ReadFile(archive, "a.txt") // want "the code decompresses a file of the request"
}

func comment(w http.ResponseWriter, r *http.Request) {
	file, header, _ := r.FormFile("file")
	archive, _ := zip.NewReader(file, header.Size)
	zr, _ := gzip.NewReader(strings.NewReader(archive.Comment))
	io.ReadAll(zr)
}

func otherFile(w http.ResponseWriter, r *http.Request) {
	_, header, _ := r.FormFile("small")
	if header.Size > 1<<20 {
		return
	}
	zr, _ := gzip.NewReader(r.Body)
	io.ReadAll(zr) // want "the code decompresses the body of the request"
}

func ofDisk(w http.ResponseWriter, name string) {
	archive, _ := zip.OpenReader(name)
	for _, f := range archive.File {
		readFile(f)
	}
}
`)
	runRule(t, report.RuleUnlimitedDecompression, head+`
func stat(w http.ResponseWriter, r *http.Request) {
	file, header, _ := r.FormFile("file")
	archive, _ := zip.NewReader(file, header.Size)
	rc, _ := archive.Open("a.txt")
	if info, _ := rc.Stat(); info.Size() > 10<<20 {
		return
	}
	io.ReadAll(rc)
}
`)
	for _, size := range []string{"f.UncompressedSize64", "uint64(f.FileInfo().Size())"} {
		runRule(t, report.RuleUnlimitedDecompression, head+`
func upload(w http.ResponseWriter, r *http.Request) {
	file, header, _ := r.FormFile("file")
	archive, _ := zip.NewReader(file, header.Size)
	for _, f := range archive.File {
		if `+size+` > 10<<20 {
			return
		}
	}
	for _, f := range archive.File {
		rc, _ := f.Open()
		io.ReadAll(rc)
	}
}
`)
	}
}
