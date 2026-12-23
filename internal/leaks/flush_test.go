package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestUnflushedWriter checks a buffer that the code reads before its writer is complete.
func TestUnflushedWriter(t *testing.T) {
	runRule(t, report.RuleUnflushedWriter, `package p

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/csv"
	"fmt"
	"io"
	"mime/multipart"
	"strings"
)

func Bad(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	defer w.Close()
	if _, err := w.Write(data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil // want "the writer of gzip.NewWriter still keeps the last part of the data, because the deferred call of Close runs later"
}

// GoodReader returns the buffer itself. The deferred call runs before the caller reads it.
func GoodReader(fields []func(*multipart.Writer) error) (io.Reader, error) {
	data := &bytes.Buffer{}
	w := multipart.NewWriter(data)
	defer w.Close()
	for _, field := range fields {
		if err := field(w); err != nil {
			return nil, err
		}
	}
	return data, nil
}

func BadNever(rows [][]string) string {
	var out strings.Builder
	w := csv.NewWriter(&out)
	for _, row := range rows {
		w.Write(row)
	}
	return out.String() // want "the code does not call Flush"
}

func BadNested(data []byte) []byte {
	var buf bytes.Buffer
	gz, _ := gzip.NewWriterLevel(&buf, 9)
	defer func() { gz.Close() }()
	tw := tar.NewWriter(gz)
	tw.Write(data)
	tw.Close()
	return buf.Bytes() // want "the deferred call of Close runs later"
}

func Good(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	defer w.Close()
	if _, err := w.Write(data); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func finish(w *bufio.Writer) { w.Flush() }

func GoodHelper() string {
	var out strings.Builder
	w := bufio.NewWriter(&out)
	fmt.Fprintln(w, "hello")
	finish(w)
	return out.String()
}

func GoodAll(rows [][]string) string {
	var out strings.Builder
	w := csv.NewWriter(&out)
	w.WriteAll(rows)
	return out.String()
}

func GoodBoundary() (string, []byte) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	return w.Boundary(), nil
}

// GoodNoWrite gives no data to the writer.
func GoodNoWrite() (string, []byte) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	defer w.Close()
	return w.Boundary(), buf.Bytes()
}

func BadPointer(data []byte) *bytes.Buffer {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(data)
	return &buf // want "the code does not call Close"
}

// GoodHeader needs only the header of an archive.
func GoodHeader(h *tar.Header) []byte {
	var buf bytes.Buffer
	tar.NewWriter(&buf).WriteHeader(h)
	return buf.Bytes()
}

// GoodCopy works, because bufio.Writer keeps no data of io.Copy.
func GoodCopy(r io.Reader) []byte {
	var buf bytes.Buffer
	io.Copy(bufio.NewWriter(&buf), r)
	return buf.Bytes()
}

func BadBuilder(r io.Reader) string {
	var out strings.Builder
	io.Copy(bufio.NewWriter(&out), r)
	return out.String() // want "the code does not call Flush"
}

func writeAll(w *gzip.Writer, data []byte) error {
	if _, err := w.Write(data); err != nil {
		return err
	}
	return finishAll(w)
}

func finishAll(w io.Closer) error { return w.Close() }

func GoodHelperAndDefer(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	defer w.Close()
	if err := writeAll(w, data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writePart(w *gzip.Writer, data []byte) error {
	_, err := w.Write(data)
	return err
}

func BadHelper(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	defer w.Close()
	if err := writePart(w, data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil // want "the deferred call of Close runs later"
}

// BadOther closes only the reader.
func BadOther(r io.ReadCloser) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	defer func() {
		r.Close()
		w.Write(nil)
	}()
	io.Copy(w, r)
	return buf.Bytes() // want "the code does not call Close"
}

// GoodPart reads the buffer to give it to the caller in parts.
func GoodPart(data []byte, send func([]byte)) {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	for range 3 {
		w.Write(data)
		w.Flush()
		send(buf.Bytes())
		buf.Reset()
	}
	w.Close()
	send(buf.Bytes())
}

func BadBoundary() ([]byte, string) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	w.CreateFormField("file")
	return buf.Bytes(), "multipart/form-data; boundary=" + w.Boundary() // want "."
}

// GoodOwnBoundary writes the last boundary itself.
func GoodOwnBoundary(file []byte) []byte {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	if _, err := w.CreateFormField("file"); err != nil {
		return nil
	}
	start := append([]byte(nil), buf.Bytes()...)
	return append(append(start, file...), "\r\n--"+w.Boundary()+"--\r\n"...)
}

func copyAll(w io.Writer, r io.Reader) error {
	_, err := io.Copy(w, r)
	return err
}

// GoodCopyAll keeps no data in the writer, because an empty bufio.Writer gives the reader to the
// buffer.
func GoodCopyAll(r io.Reader) []byte {
	var buf bytes.Buffer
	if err := copyAll(bufio.NewWriter(&buf), r); err != nil {
		return nil
	}
	return buf.Bytes()
}

func BadEarlyReturn(early bool, data []byte) *bytes.Buffer {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(data)
	if early {
		return &buf // want "because the code does not call Close"
	}
	defer w.Close()
	return &buf
}

func closeQuietly(v any) {
	if c, ok := v.(io.Closer); ok {
		c.Close()
	}
}

// GoodCloseQuietly closes the writer with a function that gets any value.
func GoodCloseQuietly(data []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(data)
	closeQuietly(w)
	return buf.Bytes()
}
`)
}
