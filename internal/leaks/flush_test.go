package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestUnflushedWriter checks a buffer that the code reads before its writer is complete.
func TestUnflushedWriter(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleUnflushedWriter, `package p

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/csv"
	"encoding/xml"
	"fmt"
	"image"
	"image/jpeg"
	"io"
	"mime/multipart"
	"os"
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

func BadFile(f *os.File, rows [][]string) {
	w := csv.NewWriter(f) // want "the writer of csv.NewWriter keeps the last part of the data, and no code calls Flush"
	for _, row := range rows {
		w.Write(row)
	}
}

func BadPrint(lines []string) {
	w := bufio.NewWriter(os.Stdout) // want "no code calls Flush"
	for _, line := range lines {
		fmt.Fprintln(w, line)
	}
}

func BadArchive(out io.Writer, name string) error {
	w := zip.NewWriter(out) // want "no code calls Close"
	_, err := w.Create(name)
	return err
}

func GoodFile(f *os.File, rows [][]string) error {
	w := csv.NewWriter(f)
	return w.WriteAll(rows)
}

func GoodCSV(f *os.File, rows [][]string) error {
	b := bufio.NewWriter(f) // csv.NewWriter uses and flushes this writer
	return csv.NewWriter(b).WriteAll(rows)
}

func GoodImage(f *os.File, i image.Image) error { return jpeg.Encode(bufio.NewWriter(f), i, nil) }

func GoodDirect(f *os.File, r io.Reader) { io.Copy(bufio.NewWriter(f), r) }

func GoodMaker(f *os.File) *bufio.Writer {
	w := bufio.NewWriter(f)
	w.WriteString("header")
	return w
}

type log struct{ w *bufio.Writer }

func GoodField(f *os.File) *log {
	w := bufio.NewWriter(f)
	w.WriteString("header")
	return &log{w}
}

func GoodStream(out io.Writer, images chan []byte) {
	w := multipart.NewWriter(out)
	for image := range images {
		part, _ := w.CreatePart(nil)
		part.Write(image)
	}
}

func GoodDiscard() {
	w := bufio.NewWriter(io.Discard)
	w.WriteString("x")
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

// GoodEncoder has an encoder that uses the bufio.Writer itself, and flushes it.
func GoodEncoder(v any) string {
	var buf bytes.Buffer
	w := bufio.NewWriter(&buf)
	w.WriteString(xml.Header)
	if err := xml.NewEncoder(w).Encode(v); err != nil {
		return ""
	}
	return buf.String()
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

func BadSetting(f *os.File, rows [][]string) {
	w := csv.NewWriter(f) // want "no code calls Flush"
	w.Comma = ';'
	for _, row := range rows {
		w.Write(row)
	}
}

// GoodForever fills the buffer again and again, so each line leaves it.
func GoodForever(line string) {
	w := bufio.NewWriter(os.Stdout)
	for {
		w.WriteString(line)
	}
}

func BadLayers(f *os.File, data []byte) {
	w := bufio.NewWriter(f) // want "no code calls Flush"
	zw := gzip.NewWriter(w)
	zw.Name = "data"
	zw.Write(data)
	zw.Close()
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

// GoodReaderOnBuffer reads from a buffer with a reader constructor in a writer package.
func GoodReaderOnBuffer() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString("header\nbody")
	r := bufio.NewReader(&buf)
	if _, err := r.ReadString('\n'); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// GoodCSVReaderOnBuffer reads from a buffer with csv.NewReader.
func GoodCSVReaderOnBuffer() ([]string, []byte) {
	var buf bytes.Buffer
	buf.WriteString("a,b\n")
	rec, _ := csv.NewReader(&buf).Read()
	return rec, buf.Bytes()
}

// GoodScannerOnBuffer scans a buffer with bufio.NewScanner.
func GoodScannerOnBuffer() []byte {
	var buf bytes.Buffer
	buf.WriteString("line\n")
	s := bufio.NewScanner(&buf)
	for s.Scan() {
		_ = s.Text()
	}
	return buf.Bytes()
}

// BadWriteAfterFlush writes more data after Flush without closing or flushing again.
func BadWriteAfterFlush(a, b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(a)
	w.Flush()
	w.Write(b)
	return buf.Bytes() // want "the code does not call Close after every write"
}

// BadConditionalClose only closes the writer on one branch before reading the buffer.
func BadConditionalClose(data []byte, finish bool) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(data)
	if finish {
		w.Close()
	}
	return buf.Bytes() // want "the code does not call Close after every write"
}

// GoodConditionalWriteAndClose closes the writer on the only branch that writes to it.
func GoodConditionalWriteAndClose(data []byte, write bool) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if write {
		w.Write(data)
		w.Close()
	}
	return buf.Bytes()
}

// GoodWriteAfterFlushThenClose writes again after Flush and closes before reading the buffer.
func GoodWriteAfterFlushThenClose(a, b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(a)
	w.Flush()
	w.Write(b)
	w.Close()
	return buf.Bytes()
}

// BadReadBeforeClose reads the buffer before a non-deferred Close.
func BadReadBeforeClose(data []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(data)
	out := buf.Bytes() // want "the code does not call Close;"
	w.Close()
	return out
}

// GoodChain does each step only if no earlier step failed, and reads the buffer only if none failed.
func GoodChain(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	part, err := w.CreateFormFile("file", "a.txt")
	if err == nil {
		_, err = part.Write(data)
	}
	if err == nil {
		err = w.WriteField("purpose", "general")
	}
	if err == nil {
		err = w.Close()
	}
	if err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// BadChain reads the buffer also if a step failed.
func BadChain(data []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, err := w.Write(data)
	if err == nil {
		err = w.Close()
	}
	return buf.Bytes() // want "the code does not call Close after every write"
}

// BadChainForgetsError loses the error of the first step, so the last check does not find it.
func BadChainForgetsError(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, err := w.Write(data)
	if err == nil {
		err = w.Close()
	} else {
		err = nil
	}
	if err != nil {
		return nil, err
	}
	return buf.Bytes(), nil // want "the code does not call Close after every write"
}

// GoodSameCondition closes the writer and reads the buffer under the same condition.
func GoodSameCondition(data []byte, finish bool) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(data)
	if finish {
		w.Close()
	}
	if !finish {
		return nil
	}
	return buf.Bytes()
}

// BadOtherCondition closes the writer under a different condition.
func BadOtherCondition(data []byte, finish, read bool) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(data)
	if finish {
		w.Close()
	}
	if !read {
		return nil
	}
	return buf.Bytes() // want "the code does not call Close after every write"
}

// GoodParts sends a file between the two parts of the data.
func GoodParts(file io.Reader) (io.Reader, error) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	if _, err := w.CreateFormFile("file", "name"); err != nil {
		return nil, err
	}
	before := append([]byte(nil), buf.Bytes()...)
	buf.Reset()
	if err := w.Close(); err != nil {
		return nil, err
	}
	return io.MultiReader(bytes.NewReader(before), file, bytes.NewReader(buf.Bytes())), nil
}

// BadLateClose closes the writer, but does not read the last part of the data.
func BadLateClose() ([]byte, error) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	if err := w.WriteField("name", "value"); err != nil {
		return nil, err
	}
	data := buf.Bytes() // want "the code does not call Close"
	return data, w.Close()
}

// GoodUnused does not use the data that it reads before Close.
func GoodUnused(send func(*bytes.Buffer)) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	w.WriteField("name", "value")
	buf.Bytes()
	w.Close()
	send(&buf)
}

// BadNextRound reads the buffer before Flush in each iteration.
func BadNextRound(lines []string, send func(string)) {
	var buf bytes.Buffer
	w := bufio.NewWriter(&buf)
	for _, line := range lines {
		w.WriteString(line)
		send(buf.String()) // want "the code does not call Flush"
		w.Flush()
	}
}
`)
}
