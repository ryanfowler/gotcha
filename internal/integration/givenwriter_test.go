package integration

import (
	"fmt"
	"testing"
)

// TestWriterGivenToHelper checks unflushed-writer for a function that gets the writer as an io.Writer. The function can end the writer with a
// type assertion, so only its code, or the contract of the standard library, proves that it does not.
func TestWriterGivenToHelper(t *testing.T) {
	t.Parallel()
	const helpers = `
func WriteAndClose(w io.Writer, data []byte) error {
	if _, err := w.Write(data); err != nil {
		return err
	}
	if c, ok := w.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

func WriteAndFlush(w io.Writer, data []byte) error {
	w.Write(data)
	switch f := w.(type) {
	case interface{ Flush() error }:
		return f.Flush()
	case interface{ Flush() }:
		f.Flush()
	}
	return nil
}

func CallClose(w io.Writer, data []byte) error { return WriteAndClose(w, data) }

func Print(w io.Writer, data []byte) error {
	_, err := fmt.Fprintf(w, "%s", data)
	return err
}
`
	const own = `
func WriteText(w io.Writer, data []byte) error {
	if s, ok := w.(io.StringWriter); ok {
		_, err := s.WriteString(string(data))
		return err
	}
	_, err := w.Write(data)
	return err
}

// WriteToBrowser asks for a method that a gzip.Writer does not have: its method Flush gives an error.
func WriteToBrowser(w io.Writer, data []byte) error {
	_, err := w.Write(data)
	if f, ok := w.(interface{ Flush() }); ok {
		f.Flush()
	}
	return err
}

// printer can end the writer later.
type printer struct{ out io.Writer }

func (p *printer) print(data []byte) error { return WriteAndClose(p.out, data) }

func PrintLater(w io.Writer, data []byte) error { return (&printer{w}).print(data) }

type text []byte

func (t text) WriteTo(w io.Writer) (int64, error) { return 0, WriteAndClose(w, t) }
`
	source := `package demo

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"example.com/demo/other"
)
` + helpers + own
	for _, tc := range []struct{ name, call, confidence string }{
		{"Close", "WriteAndClose(gw, data)", ""},
		{"Flush", "WriteAndFlush(gw, data)", ""},
		{"TwoCalls", "CallClose(gw, data)", ""},
		{"Write", "Print(gw, data)", "proven"},
		{"Text", "WriteText(gw, data)", "proven"},
		{"Browser", "WriteToBrowser(gw, data)", "proven"},
		{"Later", "PrintLater(gw, data)", "likely"},
		{"Interface", "give(text(data), gw)", "likely"},
		{"JSON", "json.NewEncoder(gw).Encode(data)", "proven"},
		{"Binary", "binary.Write(gw, binary.LittleEndian, data)", "proven"},
		{"Fprint", "print(fmt.Fprintf(gw, \"%s\", data))", "proven"},
		{"OtherClose", "other.WriteAndClose(gw, data)", "likely"},
		{"OtherWrite", "other.Print(gw, data)", "likely"},
	} {
		comment := ""
		if tc.confidence != "" {
			comment = " // " + tc.confidence
		}
		source += fmt.Sprintf(`
func Bytes%[1]s(data []byte) ([]byte, error) {%[3]s
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if err := %[2]s; err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func File%[1]s(f *os.File, data []byte) error {%[3]s
	gw := gzip.NewWriter(f)
	return %[2]s
}
`, tc.name, tc.call, comment)
	}
	source += `
func print(_ int, err error) error { return err }

func give(from io.WriterTo, w io.Writer) error {
	_, err := from.WriteTo(w)
	return err
}

// BytesDeferred has a deferred call, which can also be the second one for the writer.
func BytesDeferred(data []byte) ([]byte, error) { // likely
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	defer gw.Close()
	if err := other.WriteAndClose(gw, data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
`
	compareConfidenceIn(t, map[string]string{"demo.go": source, "other/other.go": "package other\n\nimport (\n\t\"fmt\"\n\t\"io\"\n)\n" + helpers}, "demo.go", "unflushed-writer")
}
