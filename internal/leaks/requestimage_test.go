package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestUnlimitedImageSize(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleUnlimitedImageSize, `package p

import (
	"bytes"
	"encoding/binary"
	"errors"
	"image"
	"image/gif"
	"image/png"
	"io"
	"mime/multipart"
	"net/http"
	"os"
)

func direct(r *http.Request) {
	file, _, err := r.FormFile("avatar")
	if err != nil {
		return
	}
	defer file.Close()
	img, _, err := image.Decode(file) // want "the code decodes an image of the request, and gets the memory for the size that the file tells"
	if err != nil || img.Bounds().Dx() > 256 {
		return
	}
	file.Seek(0, io.SeekStart)
	resize(file, 10)
}

func body(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	data, _ := io.ReadAll(r.Body)
	if len(data) > 1<<16 {
		return
	}
	if http.DetectContentType(data) != "image/png" {
		return
	}
	png.Decode(bytes.NewReader(data)) // want "the code decodes an image of the request"
	gif.DecodeAll(io.LimitReader(r.Body, 100)) // want "the code decodes an image of the request"
}

func save(header *multipart.FileHeader) error {
	src, err := header.Open()
	if err != nil {
		return wrap(err)
	}
	_, _, err = image.Decode(src) // want "the code decodes an image of the request"
	return err
}

func wrap(err error) error { return err }

func resize(src io.Reader, width int) error {
	img, _, err := image.Decode(src)
	if err != nil {
		return err
	}
	_ = img.Bounds().Dx() / width
	return nil
}

func throughFunction(r *http.Request) {
	file, header, err := r.FormFile("avatar")
	if err != nil || header.Size > 1<<20 {
		return
	}
	resize(file, 100) // want "resize decodes an image of the request at p.go:"
	stored, _ := os.Open("logo.png")
	resize(stored, 100)
}

func checkImage(r io.Reader) error { return errors.New("too large") }

func examined(r *http.Request) {
	file, _, _ := r.FormFile("avatar")
	if err := checkImage(file); err != nil {
		return
	}
	image.Decode(file)
}

func examinedReader(r *http.Request) {
	data, _ := io.ReadAll(r.Body)
	if err := checkImage(bytes.NewReader(data)); err != nil {
		return
	}
	image.Decode(bytes.NewReader(data))
	file, _, _ := r.FormFile("avatar")
	if err := checkImage(io.LimitReader(file, 100)); err != nil {
		return
	}
	image.Decode(file)
}

func examinedBytes(r *http.Request) {
	data, _ := io.ReadAll(r.Body)
	if len(data) < 24 || binary.BigEndian.Uint32(data[16:20]) > 1000 || binary.BigEndian.Uint32(data[20:24]) > 1000 {
		return
	}
	png.Decode(bytes.NewReader(data))
}

func ownRequest(data []byte) {
	r := &http.Request{Body: io.NopCloser(bytes.NewReader(data))}
	image.Decode(r.Body)
}

func checkHeader(h *multipart.FileHeader) bool { return false }

func examinedHeader(r *http.Request) {
	file, header, _ := r.FormFile("avatar")
	if !checkHeader(header) {
		return
	}
	image.Decode(file)
	src, _ := header.Open()
	image.Decode(src)
}

func client(url string) {
	resp, err := http.Get(url)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	image.Decode(resp.Body)
}
`)
}

func TestImageSizeThatThePackageReads(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleUnlimitedImageSize, `package p

import (
	"image"
	"io"
	"net/http"
)

func upload(r *http.Request) {
	file, _, err := r.FormFile("avatar")
	if err != nil {
		return
	}
	size, _, err := image.DecodeConfig(file)
	if err != nil || size.Width*size.Height > 1<<24 {
		return
	}
	file.Seek(0, io.SeekStart)
	image.Decode(file)
}
`)
}
