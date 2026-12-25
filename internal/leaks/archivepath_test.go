package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestArchivePathEscape(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleArchivePath, `package p

import (
	"archive/tar"
	"archive/zip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func BadZip(r *zip.Reader, dir string) error {
	for _, f := range r.File {
		path := filepath.Join(dir, f.Name)
		if f.FileInfo().IsDir() {
			os.MkdirAll(path, 0o755) // want "the path contains the name of a file in an archive"
			continue
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		out, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, f.Mode())
		if err != nil {
			return err
		}
		out.Close()
	}
	return nil
}

func BadZipOnce(r *zip.Reader, dir string) error {
	for _, f := range r.File {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, f.Name)), 0o755); err != nil { // want "the path contains the name of a file in an archive"
			return err
		}
		out, err := os.Create(filepath.Join(dir, f.Name))
		if err != nil {
			return err
		}
		out.Close()
	}
	return nil
}

func BadNestedJoin(r *zip.Reader, dir string) error {
	for _, f := range r.File {
		base := filepath.Join(dir, f.Name)
		out, err := os.Create(filepath.Join(base, "sub")) // want "the path contains the name of a file in an archive"
		if err != nil {
			return err
		}
		out.Close()
	}
	return nil
}

func BadTar(tr *tar.Reader, dir string) error {
	for {
		header, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if strings.HasSuffix(header.Name, "/") {
			continue
		}
		if _, err := os.Create(dir + "/" + header.Name); err != nil { // want "the path contains the name of a file in an archive"
			return err
		}
	}
}

func GoodPrefix(r *zip.Reader, dir string) error {
	for _, f := range r.File {
		path := filepath.Join(dir, f.Name)
		if !strings.HasPrefix(path, filepath.Clean(dir)+string(os.PathSeparator)) {
			return errors.New("not local")
		}
		os.Create(path)
	}
	return nil
}

func GoodLocal(r *zip.Reader, dir string) {
	for _, f := range r.File {
		if !filepath.IsLocal(f.Name) {
			continue
		}
		os.Create(filepath.Join(dir, f.Name))
	}
}

func GoodBase(r *zip.Reader, dir string) {
	for _, f := range r.File {
		os.Create(filepath.Join(dir, filepath.Base(f.Name)))
	}
}

func check(f *zip.File) error { return nil }

func GoodHelper(r *zip.Reader, dir string) {
	for _, f := range r.File {
		if check(f) != nil {
			return
		}
		os.Create(filepath.Join(dir, f.Name))
	}
}

func GoodValue(r *zip.Reader, dir string, allow func(*zip.File) bool) {
	for _, f := range r.File {
		if allow(f) {
			os.Create(filepath.Join(dir, f.Name))
		}
	}
}

func GoodClean(r *zip.Reader, dir string) {
	for _, f := range r.File {
		os.Create(filepath.Join(dir, filepath.Join("/", f.Name)))
	}
}

func GoodRoot(r *zip.Reader, root *os.Root) {
	for _, f := range r.File {
		root.Create(f.Name)
	}
}

func GoodWrite(header *tar.Header, w *tar.Writer) { w.WriteHeader(header) }
`)
}
