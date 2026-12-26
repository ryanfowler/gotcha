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

func TestArchiveLinkEscape(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleArchivePath, `package p

import (
	"archive/tar"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func Bad(r *tar.Reader, dir string) error {
	for {
		header, err := r.Next()
		if err != nil {
			return err
		}
		path := filepath.Join(dir, header.Name)
		if !strings.HasPrefix(path, dir+"/") {
			return errors.New("wrong name")
		}
		switch header.Typeflag {
		case tar.TypeSymlink:
			if err := os.Symlink(header.Linkname, path); err != nil { // want "the archive selects the target of this link, and a later file of the archive can have a path through the link"
				return err
			}
		case tar.TypeReg:
			file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o644)
			if err != nil {
				return err
			}
			io.Copy(file, r)
			file.Close()
		}
	}
}

func GoodTarget(r *tar.Reader, dir string) error {
	for {
		header, err := r.Next()
		if err != nil {
			return err
		}
		path := filepath.Join(dir, header.Name)
		if !strings.HasPrefix(path, dir+"/") || !strings.HasPrefix(filepath.Join(filepath.Dir(path), header.Linkname), dir+"/") {
			return errors.New("wrong name")
		}
		if header.Typeflag == tar.TypeSymlink {
			os.Symlink(header.Linkname, path)
		} else {
			os.Create(path)
		}
	}
}

func GoodParent(r *tar.Reader, dir string) error {
	for {
		header, err := r.Next()
		if err != nil {
			return err
		}
		if !filepath.IsLocal(header.Name) {
			return errors.New("wrong name")
		}
		path := filepath.Join(dir, header.Name)
		if parent, err := filepath.EvalSymlinks(filepath.Dir(path)); err != nil || !strings.HasPrefix(parent, dir) {
			return errors.New("wrong name")
		}
		if header.Typeflag == tar.TypeSymlink {
			os.Symlink(header.Linkname, path)
		} else {
			os.Create(path)
		}
	}
}

func GoodOnlyLink(header *tar.Header, dir string) { os.Symlink(header.Linkname, filepath.Join(dir, "link")) }

func BadCleanTarget(r *tar.Reader, dir string) error {
	for {
		header, err := r.Next()
		if err != nil {
			return err
		}
		if !filepath.IsLocal(header.Name) || filepath.IsAbs(header.Linkname) {
			return errors.New("wrong name")
		}
		path := filepath.Join(dir, header.Name)
		if header.Typeflag == tar.TypeSymlink {
			os.Symlink(filepath.Clean(header.Linkname), path) // want "the archive selects the target of this link"
		} else {
			os.Create(path)
		}
	}
}
`)
}
