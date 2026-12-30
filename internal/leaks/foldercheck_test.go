package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestWeakFolderCheck(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleWeakPathCheck, `package p

import (
	"archive/tar"
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

var errOutside = errors.New("outside of the folder")

func Unpack(in io.Reader, dir string) error {
	archive := tar.NewReader(in)
	for {
		header, err := archive.Next()
		if err != nil {
			return err
		}
		target := filepath.Clean(filepath.Join(dir, header.Name))
		folder := filepath.Clean(dir)
		if !strings.HasPrefix(target, folder) { // want "accepts a different folder whose name starts with the same text: if the folder is /files/of/program, the path \\.\\./program-evil/file passes"
			return errOutside
		}
		if header.Typeflag == tar.TypeDir {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		file, err := os.Create(target)
		if err != nil {
			return err
		}
		io.Copy(file, archive)
		file.Close()
	}
}

func UnpackAbs(file, dir string) error {
	folder, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	archive, err := zip.OpenReader(file)
	if err != nil {
		return err
	}
	defer archive.Close()
	for _, f := range archive.File {
		target := filepath.Join(dir, f.Name)
		abs, err := filepath.Abs(target)
		if err != nil {
			return err
		}
		if !strings.HasPrefix(abs, folder) { // want "accepts a different folder"
			return fmt.Errorf("%s: %w", f.Name, errOutside)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
	}
	return nil
}

func UnpackWithSlash(file, dir string) error {
	folder := filepath.Clean(dir) + string(os.PathSeparator)
	archive, err := zip.OpenReader(file)
	if err != nil {
		return err
	}
	defer archive.Close()
	for _, f := range archive.File {
		target := filepath.Join(dir, f.Name)
		if !strings.HasPrefix(target, folder) {
			return errOutside
		}
		if err := os.MkdirAll(target, 0o755); err != nil {
			return err
		}
	}
	return nil
}

func UnpackLocal(file, dir string) error {
	archive, err := zip.OpenReader(file)
	if err != nil {
		return err
	}
	defer archive.Close()
	for _, f := range archive.File {
		if strings.Contains(f.Name, "..") {
			return errOutside
		}
		target := filepath.Join(dir, f.Name)
		if !strings.HasPrefix(target, dir) {
			return errOutside
		}
		if err := os.MkdirAll(target, 0o755); err != nil {
			return err
		}
	}
	return nil
}

type server struct{ dir string }

func (s *server) get(w http.ResponseWriter, r *http.Request) {
	target := filepath.Join(s.dir, r.FormValue("name"))
	if !strings.HasPrefix(target, s.dir) { // want "accepts a different folder"
		http.Error(w, "bad name", 400)
		return
	}
	http.ServeFile(w, r, target)
}

func (s *server) getExact(w http.ResponseWriter, r *http.Request) {
	target := filepath.Join(s.dir, r.FormValue("name"))
	if target != s.dir && !strings.HasPrefix(target, s.dir+"/") {
		http.Error(w, "bad name", 400)
		return
	}
	http.ServeFile(w, r, target)
}

func getConstant(w http.ResponseWriter, r *http.Request) {
	target := filepath.Join("uploads", r.FormValue("name"))
	if !strings.HasPrefix(target, "uploads") { // want "if the folder is uploads, the path \\.\\./uploads-evil/file passes"
		http.Error(w, "bad name", 400)
		return
	}
	http.ServeFile(w, r, target)
}

func getConstantFolder(w http.ResponseWriter, r *http.Request) {
	target := filepath.Join("uploads", r.FormValue("name"))
	if !strings.HasPrefix(target, "uploads/") {
		http.Error(w, "bad name", 400)
		return
	}
	http.ServeFile(w, r, target)
}

func safeJoin(dir, name string) (string, error) {
	target := filepath.Join(dir, name)
	if !strings.HasPrefix(target, dir) { // want "accepts a different folder"
		return "", errOutside
	}
	return target, nil
}

func (s *server) helper(w http.ResponseWriter, r *http.Request) {
	target, err := safeJoin(s.dir, r.FormValue("name"))
	if err != nil {
		http.Error(w, "bad name", 400)
		return
	}
	os.Remove(target)
}

func (s *server) otherFolder(w http.ResponseWriter, r *http.Request) {
	target := filepath.Join(s.dir, r.FormValue("name"))
	if strings.HasPrefix(target, os.TempDir()) {
		http.Error(w, "bad name", 400)
		return
	}
	http.ServeFile(w, r, target)
}

func (s *server) base(w http.ResponseWriter, r *http.Request) {
	target := filepath.Join(s.dir, filepath.Base(r.FormValue("name")))
	if !strings.HasPrefix(target, s.dir) {
		http.Error(w, "bad name", 400)
		return
	}
	http.ServeFile(w, r, target)
}

func (s *server) relative(w http.ResponseWriter, r *http.Request) {
	target := filepath.Join(s.dir, r.FormValue("name"))
	if rel, err := filepath.Rel(s.dir, target); err != nil || strings.HasPrefix(rel, "..") || !strings.HasPrefix(target, s.dir) {
		http.Error(w, "bad name", 400)
		return
	}
	http.ServeFile(w, r, target)
}
`)
}
