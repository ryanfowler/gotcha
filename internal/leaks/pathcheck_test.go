package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestWeakPathCheck(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleWeakPathCheck, `package p

import (
	"archive/tar"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
)

type server struct{ dir string }

func (s *server) removed(w http.ResponseWriter, r *http.Request) {
	name := strings.ReplaceAll(r.FormValue("name"), "../", "") // want "ReplaceAll with .\\.\\./. does not stop the path \\.\\.\\.\\.//\\.\\.\\.\\.//etc/passwd"
	http.ServeFile(w, r, filepath.Join(s.dir, name))
}

func (s *server) removedOld(w http.ResponseWriter, r *http.Request) {
	name := strings.Replace(r.URL.Query().Get("name"), "../", "", -1) // want "Replace with .\\.\\./. does not stop"
	data, err := os.ReadFile(s.dir + "/" + name)
	if err != nil {
		http.Error(w, "not found", 404)
		return
	}
	w.Write(data)
}

func clean(name string) string {
	name = strings.ReplaceAll(name, "../", "") // want "does not stop the path"
	return strings.ReplaceAll(name, "./", "")
}

func (s *server) helper(w http.ResponseWriter, r *http.Request) {
	os.Remove(fmt.Sprintf("%s/%s.json", s.dir, clean(r.FormValue("name"))))
}

func (s *server) start(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	if strings.HasPrefix(name, "..") || strings.HasPrefix(name, "/") || !strings.HasSuffix(name, ".log") { // want "HasPrefix with .\\.\\.. does not stop the path a/\\.\\./\\.\\./etc/passwd.log"
		http.Error(w, "bad name", 400)
		return
	}
	os.Open(filepath.Join(s.dir, name))
}

func (s *server) route(w http.ResponseWriter, r *http.Request) {
	name := strings.ReplaceAll(r.PathValue("name"), "../", "") // want "does not stop the path"
	os.Open(filepath.Join(s.dir, name))
}

func (s *server) servedRoute(w http.ResponseWriter, r *http.Request) {
	http.ServeFile(w, r, filepath.Join(s.dir, strings.ReplaceAll(r.PathValue("name"), "../", "")))
}

func (s *server) twoChecks(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	if strings.HasSuffix(name, ".log") {
		if strings.HasPrefix(name, "a/") {
			os.Open(filepath.Join(s.dir, name))
		}
		return
	}
	if strings.Contains(name, "..") {
		return
	}
	os.Open(filepath.Join(s.dir, name))
}

func (s *server) differentText(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	w.Header().Set("X-Title", strings.TrimRight(s.dir, ".."))
	w.Header().Set("X-Name", strings.TrimRight("name..", ".."))
	if strings.HasPrefix(name, "..") { // want "HasPrefix with .\\.\\.. does not stop the path"
		return
	}
	os.Open(filepath.Join(s.dir, name))
}

func (s *server) startOfClean(w http.ResponseWriter, r *http.Request) {
	name := filepath.Clean(r.FormValue("name"))
	if strings.HasPrefix(name, "..") || filepath.IsAbs(name) {
		return
	}
	os.Open(filepath.Join(s.dir, name))
}

func (s *server) contains(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	if strings.Contains(name, "..") {
		return
	}
	os.Open(filepath.Join(s.dir, name))
}

func (s *server) allDots(w http.ResponseWriter, r *http.Request) {
	os.Open(filepath.Join(s.dir, strings.ReplaceAll(r.FormValue("name"), "..", "")))
}

func (s *server) loop(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	for strings.Contains(name, "../") {
		name = strings.ReplaceAll(name, "../", "")
	}
	os.Open(filepath.Join(s.dir, name))
}

func (s *server) thenBase(w http.ResponseWriter, r *http.Request) {
	name := strings.ReplaceAll(r.FormValue("name"), "../", "")
	os.Open(filepath.Join(s.dir, filepath.Base(name)))
}

func (s *server) thenRoot(w http.ResponseWriter, r *http.Request) {
	name := strings.ReplaceAll(r.FormValue("name"), "../", "")
	os.Open(filepath.Join(s.dir, path.Clean("/"+name)))
}

func (s *server) thenFolder(w http.ResponseWriter, r *http.Request) {
	name := filepath.Join(s.dir, strings.ReplaceAll(r.FormValue("name"), "../", ""))
	if !strings.HasPrefix(name, s.dir+"/") {
		return
	}
	os.Open(name)
}

func (s *server) thenRel(w http.ResponseWriter, r *http.Request) {
	name := filepath.Join(s.dir, strings.ReplaceAll(r.FormValue("name"), "../", ""))
	if rel, err := filepath.Rel(s.dir, name); err != nil || strings.HasPrefix(rel, "..") {
		return
	}
	os.Open(name)
}

func (s *server) unchecked(w http.ResponseWriter, r *http.Request) {
	os.Open(filepath.Join(s.dir, r.FormValue("name")))
}

func (s *server) body(w http.ResponseWriter, r *http.Request) {
	var input struct{ Path string }
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		return
	}
	target := filepath.Join(s.dir, strings.ReplaceAll(input.Path, "../", "")) // want "does not stop the path"
	os.WriteFile(target, nil, 0o600)
}

func extract(in io.Reader, dir string) error {
	archive := tar.NewReader(in)
	for {
		header, err := archive.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		header.Name = strings.ReplaceAll(header.Name, "../", "") // want "does not stop the path .*, and an archive can have a file with this name"
		target := filepath.Join(dir, header.Name)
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

func sanitizedName(name string) string {
	if len(name) > 1 && name[1] == ':' {
		name = name[2:]
	}
	name = strings.TrimLeft(filepath.ToSlash(name), "/.")
	return strings.Replace(name, "../", "", -1) // want "does not stop the path a/\\.\\.\\.\\.//\\.\\.\\.\\.//etc/passwd"
}

func extractSanitized(in io.Reader) error {
	archive := tar.NewReader(in)
	for {
		header, err := archive.Next()
		if err != nil {
			return err
		}
		name := sanitizedName(header.Name)
		switch header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(name, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if _, err := os.Create(name); err != nil {
				return err
			}
		}
	}
}

func createWithFolder(path string, mode os.FileMode) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	return os.OpenFile(path, os.O_CREATE|os.O_RDWR, mode)
}

func extractAll(file, folder string) error {
	reader, err := os.Open(file)
	if err != nil {
		return err
	}
	if _, err := os.Stat(folder); os.IsNotExist(err) {
		if err = os.MkdirAll(folder, os.ModePerm); err != nil {
			return err
		}
	}
	archive := tar.NewReader(reader)
	for {
		header, err := archive.Next()
		switch {
		case err == io.EOF:
			return nil
		case err != nil:
			return err
		case header == nil:
			continue
		}
		header.Name = strings.ReplaceAll(header.Name, "../", "") // want "does not stop the path"
		target := filepath.Join(folder, header.Name)
		switch header.Typeflag {
		case tar.TypeDir:
			if _, err := os.Stat(target); err != nil {
				if err := os.MkdirAll(target, 0o755); err != nil {
					return err
				}
			}
		case tar.TypeReg:
			f, err := createWithFolder(target, os.FileMode(header.Mode))
			if err != nil {
				return err
			}
			if _, err := io.Copy(f, archive); err != nil {
				return err
			}
			f.Close()
		}
	}
}

func extractChecked(in io.Reader, dir string) error {
	archive := tar.NewReader(in)
	for {
		header, err := archive.Next()
		if err != nil {
			return err
		}
		if strings.HasPrefix(header.Name, "../") || strings.Contains(header.Name, "/../") {
			continue
		}
		os.MkdirAll(filepath.Join(dir, header.Name), 0o755)
	}
}
`)
}
