package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestMissingTruncate checks the files that a function writes again without os.O_TRUNC.
func TestMissingTruncate(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleMissingTruncate, `package p

import (
	"archive/tar"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

func BadConfig(path string, v any) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600) // want "if the old content is longer than the new one, its end stays in the file"
	if err != nil {
		return err
	}
	defer f.Close()
	return json.NewEncoder(f).Encode(v)
}

func GoodRead(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	old := make([]byte, 100)
	n, _ := f.Read(old)
	_, err = f.Write([]byte("x"))
	return old[:n], err
}

func BadCopy(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_RDWR|os.O_CREATE, 0o644) // want "its end stays in the file"
	if err != nil {
		return err
	}
	defer func() { _ = out.Close() }()
	_, err = io.Copy(out, in)
	return err
}

func BadPID(dir string) error {
	f, err := os.OpenFile(filepath.Join(dir, "pid"), os.O_CREATE|os.O_WRONLY, 0o644) // want "its end stays in the file"
	if err != nil {
		return err
	}
	fmt.Fprintf(f, "%d", os.Getpid())
	return f.Close()
}

func GoodTruncate(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(data)
	return err
}

func GoodAppend(path string, data []byte) {
	f, _ := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	f.Write(data)
}

func GoodNew(path string, data []byte) {
	f, _ := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	f.Write(data)
}

func GoodDoubleConvertedConstant(path string) {
	f, _ := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	f.Write([]byte(string([]byte("fixed"))))
}

func GoodLater(path string, data []byte) {
	f, _ := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	n, _ := f.Write(data)
	f.Truncate(int64(n))
}

func GoodOffset(path string, data []byte) {
	f, _ := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	f.Seek(8, io.SeekStart)
	f.Write(data)
}

func GoodLock(path string) {
	f, _ := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
	f.WriteString("locked")
}

func GoodChecked(path string, data []byte) {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		f, _ := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
		f.Write(data)
	}
}

func GoodRemoved(path string, data []byte) {
	os.Remove(path)
	f, _ := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	f.Write(data)
}

func GoodDevice(data []byte) {
	f, _ := os.OpenFile("/dev/console", os.O_CREATE|os.O_WRONLY, 0o600)
	f.Write(data)
}

func GoodTime(dir string, data []byte) {
	f, _ := os.OpenFile(filepath.Join(dir, fmt.Sprintf("%d.log", time.Now().UnixNano())), os.O_CREATE|os.O_WRONLY, 0o600)
	f.Write(data)
}

func uploadName(name string) string {
	dir := "uploads/" + time.Now().Format("2006")
	return dir + strconv.Itoa(rand.Intn(99999)) + name
}

func GoodUpload(name string, data []byte) {
	f, _ := os.OpenFile(uploadName(name), os.O_CREATE|os.O_WRONLY, 0o600)
	f.Write(data)
}

func dayName(name string) string { return time.Now().Format("2006-01-02") + name }

func BadDay(name string, data []byte) {
	f, _ := os.OpenFile(dayName(name), os.O_CREATE|os.O_WRONLY, 0o600) // want "its end stays in the file"
	f.Write(data)
}

func loggedName(name string) string {
	fmt.Println("at", time.Now().UnixNano())
	return "data/" + name
}

func BadLoggedTime(name string, data []byte) {
	f, _ := os.OpenFile(loggedName(name), os.O_CREATE|os.O_WRONLY, 0o600) // want "its end stays in the file"
	f.Write(data)
}

func GoodConstant(path string) {
	f, _ := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	f.WriteString("1")
}

func genString(n int) string { return "" }

func GoodGenerated(data []byte) {
	f, _ := os.OpenFile("./files/"+genString(8)+".txt", os.O_CREATE|os.O_WRONLY, 0o600)
	f.Write(data)
}

func GoodStored(path *string, data []byte) {
	if *path == "" {
		*path = "temp/" + fmt.Sprintf("%v", time.Now().UnixNano()) + ".go"
	}
	f, _ := os.OpenFile(*path, os.O_CREATE|os.O_WRONLY, 0o600)
	f.Write(data)
}

func configName(dir string) string { return dir + "/config" }

func BadHelper(dir string, data []byte) {
	f, _ := os.OpenFile(configName(dir), os.O_CREATE|os.O_WRONLY, 0o600) // want "its end stays in the file"
	f.Write(data)
}

type debug struct{ out, dir string }

func (d *debug) prepare() error {
	_, err := os.Stat(d.out)
	switch {
	case os.IsNotExist(err):
		return os.MkdirAll(d.out, 0o700)
	case err != nil:
		return err
	default:
		return fmt.Errorf("%s exists", d.out)
	}
}

func (d *debug) ensure() error {
	if _, err := os.Stat(d.dir); err != nil {
		return os.MkdirAll(d.dir, 0o700)
	}
	return nil
}

func (d *debug) GoodChecked(data []byte) {
	f, _ := os.OpenFile(filepath.Join(d.out, "a.log"), os.O_CREATE|os.O_WRONLY, 0o600)
	f.Write(data)
}

func (d *debug) BadEnsured(data []byte) {
	f, _ := os.OpenFile(filepath.Join(d.dir, "a.log"), os.O_CREATE|os.O_WRONLY, 0o600) // want "its end stays in the file"
	f.Write(data)
}

type machine struct{ dir, home string }

func (m *machine) start() error { return os.Mkdir(m.dir, 0o700) }

func (m *machine) startHome() error {
	if err := os.Mkdir(m.home, 0o700); err != nil && !os.IsExist(err) {
		return err
	}
	return nil
}

func (m *machine) GoodNewFolder(data []byte) {
	f, _ := os.OpenFile(filepath.Join(m.dir, "console.txt"), os.O_CREATE|os.O_WRONLY, 0o600)
	f.Write(data)
}

func (m *machine) BadFolder(data []byte) {
	f, _ := os.OpenFile(filepath.Join(m.home, "console.txt"), os.O_CREATE|os.O_WRONLY, 0o600) // want "its end stays in the file"
	f.Write(data)
}

func write(path string, data []byte) {
	f, _ := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	f.Write(data)
}

func GoodCaller(data []byte) error {
	dir, err := os.MkdirTemp("", "a")
	if err != nil {
		return err
	}
	write(filepath.Join(dir, "a"), data)
	return nil
}

// Code usually extracts an archive to a new folder.
func GoodExtract(r *tar.Reader, dir string) error {
	for {
		h, err := r.Next()
		if err != nil {
			return err
		}
		f, err := os.OpenFile(filepath.Join(dir, h.Name), os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		io.Copy(f, r)
		f.Close()
	}
}

// The caller writes the file.
func GoodReturn(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	f.WriteString("header")
	return f, nil
}
`)
}
