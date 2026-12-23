package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestMissingTruncate checks the files that a function writes again without os.O_TRUNC.
func TestMissingTruncate(t *testing.T) {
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

type machine struct{ dir, home string }

func (m *machine) start() error { return os.Mkdir(m.dir, 0o700) }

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
