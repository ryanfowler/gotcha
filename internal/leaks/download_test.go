package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestUncheckedDownload(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleUncheckedDownload, `package p

import (
	"bufio"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
)

func plain(url, path string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	defer file.Close()
	_, err = io.Copy(file, resp.Body) // want "the code saves the body of the response in a file, but does not examine its status"
	return err
}

func wrapped(client *http.Client, req *http.Request, file2 io.Writer) error {
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { resp.Body.Close() }()
	file, err := os.OpenFile("data", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	defer file.Close()
	fmt.Println(resp.ContentLength, resp.Header.Get("Content-Length"))
	_, err = io.Copy(io.MultiWriter(bufio.NewWriter(file), file2), io.TeeReader(resp.Body, file2)) // want "the code saves the body"
	return err
}

func whole(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	return os.WriteFile("data", data, 0o644) // want "the code saves the body"
}

func examined(url string, file *os.File) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New(resp.Status)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	return os.WriteFile("data", data, 0o644)
}

func helper(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if err := check(resp); err != nil {
		return err
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	return os.WriteFile("data", data, 0o644)
}

func check(resp *http.Response) error {
	if resp.StatusCode >= 400 {
		return errors.New(resp.Status)
	}
	return nil
}

func fetch(url, path string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	defer file.Close()
	_, err = io.Copy(file, resp.Body)
	return err
}

func compared(url string, want [32]byte) error {
	if err := fetch(url, "data"); err != nil {
		return err
	}
	data, err := os.ReadFile("data")
	if err != nil {
		return err
	}
	if sha256.Sum256(data) != want {
		return errors.New("wrong data")
	}
	return nil
}

func unpacked(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if err := os.WriteFile("data.tar.gz", data, 0o600); err != nil {
		return err
	}
	return exec.Command("tar", "xzf", "data.tar.gz").Run()
}

func printed(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, err = io.Copy(os.Stdout, resp.Body)
	return err
}

func upload(w http.ResponseWriter, r *http.Request) {
	file, err := os.Create("data")
	if err != nil {
		return
	}
	defer file.Close()
	io.Copy(file, r.Body)
}

func withRequestHeader(url string) error {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	file, err := os.Create("data")
	if err != nil {
		return err
	}
	defer file.Close()
	_, err = file.ReadFrom(resp.Body) // want "does not examine its status"
	return err
}

func writtenData(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	file, err := os.Create("data")
	if err != nil {
		return err
	}
	defer file.Close()
	_, err = file.Write(data) // want "does not examine its status"
	return err
}
`)
}
