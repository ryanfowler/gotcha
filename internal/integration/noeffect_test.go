package integration

import "testing"

// noEffect has functions whose lost operation has no other purpose. The comment tells the confidence of the finding.
const noEffect = `package demo

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"time"
)

func Create(w http.ResponseWriter, r *http.Request) { // proven
	w.WriteHeader(http.StatusCreated)
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte("{}"))
}

// Other code of the module can give a writer with a buffer.
func create(w http.ResponseWriter, r *http.Request) { // likely
	w.WriteHeader(http.StatusCreated)
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte("{}"))
}

type buffered struct {
	http.ResponseWriter
	bytes.Buffer
}

func (b *buffered) Write(p []byte) (int, error) { return b.Buffer.Write(p) }

func CreateLater(w http.ResponseWriter, r *http.Request) {
	b := &buffered{ResponseWriter: w}
	b.Header().Set("X-Id", "1")
	create(b, r)
	w.Write(b.Buffer.Bytes())
}

func Run(name string) error { // proven
	cmd := exec.Command(name)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() {
		s := bufio.NewScanner(out)
		for s.Scan() {
			log.Println(s.Text())
		}
	}()
	return cmd.Wait()
}

type tracker interface{ Finish() }

// The method can wait for the goroutine.
func RunWith(name string, t tracker) error { // likely
	cmd := exec.Command(name)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() {
		defer t.Finish()
		data, _ := io.ReadAll(out)
		log.Printf("%s", data)
	}()
	t.Finish()
	return cmd.Wait()
}

// The program does not need the output.
func RunQuiet(name string) error { // likely
	cmd := exec.Command(name)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go io.Copy(io.Discard, out)
	return cmd.Wait()
}

// The program needs only the first line.
func RunFirst(name string, first chan string) error { // likely
	cmd := exec.Command(name)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() {
		line, _ := bufio.NewReader(out).ReadString('\n')
		first <- line
	}()
	return cmd.Wait()
}

func Echo(w http.ResponseWriter, r *http.Request) { // proven
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	log.Printf("%s", data)
	var v map[string]string
	if err := json.NewDecoder(r.Body).Decode(&v); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
	}
}

// A decoder reads only one value.
func Decode(w http.ResponseWriter, r *http.Request) { // likely
	var v map[string]string
	if err := json.NewDecoder(r.Body).Decode(&v); err != nil {
		rest, _ := io.ReadAll(r.Body)
		log.Printf("%s", rest)
	}
}

func Open(names io.Reader) error { // proven
	s := bufio.NewScanner(names)
	for s.Scan() {
		f, err := os.Open(s.Text())
		if err != nil {
			return err
		}
		defer f.Close()
	}
	return s.Err()
}

func Retry(url string) error { // likely
	wait := time.Second
	for {
		resp, err := http.Get(url)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK || wait > time.Minute {
			return nil
		}
		time.Sleep(wait)
		wait = wait * 3 / 2
	}
}
`

// TestNoEffect checks the findings for an operation that surely has no effect, and those for data without a limit.
func TestNoEffect(t *testing.T) {
	t.Parallel()
	compareConfidence(t, "demo.go", noEffect, "header-after-reply,wait-before-read,drained-reader,defer-in-loop")
}
