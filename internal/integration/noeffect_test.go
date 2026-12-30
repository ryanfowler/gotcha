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
	"os/exec"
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

// The next functions are correct, or no run gets to the defect.

type Options struct{ Mode int }

func NotFound(w http.ResponseWriter, r *http.Request) { // likely
	http.Error(w, "no such page", http.StatusNotFound)
	w.WriteHeader(http.StatusNotFound)
}

// A name can start with Trailer:, and net/http then sends the header after the body.
func SendAll(w http.ResponseWriter, values map[string]string) { // likely
	w.Write([]byte("body"))
	for name, value := range values {
		w.Header().Set(name, value)
	}
}

func setType(w http.ResponseWriter) { w.Header().Set("Content-Type", "application/json") }

func SetTwice(w http.ResponseWriter, r *http.Request) { // likely
	setType(w)
	w.WriteHeader(http.StatusCreated)
	w.Header().Set("Content-Type", "application/json")
}

func CreateInMode(w http.ResponseWriter, o *Options) { // likely
	if o.Mode == 1 {
		if o.Mode == 2 {
			w.WriteHeader(http.StatusCreated)
			w.Header().Set("Content-Type", "application/json")
		}
	}
}

func Forward(w http.ResponseWriter, r *http.Request) { // likely
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	req, err := http.NewRequest(r.Method, "http://localhost", r.Body)
	if err != nil {
		return
	}
	req.Body = io.NopCloser(bytes.NewReader(data))
	http.DefaultClient.Do(req)
}

func ReadTwice(w http.ResponseWriter, r *http.Request) { // likely
	restore := func(data []byte) { r.Body = io.NopCloser(bytes.NewReader(data)) }
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	restore(data)
	again, _ := io.ReadAll(r.Body)
	w.Write(again)
}

func IsEmpty(w http.ResponseWriter, r *http.Request) bool { // likely
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return false
	}
	log.Printf("%s", data)
	rest, _ := io.ReadAll(r.Body)
	return len(rest) == 0
}

// The caller asks only if there is more data.
func IsEmptyText(w http.ResponseWriter, r *http.Request) (bool, error) { // likely
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return false, err
	}
	log.Printf("%s", data)
	rest, err := io.ReadAll(r.Body)
	return string(rest) == "", err
}

func IsSame(w http.ResponseWriter, r *http.Request) bool { // likely
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return false
	}
	log.Printf("%s", data)
	rest, _ := io.ReadAll(r.Body)
	return bytes.Equal(rest, nil) || len(string(rest)) == 0
}

func OutputOrError(name string, failed bool) ([]byte, error) { // likely
	cmd := exec.Command(name)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	var data []byte
	done := make(chan struct{})
	go func() {
		defer close(done)
		data, _ = io.ReadAll(out)
	}()
	if failed {
		return nil, cmd.Wait() // the data is not necessary here
	}
	<-done
	return data, nil
}

func BufferOrError(name string, failed bool) (string, error) { // likely
	cmd := exec.Command(name)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err := cmd.Start(); err != nil {
		return "", err
	}
	var data bytes.Buffer
	done := make(chan struct{})
	go func() {
		defer close(done)
		io.Copy(&data, out)
	}()
	if failed {
		return "", cmd.Wait() // the data is not necessary here
	}
	<-done
	return data.String(), nil
}

func LinesOrError(name string, failed bool) ([]string, error) { // likely
	cmd := exec.Command(name)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	var data []string
	done := make(chan struct{})
	go func() {
		defer close(done)
		for s := bufio.NewScanner(out); s.Scan(); {
			data = append(data, s.Text())
		}
	}()
	if failed {
		return nil, cmd.Wait() // the data is not necessary here
	}
	<-done
	return data, nil
}

func Output(name string, failed bool) ([]byte, error) { // proven
	cmd := exec.Command(name)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	var data []byte
	done := make(chan struct{})
	go func() {
		defer close(done)
		data, _ = io.ReadAll(out)
	}()
	err = cmd.Wait()
	<-done
	return data, err
}

func OutputText(name string, failed bool) (string, error) { // proven
	cmd := exec.Command(name)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err := cmd.Start(); err != nil {
		return "", err
	}
	var data bytes.Buffer
	done := make(chan struct{})
	go func() {
		defer close(done)
		io.Copy(&data, out)
	}()
	err = cmd.Wait()
	<-done
	return data.String(), err
}

func ReadInMode(w http.ResponseWriter, r *http.Request, o *Options) { // likely
	if o.Mode == 1 {
		if o.Mode == 2 {
			data, err := io.ReadAll(r.Body)
			if err != nil {
				return
			}
			again, _ := io.ReadAll(r.Body)
			w.Write(append(data, again...))
		}
	}
}

func RunIfStarted(name string) error { // likely
	cmd := exec.Command(name)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	go func() {
		data, _ := io.ReadAll(out)
		log.Printf("%s", data)
	}()
	if err := cmd.Start(); err != nil {
		cmd.Wait()
		return err
	}
	return nil
}

func RunInMode(name string, o *Options) error { // likely
	if o.Mode == 1 {
		if o.Mode == 2 {
			cmd := exec.Command(name)
			out, err := cmd.StdoutPipe()
			if err != nil {
				return err
			}
			if err := cmd.Start(); err != nil {
				return err
			}
			go func() {
				data, _ := io.ReadAll(out)
				log.Printf("%s", data)
			}()
			return cmd.Wait()
		}
	}
	return nil
}

// The next functions start a loop directly after two conditions that exclude each other. Only other code can change the field between them. The
// parameter does not change, so no run gets to the loop.

func DrainInMode(w http.ResponseWriter, r *http.Request, o *Options) { // likely
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	log.Printf("%s", data)
	if o.Mode == 1 {
		if o.Mode == 2 {
			for {
				again, _ := io.ReadAll(r.Body)
				w.Write(again)
				if r.Context().Err() != nil {
					return
				}
			}
		}
	}
}

func DrainIfMode(w http.ResponseWriter, r *http.Request, mode int) {
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	log.Printf("%s", data)
	if mode == 1 {
		if mode == 2 {
			for {
				again, _ := io.ReadAll(r.Body)
				w.Write(again)
				if r.Context().Err() != nil {
					return
				}
			}
		}
	}
}

func ReplyInMode(w http.ResponseWriter, r *http.Request, o *Options) { // likely
	if o.Mode == 1 {
		if o.Mode == 2 {
			for {
				if r.Context().Err() != nil {
					w.WriteHeader(http.StatusCreated)
					w.Header().Set("Content-Type", "application/json")
					return
				}
			}
		}
	}
}

func ReplyIfMode(w http.ResponseWriter, r *http.Request, mode int) {
	if mode == 1 {
		if mode == 2 {
			for {
				if r.Context().Err() != nil {
					w.WriteHeader(http.StatusCreated)
					w.Header().Set("Content-Type", "application/json")
					return
				}
			}
		}
	}
}

func RepeatInMode(name string, o *Options) { // likely
	if o.Mode == 1 {
		if o.Mode == 2 {
			for {
				cmd := exec.Command(name)
				out, err := cmd.StdoutPipe()
				if err != nil {
					return
				}
				if err := cmd.Start(); err != nil {
					return
				}
				go func() {
					data, _ := io.ReadAll(out)
					log.Printf("%s", data)
				}()
				cmd.Wait()
			}
		}
	}
}

func RepeatIfMode(name string, mode int) {
	if mode == 1 {
		if mode == 2 {
			for {
				cmd := exec.Command(name)
				out, err := cmd.StdoutPipe()
				if err != nil {
					return
				}
				if err := cmd.Start(); err != nil {
					return
				}
				go func() {
					data, _ := io.ReadAll(out)
					log.Printf("%s", data)
				}()
				cmd.Wait()
			}
		}
	}
}
`

// TestNoEffect checks the findings for an operation that surely has no effect.
func TestNoEffect(t *testing.T) {
	t.Parallel()
	compareConfidence(t, "demo.go", noEffect, "header-after-reply,wait-before-read,drained-reader")
}
