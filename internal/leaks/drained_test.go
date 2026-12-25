package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestDrainedReader(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleDrainedReader, `package p

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"
)

type item struct{ Name string }

func BadDecode(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	log.Println(string(data))
	var v item
	err = json.NewDecoder(r.Body).Decode(&v) // want "the code already read the body at p.go:15, so this call gets no data; keep the data of the first read"
	log.Println(v, err)
}

func GoodRestore(w http.ResponseWriter, r *http.Request) {
	data, _ := io.ReadAll(r.Body)
	log.Println(string(data))
	r.Body = io.NopCloser(bytes.NewReader(data))
	var v item
	json.NewDecoder(r.Body).Decode(&v)
}

func restore(r *http.Request, data []byte) { r.Body = io.NopCloser(bytes.NewReader(data)) }

func GoodHelper(w http.ResponseWriter, r *http.Request) {
	data, _ := io.ReadAll(r.Body)
	restore(r, data)
	var v item
	json.NewDecoder(r.Body).Decode(&v)
}

func BadStatus(url string) (v item, err error) {
	resp, err := http.Get(url)
	if err != nil {
		return v, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		data, _ := io.ReadAll(resp.Body)
		log.Println(string(data))
	}
	return v, json.NewDecoder(resp.Body).Decode(&v) // want "already read the body"
}

func GoodStatus(url string) (v item, err error) {
	resp, err := http.Get(url)
	if err != nil {
		return v, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		data, _ := io.ReadAll(resp.Body)
		log.Println(string(data))
		return v, nil
	}
	return v, json.NewDecoder(resp.Body).Decode(&v)
}

func GoodDrain(url string) (v item) {
	resp, err := http.Get(url)
	if err != nil {
		return v
	}
	defer resp.Body.Close()
	json.NewDecoder(resp.Body).Decode(&v)
	io.Copy(io.Discard, resp.Body)
	io.ReadAll(resp.Body)
	return v
}

func GoodDecoder(r *http.Request) {
	var v item
	d := json.NewDecoder(r.Body)
	d.Decode(&v)
	d.Decode(&v)
}

func GoodLoopDecoder(r *http.Request) {
	d := json.NewDecoder(r.Body)
	for {
		var v item
		if err := d.Decode(&v); err != nil {
			return
		}
		log.Println(v)
	}
}

func BadLoopDecoder(r *http.Request) {
	for {
		var v item
		if err := json.NewDecoder(r.Body).Decode(&v); err != nil { // want "the previous iteration of the loop already read the body"
			return
		}
		log.Println(v)
	}
}

func GoodLoopNewRespDecoder(urls []string) {
	for _, url := range urls {
		resp, err := http.Get(url)
		if err != nil {
			continue
		}
		var v item
		json.NewDecoder(resp.Body).Decode(&v)
		resp.Body.Close()
	}
}

func GoodLoopRestoreDecoder(r *http.Request, data []byte) {
	for range 3 {
		r.Body = io.NopCloser(bytes.NewReader(data))
		var v item
		json.NewDecoder(r.Body).Decode(&v)
	}
}

func GoodLoop(urls []string) {
	for _, url := range urls {
		resp, err := http.Get(url)
		if err != nil {
			continue
		}
		data, _ := io.ReadAll(resp.Body)
		log.Println(string(data))
		resp.Body.Close()
	}
}

func BadRetry(url string, data []byte) {
	body := bytes.NewReader(data)
	for range 3 {
		resp, err := http.Post(url, "text/plain", body) // want "the previous iteration of the loop already read the reader, so this call gets no data; make a new reader for each use"
		if err == nil {
			resp.Body.Close()
			return
		}
	}
}

func BadRequests(url string, data []byte) error {
	var body io.Reader
	if data != nil {
		body = bytes.NewBuffer(data)
	}
	for range 3 {
		req, err := http.NewRequest("POST", url, body) // want "previous iteration"
		if err != nil {
			return err
		}
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			return resp.Body.Close()
		}
	}
	return nil
}

func GoodRetry(url string, data []byte) {
	for range 3 {
		body := bytes.NewReader(data)
		http.Post(url, "text/plain", body)
	}
}

func GoodSeek(url string, data []byte) {
	body := bytes.NewReader(data)
	for range 3 {
		http.Post(url, "text/plain", body)
		body.Seek(0, io.SeekStart)
	}
}

func GoodBuffer(url string, items []item) {
	var body bytes.Buffer
	for _, v := range items {
		json.NewEncoder(&body).Encode(v)
		http.Post(url, "text/plain", &body)
	}
}

func GoodBranches(url, text string, first bool) {
	body := strings.NewReader(text)
	if first {
		http.Post(url, "text/plain", body)
	} else {
		http.Post(url, "text/html", body)
	}
}

// GoodRestored stores a new body if the first read is complete.
func GoodRestored(resp *http.Response, debug bool) ([]byte, error) {
	if debug {
		data, err := io.ReadAll(resp.Body)
		if err == nil {
			println(string(data))
			resp.Body = io.NopCloser(bytes.NewReader(data))
		}
	}
	return io.ReadAll(resp.Body)
}

// GoodNoRequest makes the request again only if it did not make one.
func GoodNoRequest(url, text string) *http.Request {
	body := strings.NewReader(text)
	for range 3 {
		if req, err := http.NewRequest("POST", url, body); err == nil {
			return req
		}
	}
	return nil
}

// GoodSelfWrappedReader must not overflow the stack when a captured reader is wrapped onto itself.
func GoodSelfWrappedReader(w http.ResponseWriter) {
	var r io.ReadCloser
	defer func() {
		if r != nil {
			r.Close()
		}
	}()
	r = http.MaxBytesReader(w, r, 1024)
	_, _ = io.ReadAll(r)
}
`)
}

// TestDrainedReaderOfGin checks the methods of a gin.Context that read the body.
func TestDrainedReaderOfGin(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/gin-gonic/gin/gin.go": `package gin

import "net/http"

type Context struct{ Request *http.Request }

func (c *Context) ShouldBindJSON(v any) error  { return nil }
func (c *Context) GetRawData() ([]byte, error) { return nil, nil }
`,
		"p/p.go": `package p

import (
	"bytes"
	"io"
	"log"

	"github.com/gin-gonic/gin"
)

type item struct{ Name string }

func Bad(c *gin.Context) {
	var v item
	if err := c.ShouldBindJSON(&v); err != nil {
		body, _ := c.GetRawData() // want "the code already read the body"
		log.Print(string(body))
	}
}

func GoodRestored(c *gin.Context) {
	data, _ := c.GetRawData()
	log.Print(string(data))
	c.Request.Body = io.NopCloser(bytes.NewReader(data))
	var v item
	c.ShouldBindJSON(&v)
}

func GoodUnused(c *gin.Context) {
	var v item
	c.ShouldBindJSON(&v)
	body, err := c.GetRawData()
	if err != nil {
		body = nil
	}
	_ = body
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleDrainedReader: true}}), "p")
}
