package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestRequestInPath(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleRequestInPath, `package p

import (
	"fmt"
	"io/ioutil"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

func Bad(w http.ResponseWriter, r *http.Request, dir string) {
	os.Open(filepath.Join(dir, r.FormValue("name"))) // want "the path contains the text that FormValue gives"
	id := r.URL.Query().Get("id")
	if id == "" {
		return
	}
	path := "reports/" + id + ".json"
	log.Println("open", path)
	if _, err := os.Stat(path); err != nil {
		return
	}
	os.ReadFile(path)                                                        // want "the path contains the text that Get gives"
	os.Remove(path)
	os.Remove(dir + "/" + r.FormValue("old"))                                // want "the path contains the text that FormValue gives"
	http.ServeFile(w, r, fmt.Sprintf("%s/%s.pdf", dir, r.FormValue("file"))) // want "the path contains the text that FormValue gives"
	full := filepath.Join(dir, fmt.Sprintf("report_%s.csv", r.FormValue("report")))
	ioutil.WriteFile(full, nil, 0o600) // want "the path contains the text that FormValue gives"
	os.Open(filepath.Join("/", dir, r.FormValue("third"))) // want "the path contains the text that FormValue gives"
	os.MkdirAll(filepath.Join(dir, "/"+r.FormValue("folder")), 0o700) // want "the path contains the text that FormValue gives"
	os.ReadFile(fmt.Sprintf("reports/%s.json", r.FormValue("reportID"))) // want "the path contains the text that FormValue gives"
	os.Open(fmt.Sprintf("/var/data/%s/%s", r.FormValue("tenant"), r.FormValue("item"))) // want "the path contains the text that FormValue gives"
}

var word = regexp.MustCompile("^[a-z]+$")

func safe(dir, name string) string { return name }

func Good(w http.ResponseWriter, r *http.Request, dir string) {
	os.Open(r.FormValue("path")) // a file manager
	os.Open("/" + r.FormValue("root"))
	os.Open(filepath.Join(filepath.Dir(r.FormValue("project")), r.FormValue("script"))) // the client selects the folder
	os.Open(filepath.Dir(r.FormValue("project")) + "/" + r.FormValue("script"))
	os.Open(fmt.Sprintf("%s/%s", filepath.Dir(r.FormValue("project")), r.FormValue("script")))
	os.Open(fmt.Sprintf("%s/%s", "", r.FormValue("empty")))
	os.Open(fmt.Sprintf("%[2]s/%[1]s", dir, r.FormValue("order")))
	os.Open(fmt.Sprintf("%*s/%s", 10, r.FormValue("width"), "file.txt"))
	os.Open(filepath.Join(dir, filepath.Base(r.FormValue("base"))))
	os.Open(filepath.Join(dir, filepath.Join("/", r.FormValue("cleaned"))))
	os.Open(filepath.Join(dir, filepath.Clean("/"+r.FormValue("clean"))))
	name := r.FormValue("name")
	if strings.Contains(name, "..") {
		return
	}
	os.Open(filepath.Join(dir, name))
	id := r.FormValue("id")
	if !word.MatchString(id) {
		return
	}
	os.Open(dir + "/" + id)
	path := filepath.Join(dir, r.FormValue("checked"))
	if !strings.HasPrefix(path, dir) {
		return
	}
	os.Open(path)
	other := fmt.Sprintf("%s/%s", dir, r.FormValue("other"))
	if relative, err := filepath.Rel(dir, other); err != nil || strings.HasPrefix(relative, "..") {
		return
	}
	os.Open(other)
	kind := r.FormValue("kind")
	switch kind {
	case "a", "b":
		os.Open(filepath.Join(dir, kind))
	}
	os.Open(safe(dir, r.FormValue("safe")))
	os.Open(fmt.Sprintf("%s/%s", r.FormValue("first"), dir))
	os.Open(fmt.Sprintf("/%s/%s", r.FormValue("top"), r.FormValue("sub")))
}
`)
}

func TestRequestInPathOfRoute(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleRequestInPath, `package p

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

type server struct{ dir string }

func (s *server) one(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if name == "" {
		http.Error(w, "no name", 400)
		return
	}
	file, err := os.Open(filepath.Join(s.dir, name)) // want "the path contains the text that PathValue gives"
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer file.Close()
	io.Copy(w, file)
}

func (s *server) trimmed(w http.ResponseWriter, r *http.Request) {
	data, _ := os.ReadFile(filepath.Join(s.dir, strings.TrimPrefix(r.PathValue("path"), "/"))) // want "the path contains the text that PathValue gives"
	w.Write(data)
}

func (s *server) load(name string) ([]byte, error) { return os.ReadFile(filepath.Join(s.dir, name)) }

func (s *server) helper(w http.ResponseWriter, r *http.Request) {
	data, _ := s.load(r.PathValue("name")) // want "load puts the text that PathValue gives into the path at"
	w.Write(data)
}

// http.ServeFile refuses a request with two dots in the path.
func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	http.ServeFile(w, r, filepath.Join(s.dir, r.PathValue("name")))
}

func (s *server) send(w http.ResponseWriter, r *http.Request, name string) {
	http.ServeFile(w, r, filepath.Join(s.dir, name))
}

func (s *server) serveHelper(w http.ResponseWriter, r *http.Request) {
	s.send(w, r, r.PathValue("name"))
}

func (s *server) sendParameter(w http.ResponseWriter, r *http.Request) {
	s.send(w, r, r.FormValue("name")) // want "send puts the text that FormValue gives into the path at"
}

func (s *server) checked(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !filepath.IsLocal(name) {
		return
	}
	os.Remove(filepath.Join(s.dir, name))
}
`)
}

func TestRequestInPathOfWildcard(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleRequestInPath, map[string]string{
		"github.com/gin-gonic/gin/gin.go": `package gin

type Context struct{}

func (c *Context) Param(key string) string { return key }
func (c *Context) File(path string)        {}
func (c *Context) Abort()                  {}
`,
		"github.com/go-chi/chi/v5/chi.go": `package chi

import "net/http"

func URLParam(r *http.Request, key string) string { return key }
`,
		"p/p.go": `package p

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/gin-gonic/gin"
)

func rest(c *gin.Context, dir string) {
	name := strings.TrimPrefix(c.Param("path"), "/")
	if name == "" {
		c.Abort()
		return
	}
	os.ReadFile(filepath.Join(dir, name)) // want "the path contains the text that Param gives"
}

func one(c *gin.Context, dir string) { os.ReadFile(filepath.Join(dir, c.Param("id"))) }

func served(c *gin.Context, dir string) {
	c.File(filepath.Join(dir, strings.TrimPrefix(c.Param("path"), "/")))
}
`,
		"q/q.go": `package q

import (
	"net/http"
	"os"
	"path/filepath"

	"github.com/go-chi/chi/v5"
)

func rest(w http.ResponseWriter, r *http.Request) {
	os.ReadFile(filepath.Join("files", chi.URLParam(r, "*"))) // want "the path contains the text that URLParam gives"
	os.ReadFile(filepath.Join("files", chi.URLParam(r, "name")))
	os.ReadFile(filepath.Join("files", r.PathValue("name")))
}
`,
	}, "p", "q")
}
