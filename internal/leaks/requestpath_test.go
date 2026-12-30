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
	os.ReadFile(path) // the call below does more harm
	os.Remove(path)                                                          // want "the path contains the text that Get gives"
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

// TestTextWaysToPath has the ways of a text of a request into a path: results, fields, functions that make a path, and a path that a
// function opens.
func TestTextWaysToPath(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleRequestInPath, map[string]string{
		"github.com/gin-gonic/gin/gin.go": `package gin

import "mime/multipart"

type Context struct{}

func (c *Context) Param(key string) string                                    { return key }
func (c *Context) ShouldBindJSON(obj any) error                               { return nil }
func (c *Context) SaveUploadedFile(file *multipart.FileHeader, dst string) error { return nil }
`,
		"store/store.go": `package store

import (
	"os"
	"path/filepath"
)

type Files struct{ Dir string }

func (f *Files) Path(name string) string            { return filepath.Join(f.Dir, name) }
func (f *Files) Read(name string) ([]byte, error)   { return os.ReadFile(f.Path(name)) }
func (f *Files) Report(id string) ([]byte, error)   { return os.ReadFile(f.Dir + "/report-" + id) }
func Read(path string) ([]byte, error)              { return os.ReadFile(path) }
func In(dir, name string) ([]byte, error)           { return os.ReadFile(filepath.Join(dir, name)) }
func InName(dir, name string) ([]byte, error)       { return In(dir, name) }
func InHeader(dir, name string) ([]byte, error)     { return In(dir, name) }
func Place(dir, name string) string                 { return dir + "/" + name }
`,
		"p/p.go": `package p

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
	"store"
)

const root = "/srv/files"

var files = &store.Files{Dir: root}

type body struct {
	Name, Dir string
	Tags      []string
}

func BadMethod(w http.ResponseWriter, r *http.Request)  { files.Read(r.FormValue("n")) }                       // want "Read puts the text that FormValue gives into the path at store.go:11"
func BadPath(w http.ResponseWriter, r *http.Request)    { os.ReadFile(files.Path(r.FormValue("n"))) }           // want "the path contains the text that FormValue gives"
func BadOpened(w http.ResponseWriter, r *http.Request)  { store.Read(filepath.Join(root, r.FormValue("n"))) }   // want "Read puts the text that FormValue gives into the path at store.go:13"
func BadPlace(w http.ResponseWriter, r *http.Request)   { os.ReadFile(store.Place(root, r.FormValue("n"))) }     // want "the path contains the text that FormValue gives"
func BadIn(w http.ResponseWriter, r *http.Request)      { store.In(root, r.FormValue("n")+".json") }            // want "In puts the text that FormValue gives into the path"
func BadInName(w http.ResponseWriter, r *http.Request)  { store.InName(root, "report-"+r.FormValue("n")) }      // want "InName puts the text that FormValue gives into the path"
func BadHeader(w http.ResponseWriter, r *http.Request)  { store.InHeader(root, r.Header.Get("X-Name")) }        // want "InHeader puts the text that Get gives into the path"
func BadName(w http.ResponseWriter, r *http.Request) {
	os.Open(filepath.Join(root, "img-"+r.FormValue("id")+".png")) // want "the path contains the text that FormValue gives"
}
func BadClean(w http.ResponseWriter, r *http.Request) {
	os.Open(filepath.Clean(root + "/img-" + r.FormValue("id"))) // want "the path contains the text that FormValue gives"
}
func BadJSON(w http.ResponseWriter, r *http.Request) {
	var b body
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	dir := filepath.Join(root, "notes")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	path := filepath.Join(dir, b.Name+".md")
	if _, err := os.Stat(path); os.IsNotExist(err) {
		http.NotFound(w, r)
		return
	}
	os.WriteFile(path, nil, 0o600) // want "the path contains the field Name of the request"
}
func BadGin(c *gin.Context) {
	var b body
	if c.ShouldBindJSON(&b) != nil {
		return
	}
	c.SaveUploadedFile(nil, fmt.Sprintf("%s/%s/file", root, b.Name)) // want "the path contains the field Name of the request"
}
func BadExtension(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("n")
	switch strings.ToLower(filepath.Ext(name)) {
	case ".png", ".jpg":
	default:
		return
	}
	if filepath.IsAbs(name) {
		return
	}
	os.Remove(filepath.Join(root, name)) // want "the path contains the text that FormValue gives"
}
func BadRename(w http.ResponseWriter, r *http.Request) {
	os.Rename("/tmp/file", filepath.Join(root, r.FormValue("n"))) // want "the path contains the text that FormValue gives"
}
func BadTenant(c *gin.Context) {
	var b body
	if c.ShouldBindJSON(&b) != nil {
		return
	}
	os.ReadFile(filepath.Join(folderOf(c.Param("id")), b.Name)) // want "the path contains the field Name of the request"
}
func folderOf(id string) string {
	for _, known := range os.Args {
		if known == id {
			return root + "/" + id
		}
	}
	return root
}

func GoodName(w http.ResponseWriter, r *http.Request)   { files.Report(r.FormValue("n")) } // the folder report-.. does not exist
func GoodBase(w http.ResponseWriter, r *http.Request)   { store.In(root, filepath.Base(r.FormValue("n"))) }
func GoodRooted(w http.ResponseWriter, r *http.Request) { store.In(root, filepath.Clean("/"+r.FormValue("n"))) }
func GoodRooted2(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("n")
	clean := filepath.Clean("/" + name)
	os.Open(root + clean)
	os.Open(filepath.Join(root, clean, "file"))
}
func GoodDir(w http.ResponseWriter, r *http.Request)    { http.Dir(root).Open(r.FormValue("n")) }
func GoodRoot(w http.ResponseWriter, r *http.Request) {
	dir, err := os.OpenRoot(root)
	if err == nil {
		dir.Open(r.FormValue("n"))
	}
}
func GoodRoute(c *gin.Context)                          { store.In(root, c.Param("id")) }
func GoodURL(w http.ResponseWriter, r *http.Request)    { os.Open(root + "/" + r.URL.Path) } // http.ServeMux cleans the path
func GoodFolder(w http.ResponseWriter, r *http.Request) { store.In(r.FormValue("dir"), r.FormValue("n")) }
func GoodFolder2(w http.ResponseWriter, r *http.Request) {
	var b body
	if json.NewDecoder(r.Body).Decode(&b) == nil {
		os.Open(filepath.Join(b.Dir, b.Name))
		os.Open(store.Place(b.Dir, b.Name))
	}
}
func GoodPart(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("n")
	os.Open(filepath.Join(root, name[strings.LastIndex(name, "/")+1:]))
	os.Open(filepath.Join(root, strings.Split(name, "/")[0]))
}
func GoodCleaned(w http.ResponseWriter, r *http.Request) {
	name := filepath.Clean(r.FormValue("n"))
	if name == ".." || strings.HasPrefix(name, "../") || filepath.IsAbs(name) {
		return
	}
	os.Open(filepath.Join(root, name))
}
func GoodPrefix(w http.ResponseWriter, r *http.Request) {
	path := filepath.Join(root, r.FormValue("n"))
	if !strings.HasPrefix(path, root+"/") {
		return
	}
	os.Open(path)
	path, err := filepath.Abs(filepath.Join(root, r.FormValue("m")))
	if err != nil || !strings.HasPrefix(path, "/srv/files/") {
		return
	}
	os.Open(path)
}
func resolve(name string) (string, error) {
	path := filepath.Join(root, name)
	if relative, err := filepath.Rel(root, path); err != nil || strings.HasPrefix(relative, "..") {
		return "", fmt.Errorf("wrong name %s", name)
	}
	return path, nil
}
func GoodResolve(w http.ResponseWriter, r *http.Request) {
	path, err := resolve(r.FormValue("n"))
	if err != nil {
		return
	}
	os.Open(path)
}
func GoodKnown(w http.ResponseWriter, r *http.Request, known []string) {
	if name := r.FormValue("n"); slices.Contains(known, name) {
		os.Open(filepath.Join(root, name))
	}
	entries, _ := os.ReadDir(root)
	for _, entry := range entries {
		if name := r.FormValue("m"); entry.Name() == name {
			os.Open(filepath.Join(root, name))
		}
	}
}
type node struct {
	ID     int
	Path   string
	Online bool
}

var uploaded = map[string]node{}
var nodes []*node

func GoodUploaded(w http.ResponseWriter, r *http.Request) {
	var b body
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
		return
	}
	found, ok := uploaded[b.Name]
	if !ok {
		return
	}
	var online []*node
	for _, n := range nodes {
		if n.Online {
			online = append(online, n)
		}
	}
	if len(online) < 4 {
		return
	}
	for _, n := range online[:4] {
		os.ReadFile(filepath.Join(n.Path, fmt.Sprintf("part-%s-%d.bin", b.Name, n.ID)))
	}
	fmt.Fprintln(w, found.ID)
}

func around(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if name := r.PathValue("known"); !slices.Contains(os.Args, name) {
			http.NotFound(w, r)
			return
		}
		next(w, r)
	}
}
func GoodAround(w http.ResponseWriter, r *http.Request) { os.Open(filepath.Join(root, r.PathValue("known"))) }
func BadAround(w http.ResponseWriter, r *http.Request) {
	os.Open(filepath.Join(root, r.PathValue("other"))) // want "the path contains the text that PathValue gives"
}

// These functions do not decide with the text whether the next handler runs.
func logs(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if os.Getenv("DEBUG") != "" {
			fmt.Println(r.PathValue("logged"))
		}
		if len(r.PathValue("large")) > 20 && !slices.Contains(os.Args, r.PathValue("large")) {
			next(w, r)
		} else {
			next(w, r)
		}
	}
}
func BadLogged(w http.ResponseWriter, r *http.Request) {
	os.Open(filepath.Join(root, r.PathValue("logged"))) // want "the path contains the text that PathValue gives"
	os.Open(filepath.Join(root, r.PathValue("large"))) // want "the path contains the text that PathValue gives"
}
func rows(w http.ResponseWriter, r *http.Request, found *sql.Rows) {
	if !slices.Contains(os.Args, r.PathValue("row")) {
		return
	}
	for found.Next() {
	}
}
func BadRow(w http.ResponseWriter, r *http.Request) {
	os.Open(filepath.Join(root, r.PathValue("row"))) // want "the path contains the text that PathValue gives"
}
func knownKey(key string, next http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !slices.Contains(os.Args, r.PathValue(key)) {
			return
		}
		next.ServeHTTP(w, r)
	}
}
func BadKey(w http.ResponseWriter, r *http.Request, key string) {
	os.Open(filepath.Join(root, r.PathValue(key))) // want "the path contains the text that PathValue gives"
}

type checked struct{ next, missing http.HandlerFunc }

func (c checked) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !slices.Contains(os.Args, r.PathValue("found")) {
		c.missing(w, r)
		return
	}
	c.next.ServeHTTP(w, r)
}
func GoodFoundAround(w http.ResponseWriter, r *http.Request) { os.Open(filepath.Join(root, r.PathValue("found"))) }

func GoodParts(w http.ResponseWriter, r *http.Request) {
	os.Open(filepath.Join(root, strings.Split(r.FormValue("a"), "/")[1]))
	os.Open(filepath.Join(root, strings.SplitN(r.FormValue("b"), "/", 3)[1]))
	os.Open(filepath.Join(root, strings.SplitN(r.FormValue("c"), "/", -1)[1]))
	os.Open(filepath.Join(root, strings.Split(r.FormValue("d"), ".")[1]))
	os.Open(filepath.Join(root, strings.SplitAfter(r.FormValue("e"), "/")[1]))
	before, _, _ := strings.Cut(r.FormValue("f"), "/")
	os.Open(filepath.Join(root, before))
	before, _, _ = strings.Cut(r.FormValue("g"), ".")
	os.Open(filepath.Join(root, before))
}
func BadParts(w http.ResponseWriter, r *http.Request, i int) {
	os.Open(filepath.Join(root, strings.SplitN(r.FormValue("a"), "/", 3)[2])) // want "the path contains the text that FormValue gives"
	os.Open(filepath.Join(root, strings.SplitN(r.FormValue("b"), "/", 3)[i])) // want "the path contains the text that FormValue gives"
	os.Open(filepath.Join(root, strings.SplitN(r.FormValue("c"), ".", 2)[1])) // want "the path contains the text that FormValue gives"
	os.Open(filepath.Join(root, strings.SplitAfterN(r.FormValue("d"), "/", 2)[1])) // want "the path contains the text that FormValue gives"
	_, after, _ := strings.Cut(r.FormValue("e"), "/")
	os.Open(filepath.Join(root, after)) // want "the path contains the text that FormValue gives"
	_, after, _ = strings.Cut(r.FormValue("f"), ".")
	os.Open(filepath.Join(root, after)) // want "the path contains the text that FormValue gives"
}
func BadStart(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("n")
	if strings.HasPrefix(name, "..") || strings.HasPrefix(name, "/") {
		return
	}
	os.Open(filepath.Join(root, name)) // want "the path contains the text that FormValue gives"
}
func GoodAnywhere(w http.ResponseWriter, r *http.Request) {
	if name := r.FormValue("n"); !strings.Contains(name, "..") {
		os.Open(filepath.Join(root, name))
	}
}

func openTwo(dir, name string) {
	os.Open(filepath.Join(dir, "fixed"))
	os.Open(filepath.Join("/etc/app", name))
}
func BadTwo(w http.ResponseWriter, r *http.Request) {
	openTwo(r.FormValue("dir"), r.FormValue("name")) // want "openTwo puts the text that FormValue gives into the path at p.go:[0-9]+"
}
func openSame(dir, name string) {
	os.Open(filepath.Join(dir, "a", os.Args[0]))
	os.Open(filepath.Join(dir, "b", name))
}
func GoodSame(w http.ResponseWriter, r *http.Request) { openSame(r.FormValue("dir"), r.FormValue("name")) }

type page struct{ reply func(w http.ResponseWriter, code int) }

func (p page) BadReply(w http.ResponseWriter, r *http.Request) {
	if _, err := os.Open(filepath.Join(root, r.PathValue("answered"))); err != nil { // want "the path contains the text that PathValue gives"
		p.reply(w, 404)
	}
}

// The function that opens the file has the defect, so there is one finding for its calls.
func SilentSecond(w http.ResponseWriter, r *http.Request) { files.Read(r.PathValue("other")) }

type users interface{ Find(id string) (*body, error) }

func GoodFound(w http.ResponseWriter, r *http.Request, u users) {
	id := r.FormValue("id")
	if _, err := u.Find(id); err != nil {
		return
	}
	os.Open(filepath.Join(root, id))
}
`,
	}, "store", "p")
}
