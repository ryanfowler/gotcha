package integration

import (
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestFixedEndOfPath checks that a default run does not report a path with a constant end if the code only opens the file to read. A client
// can then only select the files with this end. The comment of each line tells whether a default run reports it.
func TestFixedEndOfPath(t *testing.T) {
	const code = `package main

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

type store struct{ dir string }

func (s store) path(id string) string           { return filepath.Join(s.dir, id+".json") }
func (s store) read(id string) ([]byte, error)  { return os.ReadFile(s.path(id)) }
func (s store) remove(id string) error          { return os.Remove(s.path(id)) }
func (s store) both(id string)                  { s.read(id); s.remove(id) }
func (s store) open(name string) (*os.File, error) { return os.Open(filepath.Join(s.dir, name)) }

func files(w http.ResponseWriter, r *http.Request) {
	s := store{"/srv"}
	os.ReadFile("/srv/" + r.FormValue("a") + ".json")                    // hidden
	os.ReadFile(fmt.Sprintf("/srv/%s.json", r.FormValue("b")))            // hidden
	os.ReadDir(filepath.Join("/srv", r.FormValue("c"), "list"))           // hidden
	os.Open(filepath.Clean("/srv/" + r.FormValue("d") + "/config.yaml"))  // hidden
	http.ServeFile(w, r, "/srv/" + r.FormValue("j") + ".pdf")             // reported
	os.Open("/srv/" + r.FormValue("k"))                                   // reported
	os.Open(filepath.Join("/srv", r.FormValue("l"), "/"))                 // reported
	os.Open(filepath.Join("/srv", r.FormValue("m"), r.FormValue("n")))    // reported
	os.Open(strings.TrimSuffix("/srv/" + r.FormValue("o") + ".gz", ".gz")) // reported
	os.WriteFile("/srv/" + r.FormValue("p") + ".json", nil, 0o600)        // reported
	os.OpenFile("/srv/" + r.FormValue("q") + ".json", os.O_CREATE, 0o600) // reported
	s.both(r.FormValue("r"))                                              // reported
}
func reads(w http.ResponseWriter, r *http.Request)   { store{"/srv"}.read(r.FormValue("s")) }           // hidden
func opens(w http.ResponseWriter, r *http.Request)   { store{"/srv"}.open(r.FormValue("t") + ".json") } // hidden
func any(w http.ResponseWriter, r *http.Request)     { store{"/srv"}.open(r.FormValue("u")) }           // reported
func removes(w http.ResponseWriter, r *http.Request) { store{"/srv"}.remove(r.FormValue("v")) }         // reported

func main() {
	for name, handler := range map[string]http.HandlerFunc{"/1": files, "/2": reads, "/3": opens, "/4": any, "/5": removes} {
		http.HandleFunc(name, handler)
	}
	http.ListenAndServe(":8080", nil)
}
`
	clitest.Module(t, map[string]string{"main.go": code})
	reported := make(map[int]bool)
	for _, f := range clitest.JSONReport(t, "--enable="+report.RuleRequestInPath, "./...").Findings {
		reported[f.Line] = true
	}
	for i, line := range strings.Split(code, "\n") {
		if _, want, ok := strings.Cut(line, "// "); ok && reported[i+1] != (want == "reported") {
			t.Errorf("line %d: reported is %t: %s", i+1, reported[i+1], line)
		}
	}
	if all := clitest.JSONReport(t, "--enable="+report.RuleRequestInPath, "--confidence=unsupported", "./...").Findings; len(all) <= len(reported) {
		t.Errorf("the other findings are not available: %d of %d", len(reported), len(all))
	}
}
