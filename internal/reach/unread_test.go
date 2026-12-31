package reach

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestUnreadCasesAndLimits(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write := func(rel, body string) string {
		path := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}

	pubFile := write("pub/pub.go", "package pub\nfunc Exported() {}\n")
	usedFile := write("internal/used/used.go", "package used\nfunc Used() {}\n")
	write("caller/caller.go", "package caller\nimport \"example.com/m/internal/used\"\nfunc Call() { used.Used() }\n")
	deadFile := write("internal/dead/dead.go", "package dead\nfunc Dead1() {}\nfunc Dead2() {}\n")
	for i := range 10 {
		write(fmt.Sprintf("extra/f%02d.go", i), fmt.Sprintf("package extra\nfunc F%d() {}\n", i))
	}

	newProgram := func(root, pkg, file string, fns ...string) (*Program, *Unread) {
		u := &Unread{
			Root: root,
			Read: map[string]string{file: pkg},
		}
		refs := map[string][]string{outside + pkg: nil}
		for _, fn := range fns {
			refs[outside+pkg] = append(refs[outside+pkg], outside+fn)
			refs[outside+fn] = []string{fn}
			refs[fn] = nil
		}
		p := &Program{
			complete: true,
			Unread:   u,
			Modules:  map[string]string{pkg: "example.com/m"},
			pkgs:     map[string]bool{pkg: true},
			refs:     refs,
		}
		return p, u
	}

	t.Run("importable reads zero files", func(t *testing.T) {
		p, u := newProgram(dir, "example.com/m/pub", pubFile, "example.com/m/pub.Exported")
		if p.uncalled("example.com/m/pub.Exported") {
			t.Fatal("importable function reported as uncalled")
		}
		if u.filesRead != 0 || u.entries != 0 {
			t.Fatalf("filesRead=%d entries=%d, want 0, 0", u.filesRead, u.entries)
		}
	})

	t.Run("internal called by unselected code", func(t *testing.T) {
		p, u := newProgram(dir, "example.com/m/internal/used", usedFile, "example.com/m/internal/used.Used")
		if p.uncalled("example.com/m/internal/used.Used") {
			t.Fatal("internal function called by unselected code reported as uncalled")
		}
		if u.filesRead == 0 {
			t.Fatal("filesRead=0, want > 0")
		}
	})

	t.Run("nobody calls", func(t *testing.T) {
		p, u := newProgram(dir, "example.com/m/internal/dead", deadFile, "example.com/m/internal/dead.Dead1")
		if !p.uncalled("example.com/m/internal/dead.Dead1") {
			t.Fatal("dead function not reported as uncalled")
		}
		if u.filesRead == 0 {
			t.Fatal("filesRead=0, want > 0")
		}
	})

	t.Run("more source files than limit keeps finding and reads zero files", func(t *testing.T) {
		p, u := newProgram(dir, "example.com/m/internal/dead", deadFile, "example.com/m/internal/dead.Dead1")
		u.MaxFiles = 5
		if p.uncalled("example.com/m/internal/dead.Dead1") {
			t.Fatal("finding dropped above MaxFiles")
		}
		if !u.tooMany || u.filesRead != 0 {
			t.Fatalf("tooMany=%t filesRead=%d, want true and 0", u.tooMany, u.filesRead)
		}
	})

	t.Run("many non-Go entries behind link stops at limit", func(t *testing.T) {
		modDir := t.TempDir()
		extDir := t.TempDir()
		for i := range 60 {
			if err := os.WriteFile(filepath.Join(extDir, fmt.Sprintf("data_%02d.txt", i)), nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		target := filepath.Join(modDir, "internal", "dead", "dead.go")
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte("package dead\nfunc Dead() {}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(extDir, filepath.Join(modDir, "bazel-out")); err != nil {
			t.Skip(err)
		}
		p, u := newProgram(modDir, "example.com/m/internal/dead", target, "example.com/m/internal/dead.Dead")
		u.MaxEntries = 25
		if p.uncalled("example.com/m/internal/dead.Dead") {
			t.Fatal("finding dropped above MaxEntries")
		}
		if !u.tooMany || u.filesRead != 0 {
			t.Fatalf("tooMany=%t filesRead=%d, want true and 0", u.tooMany, u.filesRead)
		}
		if u.entries > u.MaxEntries+1 {
			t.Fatalf("entries=%d, want <= %d", u.entries, u.MaxEntries+1)
		}
	})

	t.Run("two uncalled functions scan once", func(t *testing.T) {
		p, u := newProgram(dir, "example.com/m/internal/dead", deadFile,
			"example.com/m/internal/dead.Dead1", "example.com/m/internal/dead.Dead2")
		if !p.uncalled("example.com/m/internal/dead.Dead1") {
			t.Fatal("Dead1 not reported as uncalled")
		}
		firstReads := u.filesRead
		if !p.uncalled("example.com/m/internal/dead.Dead2") {
			t.Fatal("Dead2 not reported as uncalled")
		}
		if u.filesRead != firstReads {
			t.Fatalf("filesRead=%d after second uncalled check, want %d", u.filesRead, firstReads)
		}
	})
}

// TestUnreadOnlyIfNeeded tests that a handler in a function without a call reads the unread files only if the program has shared data.
func TestUnreadOnlyIfNeeded(t *testing.T) {
	const code = `package web

import "net/http"

type server struct{ n int }

func (s *server) serve(http.ResponseWriter, *http.Request) { DATA }

func routes() { s := &server{}; http.HandleFunc("/", s.serve) }
`
	for data, want := range map[string]int{"": 0, "s.n++": 1} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "other.go"), []byte("package other\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		p := Join([]*Summary{analyzeSummary(t, map[string]string{"web/web.go": strings.Replace(code, "DATA", data, 1)}, "web")})
		p.Unread = &Unread{Root: dir}
		p.Settle(nil)
		if got := p.Races(map[string]bool{report.RuleRequestRace: true}); len(got) != 0 {
			t.Errorf("%q: %d races, want none", data, len(got))
		}
		if p.Unread.filesRead != want {
			t.Errorf("%q: read %d files, want %d", data, p.Unread.filesRead, want)
		}
	}
}
