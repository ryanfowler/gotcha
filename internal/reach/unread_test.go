package reach

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestUnreadCasesAndFileCount(t *testing.T) {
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
	write("caller/caller.go", "package caller\nfunc Call() { Used() }\n")
	privFile := write("internal/priv/priv.go", "package priv\nfunc priv() {}\n")
	write("internal/priv/priv_other.go", "package priv\nfunc init() { priv() }\n")
	deadFile := write("internal/dead/dead.go", "package dead\nfunc Dead() {}\n")
	for i := range 20 {
		write(fmt.Sprintf("extra/f%02d.go", i), fmt.Sprintf("package extra\nfunc F%d() {}\n", i))
	}

	newProgram := func(pkg, file, fn string) (*Program, *Unread) {
		u := &Unread{
			Root: dir,
			Read: map[string]string{file: pkg},
		}
		p := &Program{
			complete: true,
			Unread:   u,
			Modules:  map[string]string{pkg: "example.com/m"},
			pkgs:     map[string]bool{pkg: true},
			refs: map[string][]string{
				outside + pkg: {outside + fn},
				outside + fn:  {fn},
				fn:            nil,
			},
		}
		return p, u
	}

	t.Run("importable reads zero files", func(t *testing.T) {
		p, u := newProgram("example.com/m/pub", pubFile, "example.com/m/pub.Exported")
		if p.uncalled("example.com/m/pub.Exported") {
			t.Fatal("importable function reported as uncalled")
		}
		if got := u.FilesRead(); got != 0 {
			t.Fatalf("FilesRead() = %d, want 0", got)
		}
	})

	t.Run("internal called by unselected code", func(t *testing.T) {
		p, u := newProgram("example.com/m/internal/used", usedFile, "example.com/m/internal/used.Used")
		if p.uncalled("example.com/m/internal/used.Used") {
			t.Fatal("internal function called by unselected code reported as uncalled")
		}
		if got := u.FilesRead(); got == 0 {
			t.Fatal("FilesRead() = 0, want > 0")
		}
	})

	t.Run("unexported called by sibling file stops locally", func(t *testing.T) {
		p, u := newProgram("example.com/m/internal/priv", privFile, "example.com/m/internal/priv.priv")
		if p.uncalled("example.com/m/internal/priv.priv") {
			t.Fatal("unexported function called in sibling file reported as uncalled")
		}
		if got := u.FilesRead(); got != 1 {
			t.Fatalf("FilesRead() = %d, want 1 (only sibling file)", got)
		}
	})

	t.Run("nobody calls", func(t *testing.T) {
		p, _ := newProgram("example.com/m/internal/dead", deadFile, "example.com/m/internal/dead.Dead")
		if !p.uncalled("example.com/m/internal/dead.Dead") {
			t.Fatal("dead function not reported as uncalled")
		}
	})

	t.Run("cancelled context keeps finding and reads zero files", func(t *testing.T) {
		p, u := newProgram("example.com/m/internal/dead", deadFile, "example.com/m/internal/dead.Dead")
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		u.Ctx = ctx
		if p.uncalled("example.com/m/internal/dead.Dead") {
			t.Fatal("cancelled context dropped finding")
		}
		if got := u.FilesRead(); got != 0 {
			t.Fatalf("FilesRead() = %d, want 0", got)
		}
	})
}
