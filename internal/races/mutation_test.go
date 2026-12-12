package races_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// maxMutants is the number of waits, and of locks, that TestMutations
// removes from one module. It takes them at equal distances from the list of all changes.
const maxMutants = 60

// mutant is a source file from which one wait or one lock is removed.
type mutant struct {
	ID      string // the module, file, and line of the change
	lock    bool   // a lock is removed, and not a wait
	file    string
	content []byte
}

// TestMutations measures detection in realistic code. It removes one
// wait or one lock from a module, and the race detector tells if the
// tests of the package then show a race. The module must report the
// races that the race detector confirms.
//
// GOGUARD_MUTATE is a list of module directories, in the form of PATH.
// The test runs the tests of these modules and does not change the files.
// GOGUARD_ORACLE is an optional file that keeps the results of the race
// detector for the next run:
//
//	GOGUARD_MUTATE=/path/to/module GOGUARD_ORACLE=/tmp/oracle.json \
//		go test -run TestMutations -v -timeout 10h ./internal/races
//
// Most of the races after the removal of a lock are between the callers of
// a library. The lock module looks for these, and this module does not.
//
// The test has no pass mark: the result depends on the modules.
func TestMutations(t *testing.T) {
	dirs := filepath.SplitList(os.Getenv("GOGUARD_MUTATE"))
	if len(dirs) == 0 {
		t.Skip("GOGUARD_MUTATE is not set")
	}
	var mutants []mutant
	for _, dir := range dirs {
		var waits, locks []mutant
		for _, m := range mutate(t, dir) {
			if m.lock {
				locks = append(locks, m)
			} else {
				waits = append(waits, m)
			}
		}
		for _, all := range [][]mutant{waits, locks} {
			step := max(1, (len(all)+maxMutants-1)/maxMutants)
			for i := 0; i < len(all); i += step {
				mutants = append(mutants, all[i])
			}
		}
	}
	real := confirm(t, mutants)

	// The findings of the original code do not count.
	before := make(map[string][][]string)
	racing, hits := make(map[bool]int), make(map[bool]int) // by mutant.lock
	unconfirmed := 0
	for _, m := range mutants {
		lines := real[m.ID]
		pkg := filepath.Dir(m.file)
		if _, ok := before[pkg]; !ok {
			before[pkg], _ = analyze(pkg, nil, ".")
		}
		found, err := analyze(pkg, map[string][]byte{m.file: m.content}, ".")
		if err != nil {
			t.Logf("SKIP %s: %v", m.ID, err)
			continue
		}
		hit := false
		var other []string
		for _, f := range found {
			if slices.ContainsFunc(before[pkg], func(b []string) bool { return slices.Equal(f, b) }) {
				continue
			}
			if slices.ContainsFunc(f, func(l string) bool { return slices.Contains(lines, l) }) {
				hit = true
			} else {
				other = append(other, f[0])
			}
		}
		verdict := "none"
		if len(lines) > 0 {
			racing[m.lock]++
			verdict = "MISS"
		}
		if hit {
			hits[m.lock]++
			verdict = "HIT"
		}
		unconfirmed += len(other)
		if len(lines) > 0 || len(other) > 0 {
			t.Logf("%s %s races at %v, not confirmed: %v", verdict, m.ID, lines, other)
		}
	}
	t.Logf("%d changes, %d findings not confirmed", len(mutants), unconfirmed)
	t.Logf("removed waits: found %d of %d races", hits[false], racing[false])
	t.Logf("removed locks: found %d of %d races", hits[true], racing[true])
}

// mutate returns the changes of one module.
func mutate(t *testing.T, dir string) []mutant {
	t.Helper()
	var out []mutant
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path == dir {
				return nil
			}
			_, err := os.Stat(filepath.Join(path, "go.mod"))
			if err == nil || d.Name() == "testdata" || d.Name() == "vendor" || strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, src, parser.SkipObjectResolution)
		if err != nil {
			return nil // not for this version of Go
		}
		rel, err := filepath.Rel(filepath.Dir(dir), path)
		if err != nil {
			return err
		}
		for pos, cuts := range waitsAndLocks(fset, file) {
			content := bytes.Clone(src)
			for _, cut := range cuts.nodes {
				// Spaces keep all the other code at its position.
				for i := fset.Position(cut.Pos()).Offset; i < fset.Position(cut.End()).Offset; i++ {
					if content[i] != '\n' {
						content[i] = ' '
					}
				}
			}
			line := fset.Position(pos).Line
			out = append(out, mutant{ID: filepath.ToSlash(rel) + ":" + strconv.Itoa(line), lock: cuts.lock, file: path, content: content})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(out, func(a, b mutant) int { return strings.Compare(a.ID, b.ID) })
	return out
}

// removal is the list of statements to remove for one change.
type removal struct {
	nodes []ast.Node
	lock  bool
}

// waitsAndLocks returns, for each wait or lock in a file, the statements
// to remove: a statement such as "<-done" or "wg.Wait()", or a Lock call
// together with the Unlock calls of the same function.
func waitsAndLocks(fset *token.FileSet, file *ast.File) map[token.Pos]removal {
	out := make(map[token.Pos]removal)
	text := func(n ast.Node) string {
		var b strings.Builder
		printer.Fprint(&b, fset, n)
		return b.String()
	}
	method := func(call *ast.CallExpr) (recv, name string) {
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && len(call.Args) == 0 {
			return text(sel.X), sel.Sel.Name
		}
		return "", ""
	}
	var visit func(body *ast.BlockStmt)
	visit = func(body *ast.BlockStmt) {
		locks := make(map[string][]ast.Node) // by receiver and kind
		unlocks := make(map[string][]ast.Node)
		ast.Inspect(body, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.FuncLit:
				visit(x.Body)
				return false
			case *ast.DeferStmt:
				if recv, name := method(x.Call); strings.HasSuffix(name, "nlock") {
					key := recv + strings.TrimSuffix(name, "Unlock")
					unlocks[key] = append(unlocks[key], x)
				} else if name == "Wait" {
					out[x.Pos()] = removal{nodes: []ast.Node{x}}
				}
			case *ast.ExprStmt:
				if recv, ok := x.X.(*ast.UnaryExpr); ok && recv.Op == token.ARROW {
					out[x.Pos()] = removal{nodes: []ast.Node{x}}
				}
				call, ok := x.X.(*ast.CallExpr)
				if !ok {
					break
				}
				switch recv, name := method(call); name {
				case "Wait":
					out[x.Pos()] = removal{nodes: []ast.Node{x}}
				case "Lock":
					locks[recv] = append(locks[recv], x)
				case "RLock":
					locks[recv+"R"] = append(locks[recv+"R"], x)
				case "Unlock":
					unlocks[recv] = append(unlocks[recv], x)
				case "RUnlock":
					unlocks[recv+"R"] = append(unlocks[recv+"R"], x)
				}
			}
			return true
		})
		for key, l := range locks {
			if len(unlocks[key]) > 0 {
				out[l[0].Pos()] = removal{nodes: append(l, unlocks[key]...), lock: true}
			}
		}
	}
	for _, d := range file.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Body != nil {
			visit(fn.Body)
		}
	}
	// A receive in the head of a select case is not a statement to
	// remove: the case needs it.
	ast.Inspect(file, func(n ast.Node) bool {
		if c, ok := n.(*ast.CommClause); ok && c.Comm != nil {
			delete(out, c.Comm.Pos())
		}
		return true
	})
	return out
}

// confirm runs the tests of each changed package with the race detector.
// It returns the lines of the races by mutant.
func confirm(t *testing.T, mutants []mutant) map[string][]string {
	t.Helper()
	cache := os.Getenv("GOGUARD_ORACLE")
	out := make(map[string][]string)
	if data, err := os.ReadFile(cache); err == nil {
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatal(err)
		}
	} else if cache != "" && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	original := make(map[string][]string)
	var mu sync.Mutex
	run := func(dir string, args ...string) []string {
		cmd := exec.Command("go", append(append([]string{"test", "-race", "-vet=off", "-short", "-count=3", "-timeout=60s"}, args...), ".")...)
		cmd.Dir = dir
		log, _ := cmd.CombinedOutput() // a changed test can fail
		return racingLines(string(log), dir)
	}
	var wg sync.WaitGroup
	limit := make(chan struct{}, 6)
	each := func(n int, f func(i int)) {
		for i := range n {
			wg.Add(1)
			limit <- struct{}{}
			go func() {
				defer func() { <-limit; wg.Done() }()
				f(i)
			}()
		}
		wg.Wait()
	}
	todo := slices.DeleteFunc(slices.Clone(mutants), func(m mutant) bool { _, ok := out[m.ID]; return ok })
	pkgs := make(map[string]bool)
	for _, m := range todo {
		pkgs[filepath.Dir(m.file)] = true
	}
	// Races that the package shows without a change do not count.
	list := slices.Sorted(maps.Keys(pkgs))
	each(len(list), func(i int) {
		lines := run(list[i])
		mu.Lock()
		defer mu.Unlock()
		original[list[i]] = lines
	})
	each(len(todo), func(i int) {
		m := todo[i]
		changed := filepath.Join(tmp, strconv.Itoa(i)+".go")
		overlay := filepath.Join(tmp, strconv.Itoa(i)+".json")
		data, _ := json.Marshal(map[string]any{"Replace": map[string]string{m.file: changed}})
		if err := errors.Join(os.WriteFile(changed, m.content, 0o644), os.WriteFile(overlay, data, 0o644)); err != nil {
			t.Error(err)
			return
		}
		lines := run(filepath.Dir(m.file), "-overlay="+overlay)
		lines = slices.DeleteFunc(lines, func(l string) bool { return slices.Contains(original[filepath.Dir(m.file)], l) })
		mu.Lock()
		defer mu.Unlock()
		out[m.ID] = append([]string{}, lines...)
	})
	if cache != "" && len(todo) > 0 {
		data, err := json.MarshalIndent(out, "", "\t")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cache, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return out
}
