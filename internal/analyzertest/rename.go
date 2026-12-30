package analyzertest

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/report"
)

// checkNames analyzes the code of the results again, with names that have no meaning. Each finding of a default run must
// stay, if it does not need a name; see claim.Finding.Guess. Thus the reason for a finding is what the code does, and not what its author
// called a function or a variable. A name can only prevent a finding.
//
// The names of other modules, and the methods of their interfaces, do not change: they tell what the code does. This is
// also true for conventions of Go, such as Fatalf, and for generated code. A package belongs to a different module if its
// path starts with a domain other than example.com.
func checkNames(t analysistest.Testing, dir string, a *analysis.Analyzer, results []*Result, patterns []string) {
	type place struct {
		file, rule string
		line       int
	}
	needed := make(map[place]string)
	for _, r := range results {
		found, ok := r.Result.(claim.Result)
		if !ok {
			return
		}
		for _, f := range found.AllFindings() {
			if rule, _ := report.LookupRule(f.Rule); f.Unsupported == "" && (rule.Selection == report.ByDefault || rule.Selection == report.IfProven) {
				needed[place{relativeName(dir, f.File), f.Rule, f.Line}] = f.Message
			}
		}
	}
	if len(needed) == 0 {
		return
	}
	renamed, err := os.MkdirTemp("", "renamed")
	if err != nil {
		t.Errorf("%v", err)
		return
	}
	defer os.RemoveAll(renamed)
	if err := rename(renamed, dir, results); errors.Is(err, errGenerated) {
		return
	} else if err != nil {
		t.Errorf("%v", err)
		return
	}
	roots, err := load(renamed, patterns)
	if err != nil {
		t.Errorf("loading the renamed code: %v", err)
		return
	}
	for _, u := range roots {
		act := u.analyze(a)
		if act.err != nil {
			t.Errorf("the renamed code: %v: %v", act.err, u.allErrors())
			return
		}
		for _, f := range act.result.(claim.Result).AllFindings() {
			delete(needed, place{relativeName(renamed, f.File), f.Rule, f.Line})
		}
	}
	for at, message := range needed {
		t.Errorf("%s:%d: [%s] needs a name that the author of the code selected, but is not guessed: %s", at.file, at.line, at.rule, message)
	}
}

func relativeName(dir, file string) string {
	if name, err := filepath.Rel(dir, file); err == nil {
		return filepath.ToSlash(name)
	}
	return file
}

// conventions has the names that tell in each Go program what a function or a method does.
var conventions = strings.Fields("_ main init TestMain Error Fatal Fatalf Fatalln Panic Panicf Panicln Shutdown UnmarshalYAML MarshalYAML ProtoMessage Send Recv Is As")

// errGenerated tells that the go command generated the code of a package, for example with cgo.
var errGenerated = errors.New("generated code")

// rename writes the files of the results, which are below from, to the directory to, with other names.
func rename(to, from string, results []*Result) error {
	write := func(name string, content []byte) error {
		path := filepath.Join(to, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
		return os.WriteFile(path, content, 0o600)
	}
	if err := filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.Name() != "go.mod" {
			return err
		}
		mod, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return write(relativeName(from, path), mod)
	}); err != nil {
		return err
	}
	units := make(map[*unit]bool)
	var visit func(u *unit)
	visit = func(u *unit) {
		if units[u] || u.std {
			return
		}
		u.check()
		units[u] = true
		for _, imp := range u.imports {
			visit(imp)
		}
	}
	for _, r := range results {
		visit(r.unit)
	}

	kept := make(map[string]bool)
	for _, name := range conventions {
		kept[name] = true
	}
	keptMethods := make(map[string]bool)
	foreign := make(map[string]bool) // the methods of the types of other modules
	var texts []string
	seen := make(map[*types.Package]bool)
	var keepMethods func(pkg *types.Package)
	keepMethods = func(pkg *types.Package) {
		if seen[pkg] {
			return
		}
		seen[pkg] = true
		if !ownPackage(pkg) {
			for _, name := range pkg.Scope().Names() {
				switch t := pkg.Scope().Lookup(name).Type().(type) {
				case *types.Named:
					if iface, ok := t.Underlying().(*types.Interface); ok {
						for m := range iface.Methods() {
							keptMethods[m.Name()] = true
						}
					}
					for m := range t.Methods() {
						foreign[m.Name()] = true
					}
				}
			}
		}
		for _, imp := range pkg.Imports() {
			keepMethods(imp)
		}
	}
	for u := range units {
		keepMethods(u.types)
		for _, f := range u.files {
			// A text can have the name of a field, for example the column of a table.
			ast.Inspect(f, func(n ast.Node) bool {
				if text, ok := n.(*ast.BasicLit); ok && text.Kind == token.STRING {
					texts = append(texts, strings.Trim(text.Value, "\"`"))
				}
				return true
			})
		}
		for _, obj := range u.info.Defs {
			// A type of a different module can implement an interface of the user.
			if m, ok := obj.(*types.Func); ok && foreign[m.Name()] && m.Signature().Recv() != nil && types.IsInterface(m.Signature().Recv().Type()) {
				keptMethods[m.Name()] = true
			}
			if v, ok := obj.(*types.Var); ok && v.Embedded() {
				t := types.Unalias(v.Type())
				if ptr, ok := t.(*types.Pointer); ok {
					t = types.Unalias(ptr.Elem())
				}
				if named, ok := t.(*types.Named); !ok || !ownPackage(named.Obj().Pkg()) {
					kept[v.Name()] = true
				}
			}
		}
	}

	names := make(map[string]string)
	inText := func(name string) bool {
		return slices.ContainsFunc(texts, func(text string) bool { return strings.EqualFold(text, name) })
	}
	newName := func(name string, obj types.Object) string {
		fn, _ := obj.(*types.Func)
		isMethod := fn != nil && fn.Signature().Recv() != nil
		variable, _ := obj.(*types.Var)
		isField := variable != nil && variable.IsField() && !variable.Embedded() // the name of an embedded field is the one of its type
		if kept[name] || isMethod && keptMethods[name] || strings.HasPrefix(name, "Test") || strings.HasPrefix(name, "Benchmark") || strings.HasPrefix(name, "Fuzz") || strings.HasPrefix(name, "Unimplemented") || strings.HasSuffix(name, "Locked") ||
			strings.HasPrefix(name, "_C") || isField && inText(name) {
			return name
		}
		if names[name] == "" {
			prefix := "zq"
			if token.IsExported(name) {
				prefix = "Zq"
			}
			names[name] = fmt.Sprint(prefix, len(names))
		}
		return names[name]
	}
	for u := range units {
		own := ownPackage(u.types)
		for _, f := range u.files {
			file := fset.Position(f.FileStart).Filename
			rel, err := filepath.Rel(from, file)
			if err != nil {
				return err
			}
			if strings.HasPrefix(rel, "..") {
				if u.types.Name() == "main" && strings.HasSuffix(u.types.Path(), ".test") {
					continue // the main function of a test
				}
				return errGenerated
			}
			src, err := os.ReadFile(file)
			if err != nil {
				return err
			}
			var ids []*ast.Ident
			objs := make(map[*ast.Ident]types.Object)
			ast.Inspect(f, func(n ast.Node) bool {
				id, ok := n.(*ast.Ident)
				if !ok || id == f.Name {
					return true
				}
				obj, defined := u.info.Defs[id]
				if !defined {
					obj = u.info.Uses[id]
				}
				if _, isPkg := obj.(*types.PkgName); own && !isPkg && (obj == nil && defined || obj != nil && ownPackage(obj.Pkg())) {
					ids, objs[id] = append(ids, id), obj
				}
				return true
			})
			slices.SortFunc(ids, func(a, b *ast.Ident) int { return int(a.Pos() - b.Pos()) })
			var out bytes.Buffer
			last := 0
			for _, id := range ids {
				at := fset.PositionFor(id.Pos(), false).Offset
				out.Write(src[last:at])
				out.WriteString(newName(id.Name, objs[id]))
				last = at + len(id.Name)
			}
			out.Write(src[last:])
			if err := write(rel, out.Bytes()); err != nil {
				return err
			}
		}
	}
	return nil
}

// ownPackage reports whether the user wrote the package. The universe and the standard library, and a path that
// starts with a domain, belong to other persons. The domain example.com is the one of the tests. The names of a package pb come from a protocol.
func ownPackage(pkg *types.Package) bool {
	if pkg == nil {
		return false
	}
	std.Lock()
	_, isStd := std.units[pkg.Path()]
	std.Unlock()
	first, _, _ := strings.Cut(pkg.Path(), "/")
	return !isStd && pkg != types.Unsafe && (!strings.Contains(first, ".") || first == "example.com") && pkg.Name() != "pb"
}
