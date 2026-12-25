package analyzertest

import (
	"bytes"
	"encoding/gob"
	"errors"
	"fmt"
	"go/types"
	"iter"
	"maps"
	"os"
	"reflect"
	"slices"
	"sync"

	"golang.org/x/tools/go/analysis"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// action is one analyzer on one unit.
type action struct {
	once        sync.Once
	pass        *analysis.Pass
	result      any
	diagnostics []analysis.Diagnostic
	err         error

	facts map[factKey]fact // of this package only
}

// factKey identifies a fact. The object is nil for the fact of a package.
type factKey struct {
	obj types.Object
	typ reflect.Type
}

type fact struct {
	own     analysis.Fact // the value that the analyzer exported
	decoded analysis.Fact // the value that other packages import
}

// analyze returns the completed action of a on u.
func (u *unit) analyze(a *analysis.Analyzer) *action {
	u.mu.Lock()
	act := u.actions[a]
	if act == nil {
		act = &action{facts: make(map[factKey]fact)}
		u.actions[a] = act
	}
	u.mu.Unlock()
	act.once.Do(func() { act.err = act.run(a, u) })
	return act
}

func (act *action) run(a *analysis.Analyzer, u *unit) error {
	u.check()
	if u.illTyped && !a.RunDespiteErrors {
		return errors.New("the package has errors")
	}

	if len(a.FactTypes) > 0 {
		each(maps.Values(u.imports), func(imp *unit) { imp.analyze(a) })
		for path, imp := range u.imports {
			if err := imp.analyze(a).err; err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
		}
	}
	each(slices.Values(a.Requires), func(req *analysis.Analyzer) { u.analyze(req) })
	inputs := make(map[*analysis.Analyzer]any)
	for _, req := range a.Requires {
		r := u.analyze(req)
		if r.err != nil {
			return fmt.Errorf("%s: %w", req, r.err)
		}
		inputs[req] = r.result
	}

	module := new(analysis.Module)
	if m := u.meta.Module; m != nil {
		module = &analysis.Module{Path: m.Path, Version: m.Version, GoVersion: m.GoVersion}
	}
	act.pass = &analysis.Pass{
		Analyzer:     a,
		Fset:         fset,
		OtherFiles:   u.meta.OtherFiles,
		IgnoredFiles: u.meta.IgnoredFiles,
		Pkg:          u.types,
		TypesSizes:   u.meta.TypesSizes,
		Module:       module,
		ResultOf:     inputs,
		ReadFile:     os.ReadFile,
		Report: func(d analysis.Diagnostic) {
			if err := validateFixes(fset, d); err != nil {
				panic(err)
			}
			act.diagnostics = append(act.diagnostics, d)
		},
		ExportObjectFact: func(obj types.Object, f analysis.Fact) {
			if obj == nil || obj.Pkg() != u.types {
				panic(fmt.Sprintf("%s@%s: fact %T for an object of another package: %v", a, u.meta.ID, f, obj))
			}
			act.export(obj, f)
		},
		ExportPackageFact: func(f analysis.Fact) { act.export(nil, f) },
		ImportObjectFact: func(obj types.Object, f analysis.Fact) bool {
			return u.importFact(a, obj.Pkg(), obj, f)
		},
		ImportPackageFact: func(pkg *types.Package, f analysis.Fact) bool {
			return u.importFact(a, pkg, nil, f)
		},
		AllObjectFacts: func() []analysis.ObjectFact {
			var all []analysis.ObjectFact
			for _, f := range u.allFacts(a) {
				if f.obj != nil {
					all = append(all, analysis.ObjectFact{Object: f.obj, Fact: f.fact})
				}
			}
			return all
		},
		AllPackageFacts: func() []analysis.PackageFact {
			var all []analysis.PackageFact
			for pkg, f := range u.allFacts(a) {
				if f.obj == nil {
					all = append(all, analysis.PackageFact{Package: pkg, Fact: f.fact})
				}
			}
			return all
		},
	}
	if engine.NeedsSyntax(a) {
		act.pass.Files, act.pass.TypesInfo = u.files, u.info
	}
	result, err := a.Run(act.pass)
	if err != nil {
		return err
	}
	if got := reflect.TypeOf(result); got != a.ResultType {
		return fmt.Errorf("the result has type %v, but ResultType is %v", got, a.ResultType)
	}
	act.result = result
	return nil
}

func (act *action) export(obj types.Object, f analysis.Fact) {
	decoded, err := roundTrip(f)
	if err != nil {
		panic(err)
	}
	act.facts[factKey{obj, reflect.TypeOf(f)}] = fact{own: f, decoded: decoded}
}

// importFact copies the fact of an object, or of a package if obj is nil.
func (u *unit) importFact(a *analysis.Analyzer, pkg *types.Package, obj types.Object, ptr analysis.Fact) bool {
	key := factKey{obj, reflect.TypeOf(ptr)}
	var f analysis.Fact
	if pkg == u.types {
		f = u.facts(a)[key].own
	} else if dep := u.deps[pkg]; dep != nil && exported(obj) {
		f = dep.facts(a)[key].decoded
	}
	if f == nil {
		return false
	}
	reflect.ValueOf(ptr).Elem().Set(reflect.ValueOf(f).Elem())
	return true
}

type visibleFact struct {
	obj  types.Object
	fact analysis.Fact
}

// allFacts returns the facts that the analyzer can see in u.
func (u *unit) allFacts(a *analysis.Analyzer) iter.Seq2[*types.Package, visibleFact] {
	return func(yield func(*types.Package, visibleFact) bool) {
		for key, f := range u.facts(a) {
			if !yield(u.types, visibleFact{key.obj, f.own}) {
				return
			}
		}
		for pkg, dep := range u.deps {
			for key, f := range dep.facts(a) {
				if exported(key.obj) && !yield(pkg, visibleFact{key.obj, f.decoded}) {
					return
				}
			}
		}
	}
}

// facts returns the facts that a exported for u. An analyzer without fact types
// does not run on the dependencies, so they have no facts. In all other cases,
// the action is complete, or it is the action that calls.
func (u *unit) facts(a *analysis.Analyzer) map[factKey]fact {
	u.mu.Lock()
	defer u.mu.Unlock()
	if act := u.actions[a]; act != nil {
		return act.facts
	}
	return nil
}

// exported reports whether a fact of the object is visible to other packages.
// Export data does not have functions that are not exported, but it can have
// methods that are not exported.
func exported(obj types.Object) bool {
	fn, ok := obj.(*types.Func)
	return !ok || fn.Exported() || fn.Signature().Recv() != nil
}

// roundTrip encodes and decodes a fact, as a driver with separate processes
// does. It fails if two encodings differ, for example because of a map.
func roundTrip(f analysis.Fact) (analysis.Fact, error) {
	var first, second bytes.Buffer
	for _, buf := range []*bytes.Buffer{&first, &second} {
		if err := gob.NewEncoder(buf).Encode(f); err != nil {
			return nil, fmt.Errorf("encode %T: %w", f, err)
		}
	}
	if !bytes.Equal(first.Bytes(), second.Bytes()) {
		return nil, fmt.Errorf("the encoding of %T is not deterministic", f)
	}
	decoded := reflect.New(reflect.TypeOf(f).Elem()).Interface().(analysis.Fact)
	if err := gob.NewDecoder(&first).Decode(decoded); err != nil {
		return nil, fmt.Errorf("decode %T: %w", f, err)
	}
	return decoded, nil
}

// each calls f for all values at the same time, and waits.
func each[T any](values iter.Seq[T], f func(T)) {
	var wg sync.WaitGroup
	for v := range values {
		wg.Go(func() { f(v) })
	}
	wg.Wait()
}
