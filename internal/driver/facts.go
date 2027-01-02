package driver

import (
	"bytes"
	"encoding/gob"
	"fmt"
	"go/types"
	"reflect"
	"slices"
	"strings"
	"sync"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/types/objectpath"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

var (
	gobRegMu       sync.Mutex
	gobRegFactType = make(map[reflect.Type]bool)
)

// registerAnalyzerFacts registers all fact types reachable from analyzers
// with encoding/gob.
func registerAnalyzerFacts(analyzers []*analysis.Analyzer) {
	gobRegMu.Lock()
	defer gobRegMu.Unlock()

	seen := make(map[*analysis.Analyzer]bool)
	var added []analysis.Fact
	var visit func(a *analysis.Analyzer)
	visit = func(a *analysis.Analyzer) {
		if seen[a] {
			return
		}
		seen[a] = true
		for _, f := range a.FactTypes {
			t := reflect.TypeOf(f)
			if !gobRegFactType[t] {
				gob.Register(f)
				gobRegFactType[t] = true
				added = append(added, f)
			}
		}
		for _, req := range a.Requires {
			visit(req)
		}
	}
	for _, a := range analyzers {
		visit(a)
	}
	// Pre-encode newly registered fact types in deterministic order so
	// encoding/gob assigns identical global type IDs across processes even
	// when packages are encoded concurrently.
	if len(added) > 0 {
		slices.SortFunc(added, func(a, b analysis.Fact) int {
			return compareType(reflect.TypeOf(a), reflect.TypeOf(b))
		})
		sample := make([]gobFact, len(added))
		for i, f := range added {
			sample[i] = gobFact{Fact: f}
		}
		var discard bytes.Buffer
		if err := gob.NewEncoder(&discard).Encode(sample); err != nil {
			panic(fmt.Sprintf("registerAnalyzerFacts: %v", err))
		}
	}
}

// copyFact copies the fact src to dst, which has the same type. The copy is
// shallow; see pkgFacts.
func copyFact(dst, src analysis.Fact) {
	if !copyKnownFact(dst, src) {
		reflect.ValueOf(dst).Elem().Set(reflect.ValueOf(src).Elem())
	}
}

// copyKnownFact is copyFact without reflection, for the fact types of gotcha. It
// returns false for other types.
func copyKnownFact(dst, src analysis.Fact) bool {
	switch d := dst.(type) {
	case *facts.LockSummary:
		*d = *src.(*facts.LockSummary)
	case *facts.RaceSummary:
		*d = *src.(*facts.RaceSummary)
	case *facts.Callbacks:
		*d = *src.(*facts.Callbacks)
	case *facts.NoWait:
		*d = *src.(*facts.NoWait)
	case *facts.AtomicFields:
		*d = *src.(*facts.AtomicFields)
	case *engine.NoReturn:
		*d = *src.(*engine.NoReturn)
	case *engine.Checks:
		*d = *src.(*engine.Checks)
	case *facts.Helper:
		*d = *src.(*facts.Helper)
	case *facts.CommandUse:
		*d = *src.(*facts.CommandUse)
	case *facts.NilWithError:
		*d = *src.(*facts.NilWithError)
	case *facts.NeverFails:
		*d = *src.(*facts.NeverFails)
	case *facts.GivesNeverFailing:
		*d = *src.(*facts.GivesNeverFailing)
	case *facts.CanFail:
		*d = *src.(*facts.CanFail)
	case *facts.AlwaysFails:
		*d = *src.(*facts.AlwaysFails)
	case *facts.SeldomSucceeds:
		*d = *src.(*facts.SeldomSucceeds)
	case *facts.ForwardsResponse:
		*d = *src.(*facts.ForwardsResponse)
	case *facts.HoldsObject:
		*d = *src.(*facts.HoldsObject)
	case *facts.MayStop:
		*d = *src.(*facts.MayStop)
	case *facts.JudgesParams:
		*d = *src.(*facts.JudgesParams)
	case *facts.NilWithoutError:
		*d = *src.(*facts.NilWithoutError)
	case *facts.NilPointerError:
		*d = *src.(*facts.NilPointerError)
	case *facts.CallsAgain:
		*d = *src.(*facts.CallsAgain)
	case *facts.NeedsContext:
		*d = *src.(*facts.NeedsContext)
	case *facts.IgnoresContext:
		*d = *src.(*facts.IgnoresContext)
	case *facts.EnvUse:
		*d = *src.(*facts.EnvUse)
	case *facts.EarlyEnv:
		*d = *src.(*facts.EarlyEnv)
	case *facts.TextUses:
		*d = *src.(*facts.TextUses)
	case *facts.TextFlow:
		*d = *src.(*facts.TextFlow)
	case *facts.FieldUses:
		*d = *src.(*facts.FieldUses)
	case *facts.RunsArguments:
		*d = *src.(*facts.RunsArguments)
	case *facts.UsesMemory:
		*d = *src.(*facts.UsesMemory)
	case *facts.PasswordResult:
		*d = *src.(*facts.PasswordResult)
	case *facts.JSONReply:
		*d = *src.(*facts.JSONReply)
	case *facts.HashesPassword:
		*d = *src.(*facts.HashesPassword)
	case *facts.RequestPanics:
		*d = *src.(*facts.RequestPanics)
	case *facts.UsesSQLite:
		*d = *src.(*facts.UsesSQLite)
	case *facts.GuessableTexts:
		*d = *src.(*facts.GuessableTexts)
	case *facts.RedirectCheck:
		*d = *src.(*facts.RedirectCheck)
	case *facts.UnlimitedReads:
		*d = *src.(*facts.UnlimitedReads)
	default:
		return false
	}
	return true
}

type objFactEntry struct {
	path objectpath.Path
	name string // types.Object.Name()
	typ  reflect.Type
	fact analysis.Fact
}

type pkgFactEntry struct {
	typ  reflect.Type
	fact analysis.Fact
}

type objFactTypeName struct {
	typ  reflect.Type
	name string
}

// pkgFacts holds the immutable own-facts exported by one package.
// It is shared read-only across all downstream packages without gob
// encoding/decoding or eager objectpath resolution.
//
// Contract: analyzers must treat imported facts (including any slices or maps
// inside them) as strictly read-only after export, because copyFact performs a
// shallow struct copy and multiple downstream packages share the underlying
// fact values concurrently.
type pkgFacts struct {
	pkgFacts []pkgFactEntry
	objFacts []objFactEntry
	objByKey map[objFactTypeName][]objFactEntry
}

func compareType(a, b reflect.Type) int {
	if a == b {
		return 0
	}
	if c := strings.Compare(a.String(), b.String()); c != 0 {
		return c
	}
	// Tie-break distinct types with identical String() (e.g. same package
	// basename in different import paths) by full package path.
	pa, pb := typePkgPath(a), typePkgPath(b)
	return strings.Compare(pa, pb)
}

func typePkgPath(t reflect.Type) string {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t.PkgPath()
}

func buildPkgFacts(pkgFactsList []pkgFactEntry, objFactsList []objFactEntry) *pkgFacts {
	if len(pkgFactsList) == 0 && len(objFactsList) == 0 {
		return nil
	}
	if len(objFactsList) > 1 {
		slices.SortFunc(objFactsList, func(a, b objFactEntry) int {
			if c := strings.Compare(a.name, b.name); c != 0 {
				return c
			}
			return compareType(a.typ, b.typ)
		})
	}
	var objByKey map[objFactTypeName][]objFactEntry
	if len(objFactsList) > 0 {
		objByKey = make(map[objFactTypeName][]objFactEntry, len(objFactsList))
		for lo := 0; lo < len(objFactsList); {
			k := objFactTypeName{typ: objFactsList[lo].typ, name: objFactsList[lo].name}
			hi := lo + 1
			for hi < len(objFactsList) && objFactsList[hi].typ == k.typ && objFactsList[hi].name == k.name {
				hi++
			}
			objByKey[k] = objFactsList[lo:hi]
			lo = hi
		}
	}
	return &pkgFacts{
		pkgFacts: pkgFactsList,
		objFacts: objFactsList,
		objByKey: objByKey,
	}
}

// encodeGob serializes pf into gob bytes for the on-disk fact cache.
func (pf *pkgFacts) encodeGob(pkgPath string) ([]byte, error) {
	if pf == nil || (len(pf.pkgFacts) == 0 && len(pf.objFacts) == 0) {
		return nil, nil
	}
	gfacts := make([]gobFact, 0, len(pf.pkgFacts)+len(pf.objFacts))
	for _, e := range pf.pkgFacts {
		gfacts = append(gfacts, gobFact{
			PkgPath: pkgPath,
			Fact:    e.fact,
		})
	}
	for _, e := range pf.objFacts {
		gfacts = append(gfacts, gobFact{
			PkgPath: pkgPath,
			Object:  e.path,
			Name:    e.name,
			Fact:    e.fact,
		})
	}
	slices.SortFunc(gfacts, func(x, y gobFact) int {
		if c := strings.Compare(string(x.Object), string(y.Object)); c != 0 {
			return c
		}
		return strings.Compare(reflect.TypeOf(x.Fact).String(), reflect.TypeOf(y.Fact).String())
	})
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(gfacts); err != nil {
		return nil, fmt.Errorf("encoding facts for %s: %w", pkgPath, err)
	}
	return buf.Bytes(), nil
}

// decodeGobFacts decodes gob-encoded own-facts from the disk cache once into
// an immutable pkgFacts.
func decodeGobFacts(pkgPath string, data []byte) (*pkgFacts, error) {
	if len(data) == 0 {
		return nil, nil
	}
	var gfacts []gobFact
	if err := gob.NewDecoder(bytes.NewReader(data)).Decode(&gfacts); err != nil {
		return nil, fmt.Errorf("decoding facts for %s: %w", pkgPath, err)
	}
	var pkgList []pkgFactEntry
	var objList []objFactEntry
	for _, gf := range gfacts {
		t := reflect.TypeOf(gf.Fact)
		if gf.Object == "" {
			pkgList = append(pkgList, pkgFactEntry{typ: t, fact: gf.Fact})
		} else {
			objList = append(objList, objFactEntry{path: gf.Object, name: gf.Name, typ: t, fact: gf.Fact})
		}
	}
	return buildPkgFacts(pkgList, objList), nil
}

type objFactKey struct {
	obj types.Object
	t   reflect.Type
}

type resolvedPkgName struct {
	pkg  *types.Package
	t    reflect.Type
	name string
}

// factSet is a per-package set of analysis.Facts, modeled after
// golang.org/x/tools/internal/facts.Set. Imported object facts are resolved
// lazily on demand so packages only pay objectpath.Object for objects they
// actually query.
//
// factSet is safe for concurrent use by analyzers running in parallel
// within a single package.
type factSet struct {
	mu          sync.RWMutex
	pkg         *types.Package
	ownObj      map[objFactKey]analysis.Fact
	ownPkg      map[reflect.Type]analysis.Fact
	imported    map[*types.Package]*pkgFacts // immutable after construction
	resolvedObj map[objFactKey]analysis.Fact
	resolvedKey map[resolvedPkgName]bool
}

type gobFact struct {
	PkgPath string
	Object  objectpath.Path // empty for a fact of the package
	Name    string          // the name of the object, which its path does not always have
	Fact    analysis.Fact
}

func newFactSet(pkg *types.Package, imported map[*types.Package]*pkgFacts) *factSet {
	return &factSet{
		pkg:      pkg,
		imported: imported,
	}
}

func (s *factSet) resolveEntries(factPkg *types.Package, entries []objFactEntry) {
	if len(entries) == 0 {
		return
	}
	if s.resolvedObj == nil {
		s.resolvedObj = make(map[objFactKey]analysis.Fact, len(entries))
	}
	for _, e := range entries {
		obj, err := objectpath.Object(factPkg, e.path)
		if err != nil {
			continue
		}
		s.resolvedObj[objFactKey{obj: obj, t: e.typ}] = e.fact
	}
}

func (s *factSet) importObjectFact(obj types.Object, ptr analysis.Fact) bool {
	if obj == nil {
		panic("nil object")
	}
	t := reflect.TypeOf(ptr)
	pkg := obj.Pkg()
	k := objFactKey{obj: obj, t: t}
	if pkg == s.pkg {
		s.mu.RLock()
		v, ok := s.ownObj[k]
		s.mu.RUnlock()
		if ok {
			copyFact(ptr, v)
			return true
		}
		return false
	}
	pf := s.imported[pkg]
	if pf == nil || len(pf.objByKey) == 0 {
		return false
	}
	name := obj.Name()
	entries := pf.objByKey[objFactTypeName{typ: t, name: name}]
	if len(entries) == 0 {
		return false
	}
	rk := resolvedPkgName{pkg: pkg, t: t, name: name}
	s.mu.RLock()
	if v, ok := s.resolvedObj[k]; ok {
		s.mu.RUnlock()
		copyFact(ptr, v)
		return true
	}
	alreadyResolved := s.resolvedKey[rk]
	s.mu.RUnlock()
	if alreadyResolved {
		return false
	}
	s.mu.Lock()
	if !s.resolvedKey[rk] {
		if s.resolvedKey == nil {
			s.resolvedKey = make(map[resolvedPkgName]bool)
		}
		s.resolvedKey[rk] = true
		s.resolveEntries(pkg, entries)
	}
	v, ok := s.resolvedObj[k]
	s.mu.Unlock()
	if ok {
		copyFact(ptr, v)
		return true
	}
	return false
}

func (s *factSet) exportObjectFact(obj types.Object, fact analysis.Fact) {
	if obj.Pkg() != s.pkg {
		panic(fmt.Sprintf("in package %s: ExportObjectFact(%s, %T): object belongs to another package", s.pkg, obj, fact))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ownObj == nil {
		s.ownObj = make(map[objFactKey]analysis.Fact)
	}
	s.ownObj[objFactKey{obj: obj, t: reflect.TypeOf(fact)}] = fact
}

func (s *factSet) importPackageFact(pkg *types.Package, ptr analysis.Fact) bool {
	if pkg == nil {
		panic("nil package")
	}
	t := reflect.TypeOf(ptr)
	if pkg == s.pkg {
		s.mu.RLock()
		v, ok := s.ownPkg[t]
		s.mu.RUnlock()
		if ok {
			copyFact(ptr, v)
			return true
		}
		return false
	}
	pf := s.imported[pkg]
	if pf == nil {
		return false
	}
	for _, e := range pf.pkgFacts {
		if e.typ == t {
			copyFact(ptr, e.fact)
			return true
		}
	}
	return false
}

func (s *factSet) exportPackageFact(fact analysis.Fact) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ownPkg == nil {
		s.ownPkg = make(map[reflect.Type]analysis.Fact)
	}
	s.ownPkg[reflect.TypeOf(fact)] = fact
}

func (s *factSet) allPackageFacts(filter map[reflect.Type]bool) []analysis.PackageFact {
	var out []analysis.PackageFact
	s.mu.RLock()
	for t, v := range s.ownPkg {
		if filter[t] {
			out = append(out, analysis.PackageFact{Package: s.pkg, Fact: v})
		}
	}
	s.mu.RUnlock()
	for factPkg, pf := range s.imported {
		if pf == nil {
			continue
		}
		for _, e := range pf.pkgFacts {
			if filter[e.typ] {
				out = append(out, analysis.PackageFact{Package: factPkg, Fact: e.fact})
			}
		}
	}
	return out
}

// exportOwn builds an immutable pkgFacts containing only the facts exported by
// s.pkg itself (never re-encoding imported facts, which avoids O(N^2)
// objectpath encoding across large dependency graphs).
func (s *factSet) exportOwn() *pkgFacts {
	if len(s.ownObj) == 0 && len(s.ownPkg) == 0 {
		return nil
	}
	var pkgList []pkgFactEntry
	if len(s.ownPkg) > 0 {
		pkgList = make([]pkgFactEntry, 0, len(s.ownPkg))
		for t, fact := range s.ownPkg {
			pkgList = append(pkgList, pkgFactEntry{typ: t, fact: fact})
		}
	}
	var objList []objFactEntry
	if len(s.ownObj) > 0 {
		encoder := new(objectpath.Encoder)
		objList = make([]objFactEntry, 0, len(s.ownObj))
		for k, fact := range s.ownObj {
			p, err := encoder.For(k.obj)
			if err != nil {
				continue
			}
			objList = append(objList, objFactEntry{
				path: p,
				name: k.obj.Name(),
				typ:  k.t,
				fact: fact,
			})
		}
	}
	return buildPkgFacts(pkgList, objList)
}
