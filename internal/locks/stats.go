package locks

import (
	"cmp"
	"fmt"
	"go/token"
	"go/types"
	"maps"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/outcome"
	"github.com/ryanfowler/gotcha/internal/report"
)

const accessWrite = facts.AccessWrite

// guardID names a candidate guard of a struct field in a form that is the
// same in every function, so that accesses in different functions can be
// compared.
type guardID struct {
	// global is true for a lock rooted at a package-level variable that
	// is not the accessed struct itself.
	global bool
	// name is, for a global, the qualified variable and field path. For
	// any other lock it is the field path from the accessed struct to the
	// lock: "mu" for a sibling field, "^mu" for a field of the enclosing
	// struct, one "^" per level.
	name string
	// Distinguish Store.live.n from Store.snapshot.n and Cache.live.n
	// when each uses a lock named "^mu".
	scope engine.FieldKey
}

// heldGuard is a candidate guard as held at one access.
type heldGuard struct {
	mode facts.LockMode
	key  engine.LockKey // the lock in the frame of the access
}

// access is one field access with its relation to the candidate guards.
type access struct {
	touch  *lockset.Touch
	guards map[guardID]heldGuard
	// maybe holds the candidate guards that are held on some paths or
	// in some calling contexts only. The access is no evidence for or
	// against such a guard.
	maybe map[guardID]bool
	// unrelated is true if the access holds a lock that cannot be related
	// to the accessed struct, such as the mutex of another parameter.
	unrelated bool
	exempt    string // reason, or "" if the access counts
	status    string // lock-access matrix cell status
}

func (a *access) counted() bool { return a.exempt == "" }

// unlocked reports whether the access holds no lock for certain: its lock
// state is fully known and empty.
//
// Only such an access is evidence against a guard, and only such an
// access is reported. An access that holds another lock is not: one
// mutex can have two names (through a back pointer, or as a shared
// *sync.Mutex), and two mutexes can guard one field together.
func (a *access) unlocked() bool {
	return !a.touch.Ambiguous && !a.unrelated && len(a.guards) == 0 && len(a.maybe) == 0
}

// certain reports whether the access holds exactly the locks in guards,
// in the recorded modes.
func (a *access) certain() bool {
	return !a.touch.Ambiguous && !a.unrelated && len(a.maybe) == 0
}

// holdsOtherExclusive reports whether the access holds a lock other than
// g in exclusive mode.
func (a *access) holdsOtherExclusive(g guardID) bool {
	for id, h := range a.guards {
		if id != g && h.mode == facts.LockExclusive {
			return true
		}
	}
	return false
}

type inferredGuard struct {
	guard     guardID
	name      string
	protected int
	total     int
}

type fieldStats struct {
	name     string
	v        *types.Var
	accesses []*access

	// Set by infer when one or more scoped or unscoped guards are found.
	inferred []inferredGuard
}

func (f *fieldStats) guardsFor(t *lockset.Touch) []inferredGuard {
	var out []inferredGuard
	for _, ig := range f.inferred {
		if ig.guard.match(t) == scopeSame {
			out = append(out, ig)
		}
	}
	return out
}

// mostProtected returns the guard in guards with the most protected accesses,
// breaking ties in favor of the first one.
func mostProtected(guards []inferredGuard) (inferredGuard, bool) {
	if len(guards) == 0 {
		return inferredGuard{}, false
	}
	return slices.MaxFunc(guards, func(a, b inferredGuard) int {
		return cmp.Compare(a.protected, b.protected)
	}), true
}

func (f *fieldStats) isInferredGuard(g guardID) bool {
	return slices.ContainsFunc(f.inferred, func(ig inferredGuard) bool {
		return ig.guard == g
	})
}

func (f *fieldStats) inferredFor(g guardID) (inferredGuard, bool) {
	for _, ig := range f.inferred {
		if ig.guard == g {
			return ig, true
		}
	}
	return inferredGuard{}, false
}

// everyWriteHolds reports whether every counted write to the field that may be
// in g's scope holds lock g in some mode. A write before the first use proves
// nothing.
func (f *fieldStats) everyWriteHolds(g guardID) bool {
	for _, a := range f.accesses {
		if !a.counted() || a.touch.Kind != accessWrite || g.match(a.touch) == scopeDifferent || beforeUse(a.touch.Addr, a.touch.At()) {
			continue
		}
		if _, holds := a.guards[g]; !holds {
			return false
		}
	}
	return true
}

type structStats struct {
	obj      *types.TypeName
	fields   map[string]*fieldStats
	skip     string
	findings int
}

// runner holds the state of one analyzer pass.
type runner struct {
	pass  *analysis.Pass
	cfg   Config
	prog  *engine.Program
	locks *lockset.Result
	waits *lockset.WaitResult
	// outcomes tells if one run does all the steps of a defect.
	outcomes *outcome.Results

	structs  map[string]*structStats
	byTouch  map[*lockset.Touch]*access
	releases map[*ssa.Function][]*lockset.LockRelease // without deferred releases
	fieldOf  map[*access]*fieldStats
	reported map[token.Pos]bool // positions with a finding
	// suppressed holds the accesses without a lock that cannot be a defect. No
	// other rule reports them.
	suppressed map[token.Pos]bool
	findings   []claim.Finding
	again      map[string]bool                 // the symbols that reportUsedAgain reported
	sched      *schedule                       // the functions and calls of the package
	taken      map[*types.Var]bool             // made on first use; see addressTaken
	selected   map[*types.Var][]*ssa.FieldAddr // made on first use; see addressesOf
	// stored holds the types of the whole-struct stores. It is made on first
	// use; see structHasWholeStore.
	stored       map[types.Type]bool
	finals       map[*structStats][]finalFlag // the results of finalFlags
	privateLocks map[string]bool              // by the name of the lock; see searchRelease
}

// staticCalleeOrigin returns call's static callee unwrapped to its generic
// origin function (if instantiated), matching the keys in FuncInfo maps.
func staticCalleeOrigin(call *ssa.CallCommon) *ssa.Function {
	return engine.Declared(call.StaticCallee())
}

func (r *runner) run() *Result {
	r.again = make(map[string]bool)
	r.sched = newSchedule(r.locks.Funcs)
	r.collect()
	names := slices.Sorted(maps.Keys(r.structs))
	for _, name := range names {
		s := r.structs[name]
		r.classify(s)
		if s.skip != "" {
			continue
		}
		for _, f := range r.sortedFields(s) {
			r.infer(s, f)
			if trace := r.cfg.TraceGuard; trace != nil {
				for _, a := range f.accesses {
					detail := "no guard inferred"
					if ig, ok := mostProtected(f.guardsFor(a.touch)); ok {
						_, held := a.guards[ig.guard]
						detail = fmt.Sprintf("inferred %s (%d/%d accesses), definitely held here: %t", ig.name, ig.protected, ig.total, held)
					}
					if !a.counted() {
						detail += ", excluded: " + string(a.exempt)
					}
					trace(r.pass.Fset.Position(a.touch.Pos), s.obj.Name()+"."+f.name+": "+detail)
				}
			}
			r.reportField(s, f)
			if r.cfg.enabled(report.RulePossibleRLockWrite) {
				r.reportSharedWrites(s, f)
			}
		}
	}
	if r.cfg.enabled(report.RuleUnlockedOutlier) {
		r.reportOutliers()
	}
	r.checkDeadlocks()
	if r.cfg.enabled(report.RuleLostMapEntry) {
		r.checkLostEntries()
	}
	if r.cfg.enabled(report.RuleConnWrite) {
		r.checkConnWrites()
	}
	if r.cfg.wants(report.RuleProtectedData) || r.cfg.enabled(report.RuleMapAfterUnlock) {
		r.checkProtectedData()
	}

	res := &Result{Findings: r.findings}
	for _, name := range names {
		// cgo makes struct types for the C declarations. They are not
		// code of the user.
		if strings.HasPrefix(r.structs[name].obj.Name(), "_Ctype_") {
			continue
		}
		res.Matrices = append(res.Matrices, r.matrix(r.structs[name]))
	}
	return res
}

// collect groups the field accesses of the package by struct type and
// field. Only struct types that the package declares are analyzed: their
// unexported fields can be accessed nowhere else.
func (r *runner) collect() {
	r.structs = make(map[string]*structStats)
	r.byTouch = make(map[*lockset.Touch]*access)
	r.fieldOf = make(map[*access]*fieldStats)
	r.reported = make(map[token.Pos]bool)
	r.suppressed = make(map[token.Pos]bool)
	r.finals, r.privateLocks = make(map[*structStats][]finalFlag), make(map[string]bool)
	r.releases = make(map[*ssa.Function][]*lockset.LockRelease)
	for _, fi := range r.locks.Funcs {
		for _, release := range fi.Releases {
			if !release.IsDefer {
				r.releases[fi.Fn] = append(r.releases[fi.Fn], release)
			}
		}
		r.releases[fi.Fn] = append(r.releases[fi.Fn], fi.InterfaceReleases...)
		for _, t := range fi.Touches {
			if t.Field.PkgPath != r.pass.Pkg.Path() {
				continue
			}
			obj, ok := r.pass.Pkg.Scope().Lookup(t.Field.TypeName).(*types.TypeName)
			if !ok {
				continue
			}
			s := r.structs[obj.Name()]
			if s == nil {
				s = &structStats{obj: obj, fields: make(map[string]*fieldStats)}
				r.structs[obj.Name()] = s
			}
			f := s.fields[t.Field.FieldName]
			if f == nil {
				f = &fieldStats{name: t.Field.FieldName, v: t.Var}
				s.fields[f.name] = f
			}
			a := newAccess(t)
			f.accesses = append(f.accesses, a)
			r.byTouch[t] = a
			r.fieldOf[a] = f
		}
	}
}

// newAccess translates the locks at a touch into candidate guards.
func newAccess(t *lockset.Touch) *access {
	a := &access{touch: t, guards: make(map[guardID]heldGuard), maybe: make(map[guardID]bool)}
	for k, mode := range t.Locks {
		id, ok := guardOf(t, k)
		if !ok {
			a.unrelated = true
			continue
		}
		// Two keys can map to one guard only in odd code; keep the weaker.
		if prev, seen := a.guards[id]; !seen || mode < prev.mode {
			a.guards[id] = heldGuard{mode: mode, key: k}
		}
	}
	for k := range t.Maybe {
		if id, ok := guardOf(t, k); ok {
			a.maybe[id] = true
		} else {
			a.unrelated = true
		}
	}
	return a
}

// guardOf names the lock k relative to the struct that t accesses. It
// fails if the lock has no known relation to that struct, as for the
// mutex of another parameter.
func guardOf(t *lockset.Touch, k engine.LockKey) (guardID, bool) {
	switch {
	case t.BaseOK && k.SameRoot(t.Base):
		g := guardID{name: relativePath(t.Base.FieldPath, k.FieldPath)}
		// A lock reached through field f (e.g. f.mu when accessing f itself)
		// cannot guard f, because f must be read before locking f.mu.
		if g.name == t.Field.FieldName || strings.HasPrefix(g.name, t.Field.FieldName+".") {
			return guardID{}, false
		}
		if up := strings.Count(g.name, "^"); up > 0 {
			var ok bool
			g.scope, ok = touchScope(t, up)
			if !ok {
				return guardID{}, false
			}
		}
		return g, true
	case k.IsGlobal():
		return guardID{global: true, name: k.PkgPath + "." + k.String()}, true
	}
	return guardID{}, false
}

// touchScope identifies the enclosing-object path for an access that uses a
// lock up levels above its immediate struct. Inline fields use InlineFieldKey;
// pointer paths and unnamed/local enclosing structs walk up to the nearest
// named ancestor (or fall back to the global/anonymous root type) plus the
// field path.
func touchScope(t *lockset.Touch, up int) (engine.FieldKey, bool) {
	if key, ok := engine.InlineFieldKey(t.Addr, up); ok {
		return key, true
	}
	if !t.BaseOK {
		return engine.FieldKey{}, false
	}
	parts := splitPath(t.Base.FieldPath)
	if len(parts) < up {
		return engine.FieldKey{}, false
	}
	ownerLen := len(parts) - up
	for i := ownerLen; i >= 0; i-- {
		ownerType := rootTypeAt(t.Fn, t.Base, parts[:i])
		if ownerType == nil {
			continue
		}
		if ptr, ok := ownerType.Underlying().(*types.Pointer); ok {
			ownerType = ptr.Elem()
		}
		if named, ok := types.Unalias(ownerType).(*types.Named); ok {
			obj := named.Origin().Obj()
			if obj.Pkg() != nil {
				tailPath := strings.Join(parts[i:], ".") + "." + t.Field.FieldName
				if obj.Parent() == obj.Pkg().Scope() {
					return engine.FieldKey{PkgPath: obj.Pkg().Path(), TypeName: obj.Name(), FieldName: tailPath}, true
				}
				return engine.FieldKey{PkgPath: obj.Pkg().Path(), TypeName: "local:" + engine.Frame(t.Fn).String() + ":" + obj.Name(), FieldName: tailPath}, true
			}
		}
	}
	tailPath := strings.Join(parts, ".") + "." + t.Field.FieldName
	if t.Base.IsGlobal() {
		return engine.FieldKey{PkgPath: t.Base.PkgPath, TypeName: "global:" + t.Base.Symbol, FieldName: tailPath}, true
	}
	if rootType := rootTypeAt(t.Fn, t.Base, nil); rootType != nil {
		if ptr, ok := rootType.Underlying().(*types.Pointer); ok {
			rootType = ptr.Elem()
		}
		return engine.FieldKey{TypeName: "anon:" + types.TypeString(rootType, nil), FieldName: tailPath}, true
	}
	return engine.FieldKey{TypeName: "local:" + engine.Frame(t.Fn).String(), FieldName: tailPath}, true
}

func rootTypeAt(fn *ssa.Function, key engine.LockKey, path []string) types.Type {
	var t types.Type
	if key.IsGlobal() {
		if fn == nil || fn.Pkg == nil || fn.Pkg.Pkg == nil || key.PkgPath != fn.Pkg.Pkg.Path() {
			return nil
		}
		obj := fn.Pkg.Pkg.Scope().Lookup(key.Symbol)
		if obj == nil {
			return nil
		}
		t = obj.Type()
	} else {
		if fn == nil {
			return nil
		}
		fn = engine.Frame(fn)
		if key.ParamIdx >= len(fn.Params) {
			return nil
		}
		t = fn.Params[key.ParamIdx].Type()
	}
	for _, name := range path {
		field := engine.FieldNamed(engine.Deref(t), name)
		if field == nil {
			return nil
		}
		t = field.Type()
	}
	return t
}

// relativePath returns the path from the struct at field path base to the
// lock at field path lock, with one "^" for each step up.
func relativePath(base, lock string) string {
	b, l := splitPath(base), splitPath(lock)
	common := 0
	for common < len(b) && common < len(l) && b[common] == l[common] {
		common++
	}
	return strings.Repeat("^", len(b)-common) + strings.Join(l[common:], ".")
}

func splitPath(p string) []string {
	if p == "" {
		return nil
	}
	return strings.Split(p, ".")
}

type scopeMatch uint8

const (
	scopeDifferent scopeMatch = iota
	scopeSame
	scopeUnknown
)

func (g guardID) match(t *lockset.Touch) scopeMatch {
	if g.scope == (engine.FieldKey{}) {
		return scopeSame
	}
	key, ok := touchScope(t, strings.Count(g.name, "^"))
	if !ok {
		return scopeUnknown
	}
	if key == g.scope {
		return scopeSame
	}
	return scopeDifferent
}

func sameBase(a, b *lockset.Touch) bool {
	if a.BaseOK || b.BaseOK {
		return a.BaseOK && b.BaseOK && a.Base == b.Base
	}
	return a.Addr != nil && b.Addr != nil && sameAddrExpr(a.Addr.X, b.Addr.X)
}

// sameAddrExpr reports whether x and y are calculated from the same values in the same way.
func sameAddrExpr(x, y ssa.Value) bool {
	return x == y || samePart(x, y, make(map[[2]ssa.Value]bool))
}

// samePart is sameAddrExpr for two parts of the expressions. seen has the pairs of parts that
// the search already examined. Such a pair is the same: the first different pair ends the search.
func samePart(x, y ssa.Value, seen map[[2]ssa.Value]bool) bool {
	if x == y || seen[[2]ssa.Value{x, y}] {
		return true
	}
	seen[[2]ssa.Value{x, y}] = true
	switch a := x.(type) {
	case *ssa.Lookup:
		b, ok := y.(*ssa.Lookup)
		return ok && samePart(a.X, b.X, seen) && samePart(a.Index, b.Index, seen)
	case *ssa.IndexAddr:
		b, ok := y.(*ssa.IndexAddr)
		return ok && samePart(a.X, b.X, seen) && samePart(a.Index, b.Index, seen)
	case *ssa.FieldAddr:
		b, ok := y.(*ssa.FieldAddr)
		return ok && a.Field == b.Field && samePart(a.X, b.X, seen)
	case *ssa.UnOp:
		b, ok := y.(*ssa.UnOp)
		return ok && a.Op != token.ARROW && a.Op == b.Op && samePart(a.X, b.X, seen)
	case *ssa.BinOp:
		b, ok := y.(*ssa.BinOp)
		return ok && a.Op == b.Op && samePart(a.X, b.X, seen) && samePart(a.Y, b.Y, seen)
	case *ssa.Convert:
		b, ok := y.(*ssa.Convert)
		return ok && types.Identical(a.Type(), b.Type()) && samePart(a.X, b.X, seen)
	case *ssa.ChangeType:
		b, ok := y.(*ssa.ChangeType)
		return ok && types.Identical(a.Type(), b.Type()) && samePart(a.X, b.X, seen)
	case *ssa.Extract:
		b, ok := y.(*ssa.Extract)
		return ok && a.Index == b.Index && samePart(a.Tuple, b.Tuple, seen)
	case *ssa.Const:
		b, ok := y.(*ssa.Const)
		return ok && a.Value != nil && b.Value != nil && a.Value.ExactString() == b.Value.ExactString()
	}
	return false
}

func compareFieldKeys(a, b engine.FieldKey) int {
	return cmp.Or(cmp.Compare(a.PkgPath, b.PkgPath), cmp.Compare(a.TypeName, b.TypeName), cmp.Compare(a.FieldName, b.FieldName))
}

func compareGuards(a, b guardID) int {
	if a.global != b.global {
		if b.global {
			return -1
		}
		return 1
	}
	return cmp.Or(cmp.Compare(a.name, b.name), compareFieldKeys(a.scope, b.scope))
}

func (r *runner) inTestFile(pos token.Pos) bool {
	return strings.HasSuffix(r.prog.Position(pos).Filename, "_test.go")
}

// byPosition orders accesses by file name, line, and column. The order
// of token.Pos values is not stable: it follows the order in which the
// loader parsed the files, which changes from run to run.
func (r *runner) byPosition(a, b *access) int {
	p, q := r.prog.Position(a.touch.Pos), r.prog.Position(b.touch.Pos)
	return cmp.Or(cmp.Compare(p.Filename, q.Filename), cmp.Compare(p.Line, q.Line), cmp.Compare(p.Column, q.Column))
}

// sortedFields returns the fields of a struct in name order.
func (r *runner) sortedFields(s *structStats) []*fieldStats {
	var out []*fieldStats
	for _, name := range slices.Sorted(maps.Keys(s.fields)) {
		out = append(out, s.fields[name])
	}
	return out
}
