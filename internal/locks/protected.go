package locks

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/reach"
	"github.com/ryanfowler/gotcha/internal/report"
)

// datum names shared data by its declaration, for all instances: the
// field of a struct type, or a package variable. Each "[*]" stands for the
// elements of the map before it.
type datum string

// lockClass names a lock by its declaration, for all instances.
type lockClass string

// origin tells where a reference to shared data comes from.
type origin struct {
	data datum // the data that the reference points into
	// at is the access in function in that read the reference.
	at ssa.Instruction
	in *lockset.FuncInfo
	// roots are the containers on the way to the reference.
	roots []datum
	// localPkg is true when the root container is declared in the current package.
	localPkg bool
	// recv is the root receiver/object value in the caller's function, used to
	// distinguish accesses on the same receiver from a distinct instance.
	recv ssa.Value
	// fieldPath is the typed field path from recv (e.g. "conns", "inner.m").
	fieldPath string
	// guardLock is the lock class known to guard the read at `at` (populated
	// for imported protected-getter facts).
	guardLock lockClass
	// unlockAt is the instruction where lock protection ends (e.g. call site).
	unlockAt ssa.Instruction
	// shallow is true when the reference was obtained via a shallow copy
	// (e.g. maps.Clone/slices.Clone/copy) whose elements remain shared.
	shallow bool
	// foreignMutated is true when an imported fact proves the declaring
	// package mutates this data under guardLock.
	foreignMutated bool
}

// dataAccess is one read or write of shared data.
type dataAccess struct {
	fi      *lockset.FuncInfo
	instr   ssa.Instruction
	pos     token.Pos
	data    datum
	write   bool
	point   lockset.Point
	locks   map[lockClass]facts.LockMode // held for certain
	maybe   map[lockClass]bool           // held on some paths, or for some callers
	certain bool                         // locks and maybe name all the locks
	private bool                         // no other goroutine can see the object
	// from is the reference that the access goes through, if it comes
	// from shared data.
	from *origin
	own  string    // the struct type that declares the field, or ""
	base ssa.Value // the address or the map that the access uses
}

// protection finds the lock that protects each datum, and the accesses that
// do not hold that lock.
//
// Two accesses without a common lock are not enough for a report: the code
// can order them in another way. Thus the code itself must show that the
// data is shared at the access. There are three such cases:
//
//   - The access goes through a reference that the code read under the lock,
//     and the code released the lock since then.
//   - The access holds a different lock than the object that owns the data
//     uses for its writes.
//   - The access holds no lock, but another function takes the lock only to
//     read this data. The access and a write can run at the same time.
//
// The analysis names data and locks by their declaration. It can thus
// follow data from one object to another, but it can mix up two objects of
// one type.
type protection struct {
	*runner
	infos map[*ssa.Function]*lockset.FuncInfo
	sched *schedule
	data  map[datum][]*dataAccess
	byFn  map[*ssa.Function][]*dataAccess
	// aliased holds the locks that a field points to. Another field can
	// point to the same lock, so such a lock can have two names.
	aliased map[lockClass]bool
	// ways and entry keep the results of waysTo and heldAt.
	ways  map[wayKey]ways
	entry map[wayKey]lockState
	// declared keeps the results of declaredAs.
	declared map[*types.Named]*types.TypeName
}

// checkProtectedData reports uses of data without its lock. The rule
// map-use-after-unlock selects the uses of a map for which the code itself
// shows the defect.
func (r *runner) checkProtectedData() {
	sched := r.schedule()
	p := &protection{
		runner: r, infos: sched.infos, sched: sched,
		data:    make(map[datum][]*dataAccess),
		byFn:    make(map[*ssa.Function][]*dataAccess),
		aliased: make(map[lockClass]bool),
		ways:    make(map[wayKey]ways),
		entry:   make(map[wayKey]lockState),

		declared: make(map[*types.Named]*types.TypeName),
	}
	for _, fi := range r.locks.Funcs {
		if r.generated[r.pass.Fset.File(fi.Fn.Pos())] {
			continue
		}
		if !r.cfg.IncludeTests && (r.inTestFile(fi.Fn.Pos()) || r.inTestHelper(fi.Fn.Pos())) {
			continue
		}
		for _, b := range fi.Fn.Blocks {
			for _, instr := range b.Instrs {
				p.collectAccess(fi, instr)
			}
		}
	}
	for _, accesses := range p.byFn {
		p.addContext(accesses)
	}
	for _, d := range slices.Sorted(maps.Keys(p.data)) {
		p.checkMapUse(d)
	}
	if !p.cfg.wants(report.RuleProtectedData) {
		return
	}
	for _, d := range slices.Sorted(maps.Keys(p.data)) {
		p.check(d)
		p.checkWays(d)
	}
	if !p.cfg.enabled(report.RuleProtectedData) {
		return // the other checks make no claims
	}
	for _, d := range slices.Sorted(maps.Keys(p.data)) {
		p.checkReplaced(d)
	}
	for _, fi := range p.locks.Funcs {
		p.checkEarly(fi)
	}
	p.checkHandouts()
	p.checkSnapshots()
	p.checkPublished()
}

// addContext completes the accesses of one function with the things that
// its callers and its starter know.
func (p *protection) addContext(accesses []*dataAccess) {
	fn := accesses[0].fi.Fn
	inherited := make(map[lockClass]bool)
	p.sched.inherited(fn, func(starter *ssa.Function, k engine.LockKey) {
		if c, ok := p.class(starter, k); ok {
			inherited[c] = true
		}
	})
	owned := make(map[*ssa.Parameter]bool)
	for _, a := range accesses {
		maps.Copy(a.maybe, inherited)
		fa, ok := a.base.(*ssa.FieldAddr)
		if !ok {
			continue
		}
		if param, ok := fa.X.(*ssa.Parameter); ok && !a.private {
			if _, known := owned[param]; !known {
				owned[param] = p.handedOver(param)
			}
			a.private = owned[param]
		}
	}
}

// handedOver reports whether each caller owns the object that it passes as
// param: the object is new, or the caller took it out of the shared data.
func (p *protection) handedOver(param *ssa.Parameter) bool {
	fn := param.Parent()
	sites := p.sched.callers[fn]
	if len(sites) == 0 || len(p.sched.starts[fn]) > 0 || p.sched.calledFromOutside(fn) {
		return false
	}
	i := slices.Index(fn.Params, param)
	for _, site := range sites {
		call := site.Instr.Common()
		if call.IsInvoke() || i >= len(call.Args) {
			return false
		}
		fi := p.infos[site.Caller]
		if fi.PrivateAt(call.Args[i], site.Instr) {
			continue
		}
		if o := p.originOf(fi, call.Args[i], nil); o == nil || !p.takesOut(o) {
			return false
		}
	}
	return true
}

// generatedFiles returns the files that a program wrote. Such code, for
// example an encoder, leaves the locks to its callers.
func (r *runner) generatedFiles() map[*token.File]bool {
	out := make(map[*token.File]bool)
	for _, f := range r.pass.Files {
		if ast.IsGenerated(f) && !fromCgo(f) {
			out[r.pass.Fset.File(f.FileStart)] = true
		}
	}
	return out
}

// fromCgo reports whether cgo wrote f from a file of the package. The code is
// then the code of that file, which a person wrote. Such a file has the header
// of cgo and a line directive to the original file. A header of another
// program after the directive tells that a program wrote the original file
// too.
func fromCgo(f *ast.File) bool {
	cgo, line := false, false
	for _, group := range f.Comments {
		if group.Pos() > f.Package {
			break
		}
		for _, c := range group.List {
			switch {
			case strings.HasPrefix(c.Text, "// Code generated by cmd/cgo"):
				cgo = true
			case strings.HasPrefix(c.Text, "//line "):
				line = true
			case strings.HasPrefix(c.Text, "// Code generated ") && strings.HasSuffix(c.Text, " DO NOT EDIT."):
				return false
			}
		}
	}
	return cgo && line
}

// inTestHelper reports whether pos is in a file such as
// activity_log_testing_util.go: only the tests of other packages use it.
func (r *runner) inTestHelper(pos token.Pos) bool {
	name := filepath.Base(r.pass.Fset.Position(pos).Filename)
	return name == "testing.go" || strings.Contains(name, "_testing")
}

// collectAccess records the access that instr makes to shared data.
func (p *protection) collectAccess(fi *lockset.FuncInfo, instr ssa.Instruction) {
	add := func(d datum, write bool, base ssa.Value, from *origin, own string, pos token.Pos) {
		point, ok := fi.PointAt(instr)
		if !ok {
			return
		}
		a := &dataAccess{fi: fi, instr: instr, pos: pos, data: d, write: write, point: point, from: from, own: own, base: base,
			locks: make(map[lockClass]facts.LockMode), maybe: make(map[lockClass]bool), certain: !point.Unknown}
		for k, m := range point.Locks {
			if c, ok := p.class(fi.Fn, k); ok {
				a.locks[c] = max(a.locks[c], m)
			} else {
				a.certain = false
			}
		}
		for k := range point.Maybe {
			if c, ok := p.class(fi.Fn, k); ok {
				a.maybe[c] = true
			} else {
				a.certain = false
			}
		}
		a.private = fi.PrivateAt(base, instr) || write && p.beforePublish(a)
		p.data[d] = append(p.data[d], a)
		p.byFn[fi.Fn] = append(p.byFn[fi.Fn], a)
	}
	contents := func(m ssa.Value, write bool, pos token.Pos) {
		if o := p.originOf(fi, m, nil); o != nil {
			add(o.data+"[*]", write, m, o, "", pos)
		}
	}
	cell := func(addr ssa.Value, write bool) {
		if fa, ok := addr.(*ssa.FieldAddr); ok {
			d, ok := fieldDatum(fa)
			if !ok {
				return
			}
			fv := fieldVarOf(fa)
			if fv == nil || engine.IsSyncPrimitive(fv.Type()) {
				return
			}
			key, _ := engine.ResolveFieldKey(fa)
			add(d, write, fa, p.originOf(fi, fa.X, nil), key.TypeName, fa.Pos())
		} else if g, ok := addr.(*ssa.Global); ok && g.Pkg == p.locks.Package {
			add(globalDatum(g), write, g, nil, "", instr.Pos())
		} else if ia, ok := addr.(*ssa.IndexAddr); ok {
			if _, isSlice := ia.X.Type().Underlying().(*types.Slice); isSlice {
				contents(ia.X, write, ia.Pos())
			}
		}
	}
	switch x := instr.(type) {
	case *ssa.Store:
		cell(x.Addr, true)
	case *ssa.UnOp:
		if x.Op == token.MUL {
			cell(x.X, false)
		}
	case *ssa.MapUpdate:
		contents(x.Map, true, x.Pos())
	case *ssa.Lookup:
		if isMap(x.X.Type()) {
			contents(x.X, false, x.Pos())
		}
	case *ssa.Next:
		if rng, ok := x.Iter.(*ssa.Range); ok && isMap(rng.X.Type()) {
			contents(rng.X, false, rng.Pos())
		}
	case *ssa.Call:
		b, ok := x.Call.Value.(*ssa.Builtin)
		if ok && len(x.Call.Args) > 0 && isMap(x.Call.Args[0].Type()) {
			contents(x.Call.Args[0], b.Name() != "len", x.Pos())
		}
	}
}

// beforePublish reports whether write a changes an object before the function
// stores that object in shared data, or a new map that the function put in the
// place of the shared one. Other code can get the object only after the
// function releases the lock.
func (p *protection) beforePublish(a *dataAccess) bool {
	fa, isField := a.base.(*ssa.FieldAddr)
	if !isField && a.from == nil {
		return false
	}
	if isField && a.from != nil {
		return false // the object is already in shared data
	}
	after := false
	for _, b := range a.fi.Fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.MapUpdate:
				if isField && sameObject(x.Value, fa.X) && engine.MayPrecede(a.instr, x, nil) {
					after = true
				}
			case *ssa.Store:
				field, ok := x.Addr.(*ssa.FieldAddr)
				if !ok {
					continue
				}
				if isField {
					after = after || sameObject(x.Val, fa.X) && engine.MayPrecede(a.instr, x, nil)
					continue
				}
				d, ok := fieldDatum(field)
				if _, fresh := x.Val.(*ssa.MakeMap); ok && fresh && d == a.from.data && engine.Dominates(x, a.instr) {
					after = true
				}
			}
		}
	}
	return after
}

// sameObject reports whether pointer inner leads to the object behind outer, or
// to a struct inside that object.
func sameObject(outer, inner ssa.Value) bool {
	for {
		if outer == inner {
			return true
		}
		a, ok1 := outer.(*ssa.UnOp)
		b, ok2 := inner.(*ssa.UnOp)
		if ok1 && ok2 && a.Op == token.MUL && b.Op == token.MUL && a.X == b.X {
			return true // two loads of one variable
		}
		fa, ok := inner.(*ssa.FieldAddr)
		if !ok {
			return false
		}
		inner = fa.X
	}
}

func isMap(t types.Type) bool {
	_, ok := t.Underlying().(*types.Map)
	return ok
}

func fieldVarOf(fa *ssa.FieldAddr) *types.Var {
	v, _ := engine.FieldVar(fa)
	return v
}

// fieldDatum names the field that fa selects.
func fieldDatum(fa *ssa.FieldAddr) (datum, bool) {
	key, ok := engine.ResolveFieldKey(fa)
	if !ok {
		return "", false
	}
	fv := fieldVarOf(fa)
	if fv == nil || fv.Pkg() == nil {
		return "", false
	}
	return datum(fv.Pkg().Name() + "." + key.String()), true
}

func globalDatum(g *ssa.Global) datum { return datum(g.Pkg.Pkg.Name() + "." + g.Name()) }

// originFrame links a callee's origin resolution back to its call site so
// parameter-to-result pass-through helpers preserve shared-data provenance.
type originFrame struct {
	call   *ssa.Call
	caller *lockset.FuncInfo
	prev   *originFrame
	depth  int
}

type originVisit struct {
	v     ssa.Value
	frame *originFrame
}

// originOf returns the shared data that the reference v comes from, or
// nil. All the possible values of v must come from the same data.
func (p *protection) originOf(fi *lockset.FuncInfo, v ssa.Value, seen map[originVisit]bool) *origin {
	return p.originOfIn(fi, v, nil, seen)
}

func (p *protection) originOfIn(fi *lockset.FuncInfo, v ssa.Value, frame *originFrame, seen map[originVisit]bool) *origin {
	visit := originVisit{v: v, frame: frame}
	if seen[visit] || len(seen) > 64 {
		return nil
	}
	if seen == nil {
		seen = make(map[originVisit]bool)
	}
	seen[visit] = true
	defer delete(seen, visit)
	element := func(m ssa.Value, at ssa.Instruction) *origin {
		o := p.originOfIn(fi, m, frame, seen)
		shallow := false
		if o == nil && hasRefElem(m.Type()) {
			if src := shallowCopySource(m); src != nil {
				o = p.originOfIn(fi, src, frame, seen)
				shallow = true
			}
		}
		if o == nil {
			return nil
		}
		resAt, resIn := at, fi
		if o.in != fi || shallow {
			if point, ok := fi.PointAt(at); !ok || !point.Held.MayHold() {
				resAt, resIn = o.at, o.in
			}
		}
		return &origin{
			data:           o.data + "[*]",
			at:             resAt,
			in:             resIn,
			roots:          append(slices.Clone(o.roots), o.data+"[*]"),
			localPkg:       o.localPkg,
			recv:           o.recv,
			fieldPath:      o.fieldPath + "[*]",
			guardLock:      o.guardLock,
			unlockAt:       o.unlockAt,
			shallow:        o.shallow || shallow,
			foreignMutated: false,
		}
	}
	switch x := v.(type) {
	case *ssa.Parameter:
		if frame != nil && !frame.call.Call.IsInvoke() {
			if idx := slices.Index(fi.Fn.Params, x); idx >= 0 && idx < len(frame.call.Call.Args) {
				return p.originOfIn(frame.caller, frame.call.Call.Args[idx], frame.prev, seen)
			}
		}
	case *ssa.UnOp:
		if x.Op != token.MUL {
			return nil
		}
		switch a := x.X.(type) {
		case *ssa.FieldAddr:
			if d, ok := fieldDatum(a); ok {
				fv := fieldVarOf(a)
				localPkg := fv != nil && fv.Pkg() == p.pass.Pkg
				recv, fpath := resolveRecvAndPath(fi, a, frame)
				if frame != nil {
					if callerO := p.originOfIn(fi, a.X, frame, seen); callerO != nil && callerO.in != fi {
						if point, ok := fi.PointAt(x); !ok || !point.Held.MayHold() {
							return &origin{
								data:           d,
								at:             callerO.at,
								in:             callerO.in,
								roots:          append(slices.Clone(callerO.roots), d),
								localPkg:       callerO.localPkg && localPkg,
								recv:           callerO.recv,
								fieldPath:      joinFieldPath(callerO.fieldPath, fv.Name()),
								guardLock:      callerO.guardLock,
								unlockAt:       callerO.unlockAt,
								shallow:        callerO.shallow,
								foreignMutated: callerO.foreignMutated,
							}
						}
					}
				}
				return &origin{data: d, at: x, in: fi, roots: []datum{d}, localPkg: localPkg, recv: recv, fieldPath: fpath}
			}
		case *ssa.Global:
			if a.Pkg == p.locks.Package {
				d := globalDatum(a)
				return &origin{data: d, at: x, in: fi, roots: []datum{d}, localPkg: true}
			}
		case *ssa.IndexAddr:
			if _, ok := a.X.Type().Underlying().(*types.Slice); ok {
				return element(a.X, x)
			}
		case *ssa.Alloc:
			if val, ok := engine.SoleValue(a); ok {
				return p.originOfIn(fi, val, frame, seen)
			}
		}
	case *ssa.FieldAddr: // a struct inside the object
		return p.originOfIn(fi, x.X, frame, seen)
	case *ssa.ChangeType:
		return p.originOfIn(fi, x.X, frame, seen)
	case *ssa.MakeInterface:
		return p.originOfIn(fi, x.X, frame, seen)
	case *ssa.ChangeInterface:
		return p.originOfIn(fi, x.X, frame, seen)
	case *ssa.TypeAssert:
		// Only follow type assertions on containers declared in the current
		// package; foreign containers (e.g. container/list.Element.Value) hide
		// their removals from takesOut.
		if o := p.originOfIn(fi, x.X, frame, seen); o != nil && o.localPkg {
			return o
		}
		return nil
	case *ssa.Slice:
		return p.originOfIn(fi, x.X, frame, seen)
	case *ssa.Lookup:
		return element(x.X, x)
	case *ssa.Extract:
		switch t := x.Tuple.(type) {
		case *ssa.Lookup:
			if x.Index == 0 {
				return element(t.X, t)
			}
		case *ssa.TypeAssert:
			if x.Index == 0 {
				if o := p.originOfIn(fi, t.X, frame, seen); o != nil && o.localPkg {
					return o
				}
			}
		case *ssa.Next:
			if rng, ok := t.Iter.(*ssa.Range); ok && x.Index == 2 {
				return element(rng.X, t)
			}
		case *ssa.Call:
			return p.resultOriginIn(fi, t, x.Index, frame, seen)
		}
	case *ssa.Call:
		return p.resultOriginIn(fi, x, 0, frame, seen)
	case *ssa.Phi:
		var found *origin
		for _, e := range x.Edges {
			if c, ok := e.(*ssa.Const); (ok && c.IsNil()) || seen[originVisit{v: e, frame: frame}] {
				continue
			}
			o := p.originOfIn(fi, e, frame, seen)
			if o == nil || (found != nil && found.data != o.data) {
				return nil
			}
			found = o
		}
		return found
	}
	return nil
}

// resultOriginIn returns the origin of one result of a call.
func (p *protection) resultOriginIn(caller *lockset.FuncInfo, call *ssa.Call, i int, frame *originFrame, seen map[originVisit]bool) *origin {
	callee := staticCalleeOrigin(&call.Call)
	if callee == nil {
		return nil
	}
	fi := p.infos[callee]
	if fi == nil {
		// Foreign-package callee: consult imported LockSummary ReturnAlias facts.
		obj, ok := callee.Object().(*types.Func)
		if !ok {
			return nil
		}
		sum, ok := p.locks.ForeignSummary(obj)
		if !ok || len(sum.ReturnedAliases) == 0 {
			return nil
		}
		for _, ra := range sum.ReturnedAliases {
			if ra.ResultIdx != i {
				continue
			}
			// Pure argument-to-result pass-through (e.g. generic helper).
			if ra.GuardLock == "" && ra.FieldPath == "" && ra.ParamIdx >= 0 && ra.ParamIdx < len(call.Call.Args) {
				return p.originOfIn(caller, call.Call.Args[ra.ParamIdx], frame, seen)
			}
			// Protected getter returning a live reference read under GuardLock.
			if ra.GuardLock != "" && ra.Datum != "" {
				var recv ssa.Value
				if ra.ParamIdx >= 0 && ra.ParamIdx < len(call.Call.Args) {
					recv = mapToTopFrame(caller, call.Call.Args[ra.ParamIdx], frame)
				}
				return &origin{
					data:           datum(ra.Datum),
					at:             call,
					in:             caller,
					roots:          []datum{datum(ra.Datum)},
					localPkg:       false,
					recv:           recv,
					fieldPath:      ra.FieldPath,
					guardLock:      lockClass(ra.GuardLock),
					unlockAt:       call,
					shallow:        ra.Shallow,
					foreignMutated: ra.Mutated,
				}
			}
		}
		return nil
	}
	depth := 1
	if frame != nil {
		if frame.depth >= 4 {
			return nil
		}
		depth = frame.depth + 1
	}
	nextFrame := &originFrame{call: call, caller: caller, prev: frame, depth: depth}
	var found *origin
	for _, b := range callee.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || i >= len(ret.Results) || b == callee.Recover {
			continue
		}
		v := engine.ReturnedValue(ret, i)
		if c, ok := v.(*ssa.Const); ok && c.IsNil() {
			continue
		}
		o := p.originOfIn(fi, v, nextFrame, seen)
		if o == nil || (found != nil && found.data != o.data) {
			return nil
		}
		found = o
	}
	if found != nil && found.unlockAt == nil {
		cp := *found
		cp.unlockAt = call
		return &cp
	}
	return found
}

// hasRefElem reports whether a map or slice type has reference-typed elements
// (pointer, map, slice, or interface) so a shallow copy still shares elements.
func hasRefElem(t types.Type) bool {
	if t == nil {
		return false
	}
	var elem types.Type
	switch u := t.Underlying().(type) {
	case *types.Map:
		elem = u.Elem()
	case *types.Slice:
		elem = u.Elem()
	default:
		return false
	}
	switch elem.Underlying().(type) {
	case *types.Pointer, *types.Map, *types.Slice, *types.Interface:
		return true
	}
	return false
}

// shallowCopySource returns the source container if v was produced by a shallow
// copy (maps.Clone, slices.Clone, or make([]T, n) + copy(dst, src)).
func shallowCopySource(v ssa.Value) ssa.Value {
	switch x := v.(type) {
	case *ssa.Call:
		callee := x.Call.StaticCallee()
		if callee == nil || len(x.Call.Args) != 1 {
			return nil
		}
		orig := callee
		if o := callee.Origin(); o != nil {
			orig = o
		}
		if orig.Pkg == nil {
			return nil
		}
		path := orig.Pkg.Pkg.Path()
		name := orig.Name()
		if (path == "maps" || path == "slices") && name == "Clone" {
			return x.Call.Args[0]
		}
	case *ssa.MakeSlice:
		refs := x.Referrers()
		if refs == nil {
			return nil
		}
		var src ssa.Value
		for _, r := range *refs {
			call, ok := r.(*ssa.Call)
			if !ok {
				continue
			}
			b, ok := call.Call.Value.(*ssa.Builtin)
			if !ok || b.Name() != "copy" || len(call.Call.Args) != 2 || call.Call.Args[0] != x {
				continue
			}
			if src != nil && src != call.Call.Args[1] {
				return nil
			}
			src = call.Call.Args[1]
		}
		return src
	}
	return nil
}

func joinFieldPath(base, field string) string {
	if base == "" {
		return field
	}
	if field == "" {
		return base
	}
	return base + "." + field
}

func mapToTopFrame(fi *lockset.FuncInfo, v ssa.Value, frame *originFrame) ssa.Value {
	curFi := fi
	curV := v
	curFrame := frame
	for curFrame != nil {
		param, ok := curV.(*ssa.Parameter)
		if !ok || curFrame.call.Call.IsInvoke() {
			break
		}
		idx := slices.Index(curFi.Fn.Params, param)
		if idx < 0 || idx >= len(curFrame.call.Call.Args) {
			break
		}
		curV = curFrame.call.Call.Args[idx]
		curFi = curFrame.caller
		curFrame = curFrame.prev
	}
	return peelRecv(curV)
}

func peelRecv(v ssa.Value) ssa.Value {
	for range 8 {
		switch x := v.(type) {
		case *ssa.ChangeType:
			v = x.X
			continue
		case *ssa.MakeInterface:
			v = x.X
			continue
		case *ssa.ChangeInterface:
			v = x.X
			continue
		case *ssa.UnOp:
			if x.Op == token.MUL {
				if alloc, ok := x.X.(*ssa.Alloc); ok {
					if val, ok := engine.SoleValue(alloc); ok {
						v = val
						continue
					}
				}
			}
		}
		break
	}
	return v
}

func resolveRecvAndPath(fi *lockset.FuncInfo, fa *ssa.FieldAddr, frame *originFrame) (ssa.Value, string) {
	var parts []string
	cur := ssa.Value(fa)
	for range 8 {
		switch x := cur.(type) {
		case *ssa.FieldAddr:
			if fv := fieldVarOf(x); fv != nil {
				parts = append(parts, fv.Name())
			}
			cur = x.X
			continue
		case *ssa.UnOp:
			if x.Op == token.MUL {
				if _, isFA := x.X.(*ssa.FieldAddr); isFA {
					cur = x.X
					continue
				}
			}
		}
		break
	}
	slices.Reverse(parts)
	return mapToTopFrame(fi, cur, frame), strings.Join(parts, ".")
}

// class names the lock k of function fn by its declaration.
func (p *protection) class(fn *ssa.Function, k engine.LockKey) (lockClass, bool) {
	path := splitPath(k.FieldPath)
	var t types.Type
	name := ""
	if k.IsGlobal() {
		name = filepath.Base(k.PkgPath) + "." + k.Symbol
		if k.PkgPath != p.pass.Pkg.Path() || len(path) == 0 {
			return lockClass(strings.Join(append([]string{name}, path...), ".")), true
		}
		obj := p.pass.Pkg.Scope().Lookup(k.Symbol)
		if obj == nil {
			return "", false
		}
		t = obj.Type()
	} else {
		frame := engine.Frame(fn)
		if k.ParamIdx >= len(frame.Params) || len(path) == 0 {
			return "", false
		}
		t = frame.Params[k.ParamIdx].Type()
	}
	for _, step := range path {
		if ptr, ok := t.Underlying().(*types.Pointer); ok {
			t = ptr.Elem()
		}
		if named, ok := types.Unalias(t).(*types.Named); ok {
			name = p.declaredAs(named).Name()
			if pkg := named.Obj().Pkg(); pkg != nil {
				name = pkg.Name() + "." + name
			}
		}
		st, ok := t.Underlying().(*types.Struct)
		if !ok {
			return "", false
		}
		found := false
		for i := range st.NumFields() {
			if st.Field(i).Name() == step {
				t, found = st.Field(i).Type(), true
			}
		}
		if !found {
			return "", false
		}
		name += "." + step
	}
	if _, ok := t.Underlying().(*types.Pointer); ok {
		p.aliased[lockClass(name)] = true
	}
	return lockClass(name), true
}

// declaredAs returns the type whose declaration contains the struct of named.
// After
//
//	type devices Client
//
// a pointer to devices leads to the lock of a Client, under another name.
func (p *protection) declaredAs(named *types.Named) *types.TypeName {
	obj, known := p.declared[named]
	if !known {
		obj = p.findDeclaration(named)
		p.declared[named] = obj
	}
	return obj
}

func (p *protection) findDeclaration(named *types.Named) *types.TypeName {
	obj := named.Obj()
	st, ok := named.Underlying().(*types.Struct)
	if !ok || obj.Pkg() != p.pass.Pkg || st.NumFields() == 0 {
		return obj
	}
	first := st.Field(0).Pos()
	// The struct belongs to the last declaration before its first field.
	for _, name := range p.pass.Pkg.Scope().Names() {
		other, ok := p.pass.Pkg.Scope().Lookup(name).(*types.TypeName)
		if ok && !other.IsAlias() && other.Type().Underlying() == st && other.Pos() < first &&
			(obj.Pos() > first || other.Pos() > obj.Pos()) {
			obj = other
		}
	}
	return obj
}

// guards returns the locks that each write to the data holds exclusively.
// It returns nil if no write is known to hold a lock.
func (p *protection) guards(d datum) (locks map[lockClass][]*dataAccess) {
	first := true
	for _, a := range p.data[d] {
		if !a.write || a.private || beforeUse(a.base, a.instr) {
			continue
		}
		if !a.certain && len(a.locks) == 0 {
			continue // the write proves nothing
		}
		if first {
			first = false
			locks = make(map[lockClass][]*dataAccess)
			for c, m := range a.locks {
				if m == facts.LockExclusive {
					locks[c] = []*dataAccess{a}
				}
			}
			continue
		}
		for c := range locks {
			if a.locks[c] == facts.LockExclusive {
				locks[c] = append(locks[c], a)
			} else if a.certain || len(a.locks) > 0 {
				delete(locks, c)
			}
		}
	}
	return locks
}

// violation is an access that does not hold lock c, although write holds it.
type violation struct {
	*dataAccess
	c         lockClass
	write     *dataAccess
	witnesses []*dataAccess     // writers eligible for the whole-program claim
	how       string            // how the access relates to the lock
	evidence  []report.Evidence // why the lock protects the data at the access
}

func (p *protection) traceAt(pos token.Pos, format string, args ...any) {
	if p.cfg.TraceGuard != nil && pos.IsValid() {
		p.cfg.TraceGuard(p.pass.Fset.Position(pos), fmt.Sprintf(format, args...))
	}
}

// check reports the accesses to d that do not hold its lock. They are one
// defect, and thus one finding, with at most one place in each function.
func (p *protection) check(d datum) {
	locks := p.guards(d)
	if len(locks) == 0 {
		return
	}
	var found []violation
	seen := make(map[*ssa.Function]bool)
	for _, a := range p.data[d] {
		if a.private || seen[a.fi.Fn] || p.hasFinding(a) || a.write && beforeUse(a.base, a.instr) {
			continue
		}
		var silentReasons []string
		violated := false
		for _, c := range slices.Sorted(maps.Keys(locks)) {
			if _, held := a.locks[c]; held {
				if p.cfg.TraceGuard != nil {
					silentReasons = append(silentReasons, fmt.Sprintf("protected-data: %s silent (holds %s)", d, c))
				}
				continue
			}
			if a.maybe[c] {
				if p.cfg.TraceGuard != nil {
					silentReasons = append(silentReasons, fmt.Sprintf("protected-data: %s silent (may hold %s)", d, c))
				}
				continue
			}
			v, reason, ok := p.violates(a, c, locks)
			if ok {
				if why, ordered := p.ordered(a, c); ordered {
					reason, ok = why, false
				}
			}
			if ok {
				seen[a.fi.Fn] = true
				found = append(found, v)
				violated = true
				break
			} else if reason != "" && p.cfg.TraceGuard != nil {
				silentReasons = append(silentReasons, fmt.Sprintf("protected-data: %s silent (%s)", d, reason))
			}
		}
		if !violated {
			for _, r := range silentReasons {
				p.traceAt(a.pos, "%s", r)
			}
		}
	}
	if !p.cfg.enabled(report.RuleProtectedData) {
		// Each place has its own claim.
		for i := range found {
			p.report(found[i : i+1])
		}
	} else if len(found) > 0 {
		p.report(found)
	}
}

// violates reports whether the code shows that access a needs lock c.
func (p *protection) violates(a *dataAccess, c lockClass, locks map[lockClass][]*dataAccess) (violation, string, bool) {
	v := violation{dataAccess: a, c: c, write: locks[c][0], witnesses: p.data[a.data]}
	ref, escReason := p.escaped(a, c)
	if ref != nil {
		v.how = fmt.Sprintf("after the release of %s, through a reference that was read under that lock", c)
		v.evidence = []report.Evidence{{Pos: ref.at.Pos(), Label: fmt.Sprintf("the reference is read under %s here", c), Kind: report.StepConflict}}
		return v, "", true
	}
	if p.wrongLock(a, c, locks) {
		var held []string
		for _, l := range slices.Sorted(maps.Keys(a.locks)) {
			held = append(held, string(l))
		}
		v.how = fmt.Sprintf("with %s held, but not %s", strings.Join(held, " and "), c)
		return v, "", true
	}
	if writers, read := p.unlocked(a, c, locks[c]); len(writers) > 0 {
		v.write = writers[0]
		v.witnesses = writers
		v.how = "without a lock"
		v.evidence = []report.Evidence{{Pos: read.pos, Label: fmt.Sprintf("this function takes %s only to read the data", c)}}
		return v, "", true
	}
	return v, escReason, false
}

// escaped reports whether access a uses a reference that the code read
// under lock c, and the code released c before the access. It returns the
// origin of the reference, or a silence reason if suppressed.
func (p *protection) escaped(a *dataAccess, c lockClass) (*origin, string) {
	o := a.from
	if o == nil {
		return nil, ""
	}
	if p.waitsBefore(a.instr, o) {
		return nil, "ordered by wait before access"
	}
	// Imported protected-getter origin: the foreign getter acquired and released
	// o.guardLock before returning the live reference.
	if o.foreignMutated && o.guardLock == c {
		return o, ""
	}
	point, ok := o.in.PointAt(o.at)
	if !ok {
		return nil, ""
	}
	// After it read the reference, the function may have taken a lock
	// that has no name, such as the lock of the object itself.
	if a.point.LocalUnknown && !(o.in == a.fi && point.LocalUnknown) {
		return nil, "local unknown lock held"
	}
	// The function that reads the reference takes the lock itself. Its
	// callers thus do not hold the lock.
	if !p.takes(&dataAccess{fi: o.in, point: point}, c) {
		return nil, ""
	}
	if !p.canGuard(o.in.Fn, point, o.recv, c) {
		return nil, "the lock is that of a different object"
	}
	if p.takesOut(o) || (o.in != a.fi && p.takesOutIn(a.fi, o)) {
		return nil, "reference removed from container"
	}
	return o, ""
}

// takesOut reports whether the function that reads a reference (or a static
// local helper it calls) also removes it from the shared data. The function
// can then own the data.
func (p *protection) takesOut(o *origin) bool {
	return p.takesOutIn(o.in, o)
}

func (p *protection) takesOutIn(fi *lockset.FuncInfo, o *origin) bool {
	callees := make(map[*ssa.Function]bool)
	p.collectLocalCallees(fi, callees)
	originFrame := engine.Frame(fi.Fn)
	for _, root := range o.roots {
		for _, w := range p.data[root] {
			if !w.write {
				continue
			}
			wf := engine.Frame(w.fi.Fn)
			if wf == originFrame || callees[wf] {
				return true
			}
		}
	}
	return false
}

func (p *protection) collectLocalCallees(fi *lockset.FuncInfo, seen map[*ssa.Function]bool) {
	if fi == nil {
		return
	}
	for _, site := range fi.Calls {
		callee := staticCalleeOrigin(site.Instr.Common())
		if callee == nil {
			continue
		}
		cf := engine.Frame(callee)
		if seen[cf] {
			continue
		}
		cfi := p.infos[callee]
		if cfi == nil {
			continue
		}
		seen[cf] = true
		p.collectLocalCallees(cfi, seen)
	}
}

// waitsBefore reports whether the function waits for another goroutine
// before instr in every run. The other goroutine can then order the
// accesses. If o is not nil, only a wait after the read of the reference
// counts.
func (p *protection) waitsBefore(instr ssa.Instruction, o *origin) bool {
	for _, b := range instr.Parent().Blocks {
		for _, w := range b.Instrs {
			if !waits(w) {
				continue
			}
			if o != nil && o.at.Parent() == instr.Parent() {
				if engine.MayPrecede(o.at, w, nil) && engine.MayPrecede(w, instr, o.at) {
					return true
				}
			} else if engine.Dominates(w, instr) {
				return true
			}
		}
	}
	return false
}

func waits(instr ssa.Instruction) bool {
	switch x := instr.(type) {
	case *ssa.UnOp:
		return x.Op == token.ARROW
	case *ssa.Select:
		return x.Blocking
	case *ssa.Call:
		callee := x.Call.StaticCallee()
		return callee != nil && callee.Name() == "Wait"
	}
	return false
}

// hasFinding reports whether a has a finding: at the access, or at the field with
// the map or slice whose contents it uses.
func (p *protection) hasFinding(a *dataAccess) bool {
	fa, ok := a.field()
	return p.reported[a.pos] || ok && p.reported[fa.Pos()]
}

// guardField pairs the concrete lock with the path from its owner to
// the data. Only inline fields belong to an enclosing object by construction.
func (p *protection) guardField(a *dataAccess, c lockClass) (engine.FieldKey, engine.LockKey, bool) {
	fa, ok := a.field()
	if !ok {
		return engine.FieldKey{}, engine.LockKey{}, false
	}
	base, ok := engine.ResolveLockKey(fa.X, a.fi.Fn)
	if !ok {
		return engine.FieldKey{}, engine.LockKey{}, false
	}
	lock, ok := p.lockOf(a.fi.Fn, base, c)
	if !ok {
		return engine.FieldKey{}, engine.LockKey{}, false
	}
	up := strings.Count(relativePath(base.FieldPath, lock.FieldPath), "^")
	field, ok := engine.InlineFieldKey(fa, up)
	return field, lock, ok && field.PkgPath == p.pass.Pkg.Path()
}

// ownLock reports which field w changes under its own exclusive lock.
// Writes during unmarshalling may be initializing a private object.
func (p *protection) ownLock(w *dataAccess, c lockClass) (engine.FieldKey, bool) {
	if strings.HasPrefix(w.fi.Fn.Name(), "Unmarshal") {
		return engine.FieldKey{}, false
	}
	field, lock, ok := p.guardField(w, c)
	return field, ok && w.point.Locks[lock] == facts.LockExclusive
}

// wrongLock reports whether access a holds locks, but none that the writes
// hold, although the struct of the data has its own lock c.
func (p *protection) wrongLock(a *dataAccess, c lockClass, locks map[lockClass][]*dataAccess) bool {
	if len(a.locks) == 0 || a.own == "" || a.point.LocalUnknown || p.waitsBefore(a.instr, nil) {
		return false
	}
	if !strings.HasPrefix(string(c), p.pass.Pkg.Name()+"."+a.own+".") {
		return false
	}
	// Two names can be one lock.
	if p.aliased[c] {
		return false
	}
	for l := range a.locks {
		if p.aliased[l] {
			return false
		}
	}
	for g := range locks {
		if _, ok := a.locks[g]; ok || a.maybe[g] {
			return false
		}
	}
	// A caller can hold a lock that has no name in this function.
	if !a.certain && !ast.IsExported(engine.Frame(a.fi.Fn).Name()) && !p.startsWithoutLock(a.fi.Fn, "", nil) {
		return false
	}
	// The object must be shared: the function gets it from shared data,
	// or from its caller.
	if a.from == nil {
		if _, ok := engine.ResolveLockKey(a.base, a.fi.Fn); !ok {
			return false
		}
		// The caller can hold the lock of its own object.
		if !a.certain {
			return false
		}
	}
	// One write must run without any lock of the access.
	return slices.ContainsFunc(locks[c], func(w *dataAccess) bool {
		if _, ok := p.ownLock(w, c); !ok || w.point.LocalUnknown || (!w.certain && !ast.IsExported(engine.Frame(w.fi.Fn).Name()) && !p.startsWithoutLock(w.fi.Fn, "", nil)) {
			return false
		}
		for g := range a.locks {
			if _, ok := w.locks[g]; ok || w.maybe[g] {
				return false
			}
		}
		return true
	})
}

// unlocked reports whether access a holds no lock, although the code shows
// that lock c protects the data. It returns every eligible write that can run
// at the same time, and a read in a function that takes the lock only for that
// read.
func (p *protection) unlocked(a *dataAccess, c lockClass, writes []*dataAccess) (writers []*dataAccess, read *dataAccess) {
	if len(a.locks) > 0 || len(a.maybe) > 0 || a.point.LocalUnknown || p.waitsBefore(a.instr, nil) {
		return nil, nil
	}
	if a.from != nil && a.own == "" {
		// The lock can protect only the reference; see escaped.
		if load, ok := a.from.in.PointAt(a.from.at); !ok || load.Held.MayHold() {
			return nil, nil
		}
	}
	if !a.certain && !p.startsWithoutLock(a.fi.Fn, c, nil) {
		return nil, nil
	}
	scope, _, ok := p.guardField(a, c)
	if !ok {
		return nil, nil
	}
	seen := make(map[*dataAccess]bool)
	for _, r := range p.data[a.data] {
		if !p.lockedRead(r, c, scope) {
			continue
		}
		// The lock can be there for a goroutine of the package only. Such a
		// read does not show that other code calls the functions of the
		// package at the same time.
		outside := p.sched.roots(r.instr, fromOutside)
		for _, w := range writes {
			if seen[w] {
				continue
			}
			if field, ok := p.ownLock(w, c); !ok || field != scope || setOnce(w) {
				continue
			}
			if p.sched.parallel(w.instr, a.instr, len(outside) > 0) {
				seen[w] = true
				writers = append(writers, w)
				if read == nil {
					read = r
				}
			}
		}
	}
	return writers, read
}

// startsWithoutLock reports whether fn starts with no lock held, although
// some of its callers are not known. Other code that calls an exported
// function does not know the locks of the package. With a lock class c, a
// function that takes c itself also starts without it.
func (p *protection) startsWithoutLock(fn *ssa.Function, c lockClass, seen map[*ssa.Function]bool) bool {
	if seen[fn] {
		return true
	}
	if seen == nil {
		seen = make(map[*ssa.Function]bool)
	}
	seen[fn] = true
	if c != "" && p.takesFirst(fn, c) {
		return true
	}
	known := len(p.sched.starts[fn]) > 0
	for _, site := range p.sched.callers[fn] {
		if p.inTestFile(site.Caller.Pos()) {
			continue
		}
		if site.Held.MayHold() || !p.startsWithoutLock(site.Caller, c, seen) {
			return false
		}
		known = true
	}
	if known {
		return true
	}
	if fn.Parent() == nil {
		return ast.IsExported(fn.Name())
	}
	return keptInField(fn)
}

// keptInField reports whether the code only stores closure fn in fields,
// such as a callback of tls.Config. If the code passes the closure to a call
// or returns it, another function can run it with a lock held.
func keptInField(fn *ssa.Function) bool {
	kept := false
	for _, b := range fn.Parent().Blocks {
		for _, instr := range b.Instrs {
			mc, ok := instr.(*ssa.MakeClosure)
			if !ok || mc.Fn != fn {
				continue
			}
			for _, use := range *mc.Referrers() {
				store, ok := use.(*ssa.Store)
				if !ok {
					return false
				}
				if _, ok := store.Addr.(*ssa.FieldAddr); !ok {
					return false
				}
				kept = true
			}
		}
	}
	return kept
}

// setOnce reports whether write w runs only if the data has no value yet. A
// reader that saw the value then sees no more changes.
func setOnce(w *dataAccess) bool {
	return onlyIfZero(w.instr, func(fa *ssa.FieldAddr) bool {
		field, ok := fieldDatum(fa)
		return ok && field == w.data
	})
}

// onlyIfZero reports whether at runs only if a field that isField accepts has
// its zero value.
func onlyIfZero(at ssa.Instruction, isField func(*ssa.FieldAddr) bool) (once bool) {
	engine.Conditions(at, func(branch *ssa.If, holds bool) {
		cmp, ok := branch.Cond.(*ssa.BinOp)
		if !ok || cmp.Op != token.EQL && cmp.Op != token.NEQ || holds != (cmp.Op == token.EQL) {
			return
		}
		zero, ok := cmp.Y.(*ssa.Const)
		if !ok || !isZero(zero) {
			return
		}
		x := cmp.X
		if call, ok := x.(*ssa.Call); ok { // len(s.id) == 0
			if b, ok := call.Call.Value.(*ssa.Builtin); ok && b.Name() == "len" {
				x = call.Call.Args[0]
			}
		}
		if load, ok := x.(*ssa.UnOp); ok && load.Op == token.MUL {
			if fa, ok := load.X.(*ssa.FieldAddr); ok {
				once = once || isField(fa)
			}
		}
	})
	return once
}

func isZero(c *ssa.Const) bool {
	return c.Value == nil || c.Value.ExactString() == `""` || c.Value.ExactString() == "0"
}

// lockedRead reports whether the function of r takes lock c only to read the
// data of r.
func (p *protection) lockedRead(r *dataAccess, c lockClass, scope engine.FieldKey) bool {
	if r.write || r.locks[c] == facts.LockNone {
		return false
	}
	field, lock, ok := p.guardField(r, c)
	if !ok || field != scope || !r.point.Held.Acquired()[lock] {
		return false
	}
	return !slices.ContainsFunc(p.byFn[r.fi.Fn], func(o *dataAccess) bool {
		if _, held := o.locks[c]; !held {
			return false
		}
		// To read the contents, the function also loads the reference.
		if o.write || o.data != r.data && o.data+"[*]" != r.data {
			return true
		}
		of, _, ok := p.guardField(o, c)
		return !ok || of != scope
	})
}

// takes reports whether the function of a itself took lock c before a.
func (p *protection) takes(a *dataAccess, c lockClass) bool {
	for k := range a.point.Held.Acquired() {
		if kc, ok := p.class(a.fi.Fn, k); ok && kc == c {
			return true
		}
	}
	return false
}

// maxPlaces is the maximum number of other places that a finding lists.
const maxPlaces = 10

// report reports one finding for violations of the same data. The first one is
// the place of the finding, and the others are evidence.
func (p *protection) report(found []violation) {
	v := found[0]
	evidence := []report.Evidence{{Pos: v.write.pos, Label: fmt.Sprintf("written with %s held", v.c), Kind: report.StepConflict}}
	evidence = append(evidence, v.evidence...)
	for i, o := range found {
		p.reported[o.pos] = true
		if i <= maxPlaces {
			evidence = append(evidence, report.Evidence{Pos: o.pos, Label: fmt.Sprintf("%s without %s", o.verb(), o.c), Kind: report.StepConflict})
		}
	}
	more := ""
	if n := len(found) - 1; n == 1 {
		more = "; 1 other function does the same"
	} else if n > 1 {
		more = fmt.Sprintf("; %d other functions do the same", n)
	}
	about, ok := p.settles(report.RuleProtectedData, p.claimWith(v.dataAccess, v.witnesses))
	if !ok {
		return
	}
	at := p.pass.Fset.Position(v.write.pos)
	f := report.Emit(p.pass, report.RuleProtectedData, v.pos,
		fmt.Sprintf("%s:%s", engine.Frame(v.fi.Fn).RelString(p.pass.Pkg), v.data),
		fmt.Sprintf("%s is %s %s; every known write holds %s (e.g. %s at %s:%d)%s", v.data, v.verb(), v.how, v.c,
			engine.Frame(v.write.fi.Fn).Name(), filepath.Base(at.Filename), at.Line, more), evidence)
	f.Title = fmt.Sprintf("%s is %s without %s", v.data, v.verb(), v.c)
	p.findings = append(p.findings, claim.Of(f, about))
	p.traceAt(v.pos, "protected-data: %s reported (%s)", v.data, v.how)
}

// claim states that access a runs while other code writes the same data. It
// returns nil if the code does not name the object of a.
func (p *protection) claim(a *dataAccess) *claim.Claim {
	return p.claimWith(a, p.data[a.data])
}

func (p *protection) claimWith(a *dataAccess, writes []*dataAccess) *claim.Claim {
	use, ok := engine.ResolveLockKey(a.object(), a.fi.Fn)
	if !ok {
		return nil
	}
	c := &claim.Claim{Use: claim.Access{Place: claim.PlaceAt(a.fi.Fn, use), Write: a.write, Ordered: p.ordersData(a)}}
	for _, w := range writes {
		if !w.write || w.private || setOnce(w) {
			continue
		}
		if object, ok := engine.ResolveLockKey(w.object(), w.fi.Fn); ok {
			c.Changes = append(c.Changes, claim.Access{Place: claim.PlaceAt(w.fi.Fn, object), Write: true})
		}
	}
	for _, w := range p.data[a.data] {
		if w.write && !w.private {
			c.Writers = append(c.Writers, claim.FuncID(w.fi.Fn))
		}
	}
	if len(c.Changes) == 0 {
		return nil
	}
	return c
}

// ordersData is ordersUse for an access to data.
func (p *protection) ordersData(a *dataAccess) bool {
	if fa, ok := a.field(); ok {
		if key, ok := engine.ResolveFieldKey(fa); ok && p.structs[key.TypeName] != nil && p.structs[key.TypeName].fields[key.FieldName] != nil {
			for _, same := range p.structs[key.TypeName].fields[key.FieldName].accesses {
				if same.touch.At() == a.instr {
					return p.ordersUse(same)
				}
			}
		}
	}
	return reach.WaitsBefore(a.instr)
}

func (a *dataAccess) verb() string {
	if a.write {
		return "written"
	}
	return "read"
}
