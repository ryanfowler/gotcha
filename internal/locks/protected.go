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

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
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
// data is shared at the access. There are two such cases:
//
//   - The access goes through a reference that the code read under the lock,
//     and the code released the lock since then.
//   - The access holds a different lock than the object that owns the data
//     uses for its writes.
//
// The analysis names data and locks by their declaration. It can thus
// follow data from one object to another, but it can mix up two objects of
// one type.
type protection struct {
	*runner
	infos map[*ssa.Function]*lockset.FuncInfo
	data  map[datum][]*dataAccess
	// aliased holds the locks that a field points to. Another field can
	// point to the same lock, so such a lock can have two names.
	aliased map[lockClass]bool
}

// checkProtectedData reports uses of data without its lock.
func (r *runner) checkProtectedData() {
	p := &protection{runner: r, infos: make(map[*ssa.Function]*lockset.FuncInfo), data: make(map[datum][]*dataAccess), aliased: make(map[lockClass]bool)}
	for _, fi := range r.locks.Funcs {
		p.infos[fi.Fn] = fi
	}
	for _, fi := range r.locks.Funcs {
		if !r.cfg.IncludeTests && (r.inTestFile(fi.Fn.Pos()) || r.inTestHelper(fi.Fn.Pos())) {
			continue
		}
		for _, b := range fi.Fn.Blocks {
			for _, instr := range b.Instrs {
				p.collectAccess(fi, instr)
			}
		}
	}
	for _, d := range slices.Sorted(maps.Keys(p.data)) {
		p.check(d)
	}
}

// inTestHelper reports whether pos is in a file such as
// activity_log_testing_util.go: only the tests of other packages use it.
func (r *runner) inTestHelper(pos token.Pos) bool {
	return strings.Contains(filepath.Base(r.pass.Fset.Position(pos).Filename), "_testing")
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
		a.private = fi.PrivateAt(base, instr)
		p.data[d] = append(p.data[d], a)
	}
	cell := func(addr ssa.Value, write bool) {
		if fa, ok := addr.(*ssa.FieldAddr); ok {
			d, ok := fieldDatum(fa)
			if !ok || isSyncPrimitive(fieldVarOf(fa).Type()) {
				return
			}
			key, _ := engine.ResolveFieldKey(fa)
			add(d, write, fa, p.originOf(fi, fa.X, nil), key.TypeName, fa.Pos())
		} else if g, ok := addr.(*ssa.Global); ok && g.Pkg == p.locks.Package {
			add(globalDatum(g), write, g, nil, "", instr.Pos())
		}
	}
	contents := func(m ssa.Value, write bool, pos token.Pos) {
		if o := p.originOf(fi, m, nil); o != nil {
			add(o.data+"[*]", write, m, o, "", pos)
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

func isMap(t types.Type) bool {
	_, ok := t.Underlying().(*types.Map)
	return ok
}

func fieldVarOf(fa *ssa.FieldAddr) *types.Var {
	return fa.X.Type().Underlying().(*types.Pointer).Elem().Underlying().(*types.Struct).Field(fa.Field)
}

// fieldDatum names the field that fa selects.
func fieldDatum(fa *ssa.FieldAddr) (datum, bool) {
	key, ok := engine.ResolveFieldKey(fa)
	if !ok {
		return "", false
	}
	return datum(fieldVarOf(fa).Pkg().Name() + "." + key.String()), true
}

func globalDatum(g *ssa.Global) datum { return datum(g.Pkg.Pkg.Name() + "." + g.Name()) }

// originOf returns the shared data that the reference v comes from, or
// nil. All the possible values of v must come from the same data.
func (p *protection) originOf(fi *lockset.FuncInfo, v ssa.Value, seen map[ssa.Value]bool) *origin {
	if seen[v] || len(seen) > 64 {
		return nil
	}
	if seen == nil {
		seen = make(map[ssa.Value]bool)
	}
	seen[v] = true
	defer delete(seen, v)
	element := func(m ssa.Value, at ssa.Instruction) *origin {
		o := p.originOf(fi, m, seen)
		if o == nil {
			return nil
		}
		return &origin{data: o.data + "[*]", at: at, in: fi, roots: append(slices.Clone(o.roots), o.data+"[*]")}
	}
	switch x := v.(type) {
	case *ssa.UnOp:
		if x.Op != token.MUL {
			return nil
		}
		switch a := x.X.(type) {
		case *ssa.FieldAddr:
			if d, ok := fieldDatum(a); ok {
				return &origin{data: d, at: x, in: fi, roots: []datum{d}}
			}
		case *ssa.Global:
			if a.Pkg == p.locks.Package {
				d := globalDatum(a)
				return &origin{data: d, at: x, in: fi, roots: []datum{d}}
			}
		case *ssa.IndexAddr:
			if _, ok := a.X.Type().Underlying().(*types.Slice); ok {
				return element(a.X, x)
			}
		case *ssa.Alloc:
			if val, ok := engine.SoleValue(a); ok {
				return p.originOf(fi, val, seen)
			}
		}
	case *ssa.FieldAddr: // a struct inside the object
		return p.originOf(fi, x.X, seen)
	case *ssa.ChangeType:
		return p.originOf(fi, x.X, seen)
	case *ssa.Lookup:
		return element(x.X, x)
	case *ssa.Extract:
		switch t := x.Tuple.(type) {
		case *ssa.Lookup:
			if x.Index == 0 {
				return element(t.X, t)
			}
		case *ssa.Next:
			if rng, ok := t.Iter.(*ssa.Range); ok && x.Index == 2 {
				return element(rng.X, t)
			}
		case *ssa.Call:
			return p.resultOrigin(t, x.Index, seen)
		}
	case *ssa.Call:
		return p.resultOrigin(x, 0, seen)
	case *ssa.Phi:
		var found *origin
		for _, e := range x.Edges {
			if c, ok := e.(*ssa.Const); (ok && c.IsNil()) || seen[e] {
				continue
			}
			o := p.originOf(fi, e, seen)
			if o == nil || (found != nil && found.data != o.data) {
				return nil
			}
			found = o
		}
		return found
	}
	return nil
}

// resultOrigin returns the origin of one result of a call.
func (p *protection) resultOrigin(call *ssa.Call, i int, seen map[ssa.Value]bool) *origin {
	callee := call.Call.StaticCallee()
	fi := p.infos[callee]
	if callee == nil || fi == nil {
		return nil
	}
	var found *origin
	for _, b := range callee.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || i >= len(ret.Results) {
			continue
		}
		if c, ok := ret.Results[i].(*ssa.Const); ok && c.IsNil() {
			continue
		}
		o := p.originOf(fi, ret.Results[i], seen)
		if o == nil || (found != nil && found.data != o.data) {
			return nil
		}
		found = o
	}
	return found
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
		t = p.pass.Pkg.Scope().Lookup(k.Symbol).Type()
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
			name = named.Obj().Name()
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

// guards returns the locks that each write to the data holds exclusively.
// It returns nil if no write is known to hold a lock.
func (p *protection) guards(d datum) (locks map[lockClass][]*dataAccess) {
	first := true
	for _, a := range p.data[d] {
		if !a.write || a.private {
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

// check reports the accesses to d that do not hold its lock, at most one for
// each function.
func (p *protection) check(d datum) {
	locks := p.guards(d)
	if len(locks) == 0 {
		return
	}
	seen := make(map[*ssa.Function]bool)
	for _, a := range p.data[d] {
		if a.private || seen[a.fi.Fn] {
			continue
		}
		for _, c := range slices.Sorted(maps.Keys(locks)) {
			if _, held := a.locks[c]; held || a.maybe[c] {
				continue
			}
			if rel := p.escaped(a, c); rel != nil {
				seen[a.fi.Fn] = true
				p.report(a, c, locks[c], rel)
				break
			}
			if p.wrongLock(a, c, locks) {
				seen[a.fi.Fn] = true
				p.report(a, c, locks[c], nil)
				break
			}
		}
	}
}

// escaped reports whether access a uses a reference that the code read
// under lock c, and the code released c before the access. It returns the
// origin of the reference.
func (p *protection) escaped(a *dataAccess, c lockClass) *origin {
	o := a.from
	if o == nil || p.waitsBefore(a.instr, o) {
		return nil
	}
	point, ok := o.in.PointAt(o.at)
	if !ok {
		return nil
	}
	// After it read the reference, the function may have taken a lock
	// that has no name, such as the lock of the object itself.
	if a.point.LocalUnknown && !(o.in == a.fi && point.LocalUnknown) {
		return nil
	}
	// The function that reads the reference takes the lock itself. Its
	// callers thus do not hold the lock.
	took := false
	for k := range point.Held.Acquired() {
		if kc, ok := p.class(o.in.Fn, k); ok && kc == c {
			took = true
		}
	}
	if !took {
		return nil
	}
	if p.takesOut(o) {
		return nil
	}
	return o
}

// takesOut reports whether the function that reads a reference also
// removes it from the shared data. The function can then own the data.
func (p *protection) takesOut(o *origin) bool {
	for _, root := range o.roots {
		for _, w := range p.data[root] {
			if w.write && engine.Frame(w.fi.Fn) == engine.Frame(o.in.Fn) {
				return true
			}
		}
	}
	return false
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

// ownLock reports whether write w holds lock c of the same object that it
// changes, and the object is not under construction.
func (p *protection) ownLock(w *dataAccess, c lockClass) bool {
	if strings.HasPrefix(w.fi.Fn.Name(), "Unmarshal") {
		return false
	}
	fa, ok := w.base.(*ssa.FieldAddr)
	if !ok {
		return false
	}
	base, ok := engine.ResolveLockKey(fa.X, w.fi.Fn)
	if !ok {
		return false
	}
	for k := range w.point.Locks {
		if kc, ok := p.class(w.fi.Fn, k); ok && kc == c && k.SameRoot(base) {
			return true
		}
	}
	return false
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
		if !p.ownLock(w, c) || w.point.LocalUnknown || (!w.certain && !ast.IsExported(engine.Frame(w.fi.Fn).Name())) {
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

// report reports access a, which does not hold lock c. ref is the reference
// that escaped from the lock, or nil if a holds a different lock.
func (p *protection) report(a *dataAccess, c lockClass, writes []*dataAccess, ref *origin) {
	if p.reported[a.pos] {
		return
	}
	p.reported[a.pos] = true
	verb := "read"
	if a.write {
		verb = "written"
	}
	w := writes[0]
	evidence := []report.Evidence{{Pos: w.pos, Label: fmt.Sprintf("written with %s held", c), Kind: report.StepConflict}}
	var how string
	if ref != nil {
		how = fmt.Sprintf("after the release of %s, through a reference that was read under that lock", c)
		evidence = append(evidence, report.Evidence{Pos: ref.at.Pos(), Label: fmt.Sprintf("the reference is read under %s here", c), Kind: report.StepConflict})
	} else {
		var held []string
		for _, l := range slices.Sorted(maps.Keys(a.locks)) {
			held = append(held, string(l))
		}
		how = fmt.Sprintf("with %s held, but not %s", strings.Join(held, " and "), c)
	}
	evidence = append(evidence, report.Evidence{Pos: a.pos, Label: fmt.Sprintf("%s without %s", verb, c), Kind: report.StepConflict})
	at := p.pass.Fset.Position(w.pos)
	f := report.Emit(p.pass, report.RuleProtectedData, a.pos,
		fmt.Sprintf("%s:%s", engine.Frame(a.fi.Fn).RelString(p.pass.Pkg), a.data),
		fmt.Sprintf("%s is %s %s; every known write holds %s (e.g. %s at %s:%d)", a.data, verb, how, c,
			engine.Frame(w.fi.Fn).Name(), filepath.Base(at.Filename), at.Line), evidence)
	f.Title = fmt.Sprintf("%s is %s without %s", a.data, verb, c)
	p.findings = append(p.findings, f)
}
