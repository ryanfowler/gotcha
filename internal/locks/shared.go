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

// This file finds changes to an object that other code already has.
//
// A lock or an atomic variable often protects a reference, and the object
// behind the reference must then stay as it is: a writer makes a copy,
// changes the copy, and stores it in the place of the old object. The two
// checks below find a writer that changes the shared object itself.

// handout is an exported function that gives its callers a reference to
// shared data, and releases the lock of the data when it returns.
type handout struct {
	fn *ssa.Function
	at *ssa.Return
	c  lockClass
	t  types.Type // of the reference
}

// checkHandouts reports writes to an object that an exported function
// returns, as in
//
//	func (s *State) Service(id string) *Service {
//		s.mu.Lock()
//		defer s.mu.Unlock()
//		return s.services[id]
//	}
//
//	func (s *State) sync(id string) {
//		s.mu.Lock()
//		defer s.mu.Unlock()
//		s.services[id].Tags = nil
//	}
//
// The writer holds the lock, but a caller of Service reads the object
// without it.
func (p *protection) checkHandouts() {
	handouts := p.handouts()
	if len(handouts) == 0 {
		return
	}
	// All the writes to one object are one defect.
	seen := make(map[datum]bool)
	for _, d := range slices.Sorted(maps.Keys(p.data)) {
		for _, w := range p.data[d] {
			if h, ok := p.changesHandout(w, handouts); ok && !seen[w.from.data] {
				seen[w.from.data] = true
				p.reportHandout(w, h)
			}
		}
	}
}

// handouts returns the exported functions that return a reference to shared
// data, by the data.
func (p *protection) handouts() map[datum][]handout {
	out := make(map[datum][]handout)
	for _, fi := range p.locks.Funcs {
		if !p.calledByOthers(fi.Fn) {
			continue
		}
		for _, b := range fi.Fn.Blocks {
			ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
			if !ok || b == fi.Fn.Recover {
				continue
			}
			for i := range ret.Results {
				v := engine.ReturnedValue(ret, i)
				if !isReference(v.Type()) {
					continue
				}
				o := p.originOf(fi, v, nil)
				if o == nil || o.in != fi || p.takesOut(o) || isRegistry(o) {
					continue
				}
				point, ok := fi.PointAt(o.at)
				if !ok {
					continue
				}
				for k := range point.Held.Acquired() {
					if c, ok := p.class(fi.Fn, k); ok {
						out[o.data] = append(out[o.data], handout{fn: fi.Fn, at: ret, c: c, t: v.Type()})
					}
				}
			}
		}
	}
	return out
}

// calledByOthers reports whether code of another package can call fn and
// knows nothing about the locks of this package.
func (p *protection) calledByOthers(fn *ssa.Function) bool {
	if fn.Parent() != nil || !ast.IsExported(fn.Name()) || p.inTestFile(fn.Pos()) || p.inTestHelper(fn.Pos()) {
		return false
	}
	if recv := fn.Signature.Recv(); recv != nil {
		t := recv.Type()
		if ptr, ok := t.(*types.Pointer); ok {
			t = ptr.Elem()
		}
		named, ok := t.(*types.Named)
		return ok && named.Obj().Exported()
	}
	return true
}

// isReference reports whether a value of type t shares its contents with a
// copy of the value. A slice does too, but a writer seldom changes the
// elements that a reader has.
func isReference(t types.Type) bool {
	switch t.Underlying().(type) {
	case *types.Pointer, *types.Map:
		return true
	}
	return false
}

// isRegistry reports whether the shared data is in a package variable. Such
// data is often a registry that only init functions fill.
func isRegistry(o *origin) bool {
	return len(o.roots) > 0 && !strings.Contains(strings.TrimPrefix(string(o.roots[0]), o.in.Fn.Pkg.Pkg.Name()+"."), ".")
}

// changesHandout reports whether write w changes an object that a function
// hands out, in a part that the callers of the function can read.
func (p *protection) changesHandout(w *dataAccess, handouts map[datum][]handout) (handout, bool) {
	if !w.write || w.private || w.from == nil || p.reported[w.pos] || p.takesOut(w.from) {
		return handout{}, false
	}
	object := w.base
	if fa, ok := w.base.(*ssa.FieldAddr); ok {
		if !fieldVarOf(fa).Exported() {
			return handout{}, false
		}
		object = fa.X
	}
	for _, h := range handouts[w.from.data] {
		// The reference can lead to another part of the object, such as an
		// inner struct.
		if !types.Identical(object.Type(), h.t) {
			continue
		}
		// A lock without a name can be the lock of the object, which its
		// readers also take.
		if w.locks[h.c] == facts.LockExclusive && !w.point.LocalUnknown {
			return h, true
		}
	}
	return handout{}, false
}

func (p *protection) reportHandout(w *dataAccess, h handout) {
	at := p.pass.Fset.Position(h.at.Pos())
	p.emitShared(w.fi.Fn, w.pos, string(w.data),
		fmt.Sprintf("%s is written with %s held, but %s returns the same object at %s:%d, and its callers read it without the lock; change a copy and store the copy",
			w.data, h.c, h.fn.Name(), filepath.Base(at.Filename), at.Line),
		fmt.Sprintf("%s is written after other code got the object", w.data),
		[]report.Evidence{
			{Pos: h.at.Pos(), Label: fmt.Sprintf("%s returns a reference to the object", h.fn.Name()), Kind: report.StepConflict},
			{Pos: w.pos, Label: "the object is written here", Kind: report.StepConflict},
		})
}

// snapshotUse is an access to a part of an object that the code loaded from
// an atomic variable.
type snapshotUse struct {
	fi    *lockset.FuncInfo
	instr ssa.Instruction
	pos   token.Pos
	path  string // the atomic variable and the way from it to the part
	write bool
	point lockset.Point
}

// checkSnapshots reports writes to an object that the code loaded from an
// atomic.Value or an atomic.Pointer, as in
//
//	cfg := s.config.Load()
//	cfg.Debug = true
//
// if another function loads the object and reads the same part.
func (p *protection) checkSnapshots() {
	reads, writes := make(map[string][]snapshotUse), make(map[string][]snapshotUse)
	for _, fi := range p.locks.Funcs {
		if !p.cfg.IncludeTests && (p.inTestFile(fi.Fn.Pos()) || p.inTestHelper(fi.Fn.Pos())) {
			continue
		}
		for _, b := range fi.Fn.Blocks {
			for _, instr := range b.Instrs {
				if u, ok := p.snapshotUse(fi, instr); ok {
					if u.write {
						writes[u.path] = append(writes[u.path], u)
					} else {
						reads[u.path] = append(reads[u.path], u)
					}
				}
			}
		}
	}
	for _, path := range slices.Sorted(maps.Keys(writes)) {
		for _, w := range writes[path] {
			i := slices.IndexFunc(reads[path], func(r snapshotUse) bool { return p.apart(w, r) })
			if i < 0 || p.reported[w.pos] {
				continue
			}
			r := reads[path][i]
			at := p.pass.Fset.Position(r.pos)
			source, _, _ := strings.Cut(path, "!")
			p.emitShared(w.fi.Fn, w.pos, source,
				fmt.Sprintf("an object that %s publishes is changed in place, and %s reads the same part at %s:%d without a common lock; change a copy and store the copy",
					source, engine.Frame(r.fi.Fn).Name(), filepath.Base(at.Filename), at.Line),
				fmt.Sprintf("an object that %s publishes is changed in place", source),
				[]report.Evidence{
					{Pos: r.pos, Label: "the object is read here", Kind: report.StepConflict},
					{Pos: w.pos, Label: "the object is written here", Kind: report.StepConflict},
				})
			break
		}
	}
}

// apart reports whether two functions make the accesses, and no lock can
// order them: at least one of them holds no lock.
func (p *protection) apart(w, r snapshotUse) bool {
	return engine.Frame(w.fi.Fn) != engine.Frame(r.fi.Fn) && (p.holdsNone(w) || p.holdsNone(r))
}

func (p *protection) holdsNone(u snapshotUse) bool {
	return len(u.point.Locks) == 0 && len(u.point.Maybe) == 0 && !u.point.LocalUnknown &&
		(!u.point.Unknown || p.startsWithoutLock(u.fi.Fn, "", nil))
}

// snapshotUse returns the access that instr makes to an object from an
// atomic variable.
func (p *protection) snapshotUse(fi *lockset.FuncInfo, instr ssa.Instruction) (snapshotUse, bool) {
	var base ssa.Value
	var part string
	write := false
	field := func(addr ssa.Value) {
		if fa, ok := addr.(*ssa.FieldAddr); ok && !engine.IsSyncPrimitive(fieldVarOf(fa).Type()) {
			base, part = fa.X, "."+fieldVarOf(fa).Name()
		}
	}
	element := func(m ssa.Value) {
		if isMap(m.Type()) {
			base, part = m, "[*]"
		}
	}
	pos := instr.Pos()
	switch x := instr.(type) {
	case *ssa.Store:
		write = true
		field(x.Addr)
	case *ssa.UnOp:
		if x.Op == token.MUL {
			field(x.X)
		}
	case *ssa.MapUpdate:
		write = true
		element(x.Map)
	case *ssa.Lookup:
		element(x.X)
	case *ssa.Next:
		if rng, ok := x.Iter.(*ssa.Range); ok {
			element(rng.X)
			pos = rng.Pos()
		}
	case *ssa.Call:
		if b, ok := x.Call.Value.(*ssa.Builtin); ok && b.Name() == "delete" {
			write = true
			element(x.Call.Args[0])
		}
	}
	if base == nil {
		return snapshotUse{}, false
	}
	path, ok := p.snapshotPath(base, 0)
	if !ok {
		return snapshotUse{}, false
	}
	point, ok := fi.PointAt(instr)
	return snapshotUse{fi: fi, instr: instr, pos: pos, path: path + part, write: write, point: point}, ok
}

// maxSnapshotDepth limits the steps between an atomic variable and a part.
const maxSnapshotDepth = 12

// snapshotPath names the object behind v by the atomic variable that it
// comes from. The text after "!" is the way from the variable to the object.
func (p *protection) snapshotPath(v ssa.Value, depth int) (string, bool) {
	if depth > maxSnapshotDepth {
		return "", false
	}
	next := func(v ssa.Value, part string) (string, bool) {
		path, ok := p.snapshotPath(v, depth+1)
		return path + part, ok
	}
	switch x := v.(type) {
	case *ssa.TypeAssert:
		return next(x.X, "")
	case *ssa.ChangeType:
		return next(x.X, "")
	case *ssa.Extract:
		switch t := x.Tuple.(type) {
		case *ssa.TypeAssert:
			if x.Index == 0 {
				return next(t.X, "")
			}
		case *ssa.Lookup:
			if x.Index == 0 {
				return next(t.X, "[*]")
			}
		}
	case *ssa.Lookup:
		return next(x.X, "[*]")
	case *ssa.FieldAddr:
		return next(x.X, "."+fieldVarOf(x).Name())
	case *ssa.UnOp:
		if x.Op != token.MUL {
			return "", false
		}
		switch a := x.X.(type) {
		case *ssa.FieldAddr:
			return next(a, "*")
		case *ssa.Alloc:
			if val, ok := engine.SoleValue(a); ok {
				return next(val, "")
			}
		}
	case *ssa.Call:
		if variable, ok := p.atomicLoad(x); ok {
			return variable + "!", true
		}
		// A function of the package that returns the loaded object.
		callee := x.Call.StaticCallee()
		if callee == nil || p.infos[callee] == nil || callee.Signature.Results().Len() != 1 {
			return "", false
		}
		found := ""
		for _, b := range callee.Blocks {
			ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
			if !ok || b == callee.Recover {
				continue
			}
			path, ok := next(engine.ReturnedValue(ret, 0), "")
			if !ok || found != "" && found != path {
				return "", false
			}
			found = path
		}
		return found, found != ""
	}
	return "", false
}

// atomicLoad returns the name of the variable that a call of the Load
// method of atomic.Value or atomic.Pointer reads.
func (p *protection) atomicLoad(call *ssa.Call) (string, bool) {
	callee := call.Call.StaticCallee()
	if callee == nil || callee.Name() != "Load" || len(call.Call.Args) != 1 {
		return "", false
	}
	ptr, ok := call.Call.Args[0].Type().(*types.Pointer)
	if !ok {
		return "", false
	}
	named, ok := ptr.Elem().(*types.Named)
	if !ok || named.Obj().Pkg() == nil || named.Obj().Pkg().Path() != "sync/atomic" ||
		named.Obj().Name() != "Value" && named.Obj().Name() != "Pointer" {
		return "", false
	}
	switch a := call.Call.Args[0].(type) {
	case *ssa.FieldAddr:
		d, ok := fieldDatum(a)
		return string(d), ok
	case *ssa.Global:
		return string(globalDatum(a)), true
	}
	return "", false
}

// emitShared reports a write to an object that other code has.
func (p *protection) emitShared(fn *ssa.Function, pos token.Pos, what, msg, title string, evidence []report.Evidence) {
	p.reported[pos] = true
	f := report.Emit(p.pass, report.RuleProtectedData, pos,
		fmt.Sprintf("%s:%s", engine.Frame(fn).RelString(p.pass.Pkg), what), msg, evidence)
	f.Title = title
	p.findings = append(p.findings, f)
}
