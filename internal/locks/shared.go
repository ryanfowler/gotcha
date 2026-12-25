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
				if o == nil || p.takesOut(o) || (o.in != fi && p.takesOutIn(fi, o)) || isRegistry(o) {
					continue
				}
				point, ok := o.in.PointAt(o.at)
				if !ok {
					continue
				}
				var retHeldClasses map[lockClass]bool
				if o.in != fi {
					if rp, ok := fi.PointAt(ret); ok {
						retHeldClasses = make(map[lockClass]bool)
						for rk := range rp.Held.Acquired() {
							if rc, ok := p.class(fi.Fn, rk); ok {
								retHeldClasses[rc] = true
							}
						}
						for rk := range rp.Locks {
							if rc, ok := p.class(fi.Fn, rk); ok {
								retHeldClasses[rc] = true
							}
						}
					}
				}
				for k := range point.Held.Acquired() {
					if o.in != fi && p.holdsAtReturn(o.in, k) {
						continue
					}
					if c, ok := p.class(o.in.Fn, k); ok && !retHeldClasses[c] {
						out[o.data] = append(out[o.data], handout{fn: fi.Fn, at: ret, c: c, t: v.Type()})
					}
				}
			}
		}
	}
	return out
}

// holdsAtReturn reports whether fi returns while still holding local lock k.
func (p *protection) holdsAtReturn(fi *lockset.FuncInfo, k engine.LockKey) bool {
	for _, b := range fi.Fn.Blocks {
		if len(b.Instrs) == 0 || b == fi.Fn.Recover {
			continue
		}
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok {
			continue
		}
		if rp, ok := fi.PointAt(ret); ok && rp.Held.MustLocal(k) {
			return true
		}
	}
	return false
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
		if fv := fieldVarOf(fa); fv == nil || !fv.Exported() {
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
	base  ssa.Value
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
			if p.claimedByCAS(w) {
				continue
			}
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
		if fa, ok := addr.(*ssa.FieldAddr); ok {
			if fv := fieldVarOf(fa); fv != nil && !engine.IsSyncPrimitive(fv.Type()) {
				base, part = fa.X, "."+fv.Name()
			}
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
	path, ok := p.snapshotPath(base, nil, 0)
	if !ok {
		return snapshotUse{}, false
	}
	point, ok := fi.PointAt(instr)
	return snapshotUse{fi: fi, instr: instr, pos: pos, base: base, path: path + part, write: write, point: point}, ok
}

// maxSnapshotDepth limits the steps between an atomic variable and a part.
const maxSnapshotDepth = 12

// snapshotPath names the object behind v by the atomic variable that it
// comes from. The text after "!" is the way from the variable to the object.
func (p *protection) snapshotPath(v ssa.Value, frame *originFrame, depth int) (string, bool) {
	if depth > maxSnapshotDepth {
		return "", false
	}
	next := func(v ssa.Value, part string) (string, bool) {
		path, ok := p.snapshotPath(v, frame, depth+1)
		return path + part, ok
	}
	switch x := v.(type) {
	case *ssa.Parameter:
		if frame != nil && !frame.call.Call.IsInvoke() {
			if idx := slices.Index(x.Parent().Params, x); idx >= 0 && idx < len(frame.call.Call.Args) {
				return p.snapshotPath(frame.call.Call.Args[idx], frame.prev, depth+1)
			}
		}
	case *ssa.TypeAssert:
		return next(x.X, "")
	case *ssa.ChangeType:
		return next(x.X, "")
	case *ssa.MakeInterface:
		return next(x.X, "")
	case *ssa.ChangeInterface:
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
		case *ssa.Call:
			return p.snapshotCallPath(t, x.Index, frame, depth)
		}
	case *ssa.Lookup:
		return next(x.X, "[*]")
	case *ssa.FieldAddr:
		fv := fieldVarOf(x)
		if fv == nil {
			return "", false
		}
		return next(x.X, "."+fv.Name())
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
		return p.snapshotCallPath(x, 0, frame, depth)
	case *ssa.Phi:
		found := ""
		for _, e := range x.Edges {
			if c, ok := e.(*ssa.Const); ok && c.IsNil() {
				continue
			}
			path, ok := next(e, "")
			if !ok || found != "" && found != path {
				return "", false
			}
			found = path
		}
		return found, found != ""
	}
	return "", false
}

// snapshotCallPath resolves result resIdx of a static local call by threading
// the call frame so parameter-to-result helpers preserve atomic provenance.
func (p *protection) snapshotCallPath(call *ssa.Call, resIdx int, frame *originFrame, depth int) (string, bool) {
	callee := staticCalleeOrigin(&call.Call)
	if callee == nil || p.infos[callee] == nil || callee.Signature == nil || resIdx >= callee.Signature.Results().Len() {
		return "", false
	}
	fDepth := 1
	if frame != nil {
		if frame.depth >= 4 {
			return "", false
		}
		fDepth = frame.depth + 1
	}
	nextFrame := &originFrame{call: call, prev: frame, depth: fDepth}
	found := ""
	for _, b := range callee.Blocks {
		if len(b.Instrs) == 0 || b == callee.Recover {
			continue
		}
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || resIdx >= len(ret.Results) {
			continue
		}
		v := engine.ReturnedValue(ret, resIdx)
		if c, ok := v.(*ssa.Const); ok && c.IsNil() {
			continue
		}
		path, ok := p.snapshotPath(v, nextFrame, depth+1)
		if !ok || found != "" && found != path {
			return "", false
		}
		found = path
	}
	return found, found != ""
}

// atomicLoad returns the name of the variable that a call of the Load
// method of atomic.Value or atomic.Pointer reads.
func (p *protection) atomicLoad(call *ssa.Call) (string, bool) {
	return atomicVarOfCall(call, "Load")
}

// claimedByCAS reports whether write w mutates an object whose ownership was
// claimed via a successful CompareAndSwap on the same atomic variable, either
// in w's own function or in a local helper that returned w.base.
func (p *protection) claimedByCAS(w snapshotUse) bool {
	source, _, _ := strings.Cut(w.path, "!")
	if fnHasCASClaim(w.fi.Fn, source, w.base, w.instr) {
		return true
	}
	call, resIdx := snapshotOriginCall(w.base)
	if call == nil {
		return false
	}
	callee := staticCalleeOrigin(&call.Call)
	if callee == nil || p.infos[callee] == nil {
		return false
	}
	found := false
	for _, b := range callee.Blocks {
		if len(b.Instrs) == 0 || b == callee.Recover {
			continue
		}
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || resIdx >= len(ret.Results) {
			continue
		}
		v := engine.ReturnedValue(ret, resIdx)
		if c, ok := v.(*ssa.Const); ok && c.IsNil() {
			continue
		}
		found = true
		if !fnHasCASClaim(callee, source, v, ret) {
			return false
		}
	}
	return found
}

func fnHasCASClaim(fn *ssa.Function, source string, val ssa.Value, use ssa.Instruction) bool {
	if fn == nil {
		return false
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			cas, ok := instr.(*ssa.Call)
			if !ok || len(cas.Call.Args) < 3 {
				continue
			}
			if name, ok := atomicVarOfCall(cas, "CompareAndSwap"); !ok || name != source {
				continue
			}
			if !sameSnapshotVal(cas.Call.Args[1], val) {
				continue
			}
			if casSuccessDominates(cas, use) {
				return true
			}
		}
	}
	return false
}

// casSuccessDominates reports whether a true result of cas dominates use.
func casSuccessDominates(cas *ssa.Call, use ssa.Instruction) bool {
	checkIf := func(cond ssa.Value) bool {
		refs := cond.Referrers()
		if refs == nil {
			return false
		}
		for _, r := range *refs {
			if br, ok := r.(*ssa.If); ok && br.Cond == cond {
				if len(br.Block().Succs) >= 1 && len(br.Block().Succs[0].Instrs) > 0 {
					first := br.Block().Succs[0].Instrs[0]
					if first == use || engine.Dominates(first, use) {
						return true
					}
				}
			}
		}
		return false
	}
	if engine.Dominates(cas, use) && checkIf(cas) {
		return true
	}
	refs := cas.Referrers()
	if refs == nil {
		return false
	}
	for _, r := range *refs {
		phi, ok := r.(*ssa.Phi)
		if !ok {
			continue
		}
		allFalseOrCAS := true
		for _, e := range phi.Edges {
			if e == cas {
				continue
			}
			c, isConst := e.(*ssa.Const)
			if !isConst || c.Value == nil || c.Value.String() != "false" {
				allFalseOrCAS = false
				break
			}
		}
		if allFalseOrCAS && checkIf(phi) {
			return true
		}
	}
	return false
}

func sameSnapshotVal(a, b ssa.Value) bool {
	unwrap := func(v ssa.Value) ssa.Value {
		for range 8 {
			switch x := v.(type) {
			case *ssa.MakeInterface:
				v = x.X
			case *ssa.ChangeInterface:
				v = x.X
			case *ssa.ChangeType:
				v = x.X
			case *ssa.TypeAssert:
				v = x.X
			case *ssa.Extract:
				if ta, ok := x.Tuple.(*ssa.TypeAssert); ok && x.Index == 0 {
					v = ta.X
					continue
				}
				return v
			case *ssa.FieldAddr:
				v = x.X
			case *ssa.UnOp:
				if x.Op == token.MUL {
					if alloc, ok := x.X.(*ssa.Alloc); ok {
						if val, ok := engine.SoleValue(alloc); ok {
							v = val
							continue
						}
					}
					if fa, ok := x.X.(*ssa.FieldAddr); ok {
						v = fa.X
						continue
					}
				}
				return v
			default:
				return v
			}
		}
		return v
	}
	return unwrap(a) == unwrap(b)
}

func snapshotOriginCall(v ssa.Value) (*ssa.Call, int) {
	for range 8 {
		switch x := v.(type) {
		case *ssa.Call:
			return x, 0
		case *ssa.Extract:
			if call, ok := x.Tuple.(*ssa.Call); ok {
				return call, x.Index
			}
			if ta, ok := x.Tuple.(*ssa.TypeAssert); ok && x.Index == 0 {
				v = ta.X
				continue
			}
			return nil, 0
		case *ssa.TypeAssert:
			v = x.X
		case *ssa.ChangeType:
			v = x.X
		case *ssa.MakeInterface:
			v = x.X
		case *ssa.ChangeInterface:
			v = x.X
		case *ssa.FieldAddr:
			v = x.X
		case *ssa.UnOp:
			if x.Op == token.MUL {
				if alloc, ok := x.X.(*ssa.Alloc); ok {
					if val, ok := engine.SoleValue(alloc); ok {
						v = val
						continue
					}
				}
				if fa, ok := x.X.(*ssa.FieldAddr); ok {
					v = fa.X
					continue
				}
			}
			return nil, 0
		default:
			return nil, 0
		}
	}
	return nil, 0
}

func atomicVarOfCall(call *ssa.Call, method string) (string, bool) {
	callee := call.Call.StaticCallee()
	if callee == nil || callee.Name() != method || len(call.Call.Args) == 0 {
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
	p.findings = append(p.findings, claim.Of(f, nil))
}
