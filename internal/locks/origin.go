package locks

import (
	"go/token"
	"go/types"
	"maps"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/lockset"
)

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

// originOf returns the shared data that the reference v, a value of function fi,
// comes from, or nil. All the possible values of v must come from the same data.
// The caller must not change the result.
func (p *protection) originOf(fi *lockset.FuncInfo, v ssa.Value) *origin {
	o, known := p.origins[v]
	if !known {
		s := &originSearch{protection: p, path: make(map[originVisit]int), known: make(map[originVisit]knownOrigin)}
		o = s.originOf(fi, v, nil)
		p.origins[v] = o
	}
	return o
}

// originSearch is one search for the origin of a value. It ends for a value that contains itself and for functions that call each other,
// because path has each step only one time and has a maximum length.
type originSearch struct {
	*protection
	path map[originVisit]int // the position of each step from the first value to the current one
	// known holds the results. Without them, the search of a value that many conditions change follows each combination of the conditions.
	known map[originVisit]knownOrigin
	needs uint64 // see knownOrigin, for the values that the current step used until now
}

// knownOrigin is a result that is correct while some steps are in the path. The search did not follow them again:
//
//	for more() { // l is the first l or the l at the end of the loop
//		if long() {
//			l = l[:1]
//		}
//	}
type knownOrigin struct {
	*origin
	needs uint64 // the positions of the steps
}

const maxOriginSteps = 64 // the bits of knownOrigin.needs

func (s *originSearch) originOf(fi *lockset.FuncInfo, v ssa.Value, frame *originFrame) *origin {
	visit := originVisit{v: v, frame: frame}
	if o, ok := s.known[visit]; ok {
		s.needs |= o.needs
		return o.origin
	}
	if s.inPath(visit) {
		return nil
	}
	position := len(s.path)
	if position == maxOriginSteps {
		s.needs = ^uint64(0) // each step of the path has an incomplete result
		return nil
	}
	before := s.needs
	s.needs = 0
	s.path[visit] = position
	o := s.follow(fi, v, frame)
	delete(s.path, visit)
	if step := uint64(1) << position; s.needs&step == 0 {
		s.known[visit] = knownOrigin{o, s.needs}
	} else {
		s.needs &^= step
		maps.DeleteFunc(s.known, func(_ originVisit, o knownOrigin) bool { return o.needs&step != 0 })
	}
	s.needs |= before
	return o
}

// inPath reports whether visit is a step of the path. The result of the current step then needs it.
func (s *originSearch) inPath(visit originVisit) bool {
	position, ok := s.path[visit]
	if ok {
		s.needs |= 1 << position
	}
	return ok
}

// follow is originOf for a value that is not known.
func (s *originSearch) follow(fi *lockset.FuncInfo, v ssa.Value, frame *originFrame) *origin {
	element := func(m ssa.Value, at ssa.Instruction) *origin {
		o := s.originOf(fi, m, frame)
		shallow := false
		if o == nil && hasRefElem(m.Type()) {
			if src := shallowCopySource(m); src != nil {
				o = s.originOf(fi, src, frame)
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
				return s.originOf(frame.caller, frame.call.Call.Args[idx], frame.prev)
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
				localPkg := fv != nil && fv.Pkg() == s.pass.Pkg
				recv, fpath := resolveRecvAndPath(fi, a, frame)
				if frame != nil {
					if callerO := s.originOf(fi, a.X, frame); callerO != nil && callerO.in != fi {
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
			if a.Pkg == s.locks.Package {
				d := globalDatum(a)
				return &origin{data: d, at: x, in: fi, roots: []datum{d}, localPkg: true}
			}
		case *ssa.IndexAddr:
			if _, ok := a.X.Type().Underlying().(*types.Slice); ok {
				return element(a.X, x)
			}
		case *ssa.Alloc:
			if val, ok := engine.SoleValue(a); ok {
				return s.originOf(fi, val, frame)
			}
		}
	case *ssa.FieldAddr: // a struct inside the object
		return s.originOf(fi, x.X, frame)
	case *ssa.ChangeType:
		return s.originOf(fi, x.X, frame)
	case *ssa.MakeInterface:
		return s.originOf(fi, x.X, frame)
	case *ssa.ChangeInterface:
		return s.originOf(fi, x.X, frame)
	case *ssa.TypeAssert:
		// Only follow type assertions on containers declared in the current
		// package; foreign containers (e.g. container/list.Element.Value) hide
		// their removals from takesOut.
		if o := s.originOf(fi, x.X, frame); o != nil && o.localPkg {
			return o
		}
		return nil
	case *ssa.Slice:
		return s.originOf(fi, x.X, frame)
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
				if o := s.originOf(fi, t.X, frame); o != nil && o.localPkg {
					return o
				}
			}
		case *ssa.Next:
			if rng, ok := t.Iter.(*ssa.Range); ok && x.Index == 2 {
				return element(rng.X, t)
			}
		case *ssa.Call:
			return s.resultOrigin(fi, t, x.Index, frame)
		}
	case *ssa.Call:
		return s.resultOrigin(fi, x, 0, frame)
	case *ssa.Phi:
		var found *origin
		for _, e := range x.Edges {
			if c, ok := e.(*ssa.Const); (ok && c.IsNil()) || s.inPath(originVisit{v: e, frame: frame}) {
				continue
			}
			o := s.originOf(fi, e, frame)
			if o == nil || (found != nil && found.data != o.data) {
				return nil
			}
			found = sameOwner(found, o)
		}
		return found
	}
	return nil
}

// resultOrigin returns the origin of one result of a call.
func (s *originSearch) resultOrigin(caller *lockset.FuncInfo, call *ssa.Call, i int, frame *originFrame) *origin {
	callee := staticCalleeOrigin(&call.Call)
	if callee == nil {
		return nil
	}
	fi := s.infos[callee]
	if fi == nil {
		// Foreign-package callee: consult imported LockSummary ReturnAlias facts.
		obj, ok := callee.Object().(*types.Func)
		if !ok {
			return nil
		}
		sum, ok := s.locks.ForeignSummary(obj)
		if !ok || len(sum.ReturnedAliases) == 0 {
			return nil
		}
		for _, ra := range sum.ReturnedAliases {
			if ra.ResultIdx != i {
				continue
			}
			// Pure argument-to-result pass-through (e.g. generic helper).
			if ra.GuardLock == "" && ra.FieldPath == "" && ra.ParamIdx >= 0 && ra.ParamIdx < len(call.Call.Args) {
				return s.originOf(caller, call.Call.Args[ra.ParamIdx], frame)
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
	for _, v := range engine.NonNilResults(callee, i) {
		o := s.originOf(fi, v, nextFrame)
		if o == nil || (found != nil && found.data != o.data) {
			return nil
		}
		found = sameOwner(found, o)
	}
	if found != nil && found.unlockAt == nil {
		cp := *found
		cp.unlockAt = call
		return &cp
	}
	return found
}

// sameOwner returns o as one of the origins of a value. The result has no owner if a different object is the owner in prev, which
// can be nil.
func sameOwner(prev, o *origin) *origin {
	if prev == nil || prev.recv == o.recv && prev.fieldPath == o.fieldPath {
		return o
	}
	cp := *o
	cp.recv = nil
	return &cp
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
		orig := staticCalleeOrigin(&x.Call)
		if orig == nil || len(x.Call.Args) != 1 || orig.Pkg == nil {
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
