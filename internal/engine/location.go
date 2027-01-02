package engine

import (
	"go/constant"
	"go/token"
	"go/types"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// Location names one piece of memory from the view of one function: a
// variable, a field, or the contents of a map. Two equal locations are
// the same memory, as long as the function does not execute the
// instruction Birth again between the two uses.
//
// A LockKey names memory in a form that other functions can translate.
// A Location cannot leave its function, but it also names local
// variables and the objects that a call returns.
type Location struct {
	// Root is the variable (*ssa.Alloc, *ssa.Global, *ssa.FreeVar), or
	// the pointer or map value, at which the path starts.
	Root ssa.Value
	// Path leads from the root to the memory. Each step is ".name" for
	// a field, "[k]" for a constant array index, "*" for a pointer load,
	// "[]" for the contents of a map, "[*]" for every element of a slice
	// or map (full range), or "[?]" for some element (lookup/index).
	// The last step can be SomeState.
	Path string

	name  string          // the source name of the root, if it has one
	birth ssa.Instruction // overrides Root as birth when non-nil (e.g. loop element)
}

// SomeState is the last step of a path to a part of an object that the
// analysis cannot name: the state that a method of another package uses.
// It overlaps the whole object and other unnamed state of the object. It
// does not overlap a field with a name, because nothing tells that the
// method uses that field.
//
// A name can follow, as in ".~writer". Such a part overlaps the whole object
// and itself, but no other part.
const SomeState = ".~"

// Same reports whether l and o are the same location.
func (l Location) Same(o Location) bool { return l.Root == o.Root && l.Path == o.Path }

// Overlaps reports whether l and o share memory: they are equal, or one
// is a struct or array and the other is a field or constant element inside it.
// For container elements, "[*]" (full range) overlaps "[*]" and "[?]"
// (lookup/index), whereas "[?]" overlaps "[?]" only if one instruction
// selected both elements.
func (l Location) Overlaps(o Location) bool {
	if l.Root != o.Root {
		return false
	}
	sameElement := l.sameElement(o)
	if l.Path == o.Path {
		return sameElement || !strings.Contains(l.Path, "[?]")
	}
	return pathsOverlap(l.Path, o.Path, sameElement)
}

// CanOverlap is Overlaps if one instruction possibly selected the "[?]" elements
// of both. The roots and the paths decide the result.
func (l Location) CanOverlap(o Location) bool {
	return l.Root == o.Root && (l.Path == o.Path || pathsOverlap(l.Path, o.Path, true))
}

// sameElement reports whether one instruction selected the "[?]" element of l
// and of o, as in
//
//	s := m[key]
//	go s.update()
//	return s.value()
//
// The birth is the instruction of the last element that the function selects.
// If the path has one more element step, its "[?]" can come from another
// instruction, for example in a called function. Then the answer is false.
func (l Location) sameElement(o Location) bool {
	return l.birth != nil && l.birth == o.birth && l.hasOneElement() && o.hasOneElement()
}

// hasOneElement reports whether "[?]" is the only step of the path that selects
// an element with an index or a key that is not constant.
func (l Location) hasOneElement() bool {
	return strings.Count(l.Path, "[?]") == 1 && !strings.Contains(l.Path, "[*]") && !strings.Contains(l.Path, "[0..]")
}

// pathsOverlap compares two different paths from one root. sameElement tells
// that "[?]" is the same element in both.
func pathsOverlap(a, b string, sameElement bool) bool {
	for len(a) > 0 && len(b) > 0 {
		var pa, pb string
		pa, a = nextPathStep(a)
		pb, b = nextPathStep(b)
		if pa == pb {
			if pa == "[?]" && !sameElement {
				return false
			}
			continue
		}
		if pa == "[*]" && isElementStep(pb) || pb == "[*]" && isElementStep(pa) {
			continue
		}
		return false
	}
	rest := a
	if len(b) > 0 {
		rest = b
	}
	for len(rest) > 0 {
		var step string
		step, rest = nextPathStep(rest)
		if step == "*" || step == "[]" || step == "[*]" || step == "[?]" || step == "[0..]" {
			return false
		}
	}
	return true
}

// isElementStep reports whether s is a container element step (not "[]").
func isElementStep(s string) bool { return s[0] == '[' && s != "[]" }

// nextPathStep splits off the leading step of a non-empty Location.Path.
func nextPathStep(p string) (step, rest string) {
	switch p[0] {
	case '*':
		return "*", p[1:]
	case '.':
		i := 1
		for i < len(p) && p[i] != '.' && p[i] != '*' && p[i] != '[' {
			i++
		}
		return p[:i], p[i:]
	case '[':
		end := strings.IndexByte(p, ']')
		if end < 0 {
			return p, ""
		}
		return p[:end+1], p[end+1:]
	default:
		return p, ""
	}
}

// Birth returns the instruction that creates the root (or the loop element),
// or nil if the root exists for the whole run of the function.
func (l Location) Birth() ssa.Instruction {
	if l.birth != nil {
		return l.birth
	}
	if result, ok := l.Root.(*ssa.Extract); ok {
		// The call creates the object, and not the selection of one of
		// its results.
		birth, _ := result.Tuple.(ssa.Instruction)
		return birth
	}
	birth, _ := l.Root.(ssa.Instruction)
	return birth
}

// Left returns l from the view of a caller of fn. Each call of fn can select
// another element, so an element that fn selected has no identity there.
func (l Location) Left(fn *ssa.Function) Location {
	if l.birth != nil && l.birth.Parent() == fn {
		l.birth = nil
	}
	return l
}

// WithRootName changes the display name without changing memory identity.
func (l Location) WithRootName(name string) Location {
	l.name = name
	return l
}

// String returns the location as the source code writes it, such as
// "s.count". A root without a name is shown as its type.
func (l Location) String() string {
	name := l.name
	if name == "" {
		t := l.Root.Type()
		if ptr, ok := t.Underlying().(*types.Pointer); ok {
			t = ptr.Elem()
		}
		name = types.TypeString(t, func(*types.Package) string { return "" })
	}
	path, _, _ := strings.Cut(l.Path, SomeState)
	return name + strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(path, "*", ""), "[]", "[...]"), "[0..]", "[...]")
}

// Locator finds the locations that the code of a function uses.
type Locator struct {
	// Stable reports whether the pointer or map that is stored in a
	// field or package variable always stays the same. The argument is
	// the address of that field or variable.
	Stable func(addr ssa.Value) bool
	// StableMap reports whether the entries of a map never change after
	// its initial population. When true, constant-key lookups on the map
	// return the same value at every access.
	StableMap func(m ssa.Value) bool
	// Result returns the location that the result of a call points to,
	// if each call with the same arguments returns the same object. It
	// can be nil.
	Result func(call *ssa.Call) (Location, bool)

	steps int // the variables that the search went through
}

// MaxSteps is the number of steps that a search for the origin of a value
// makes. Variables can form a cycle, as after "a = b; b = a".
const MaxSteps = 50

// Locate returns the location that v points to. v is an address or a
// pointer, or a map; for a map the caller adds the step to its contents,
// see Contents.
//
// It fails for an element of a slice or an array, because two indices
// can name different elements, and for memory behind a pointer that can
// change.
func (lc Locator) Locate(v ssa.Value) (Location, bool) {
	switch x := v.(type) {
	case *ssa.Const:
		return Location{}, false
	case *ssa.Slice:
		if (x.Low == nil || isIntConst(x.Low, 0)) && x.High == nil {
			switch u := x.X.Type().Underlying().(type) {
			case *types.Slice:
				return lc.Locate(x.X)
			case *types.Pointer:
				if _, isArr := u.Elem().Underlying().(*types.Array); isArr {
					return lc.Locate(x.X)
				}
			}
		}
	case *ssa.IndexAddr:
		if _, isSlice := x.X.Type().Underlying().(*types.Slice); isSlice {
			if l, ok := lc.Locate(x.X); ok {
				if k, ok := x.Index.(*ssa.Const); ok && k.Value != nil {
					if idx, exact := constant.Int64Val(k.Value); exact && idx >= 0 {
						l.Path += "[" + strconv.FormatInt(idx, 10) + "]"
						return l, true
					}
				}
				l.Path += sliceIndexStep(x)
				l.birth = elementBirth(x, x)
				return l, true
			}
			return Location{}, false
		}
		ptr, ok := x.X.Type().Underlying().(*types.Pointer)
		if !ok {
			return Location{}, false
		}
		if _, ok := ptr.Elem().Underlying().(*types.Array); !ok {
			return Location{}, false
		}
		k, ok := x.Index.(*ssa.Const)
		if !ok || k.Value == nil {
			return Location{}, false
		}
		idx, exact := constant.Int64Val(k.Value)
		if !exact || idx < 0 {
			return Location{}, false
		}
		l, found := lc.Locate(x.X)
		if !found {
			return Location{}, false
		}
		l.Path += "[" + strconv.FormatInt(idx, 10) + "]"
		return l, true
	case *ssa.Alloc:
		return Location{Root: x, name: variableName(x)}, true
	case *ssa.Global:
		return Location{Root: x, name: x.Name()}, true
	case *ssa.Parameter, *ssa.FreeVar:
		return Location{Root: x, name: x.Name()}, true
	case *ssa.MakeInterface:
		// An interface that holds a pointer points to the same object.
		if _, ok := x.X.Type().Underlying().(*types.Pointer); ok {
			return lc.Locate(x.X)
		}
	case *ssa.TypeAssert:
		if _, ok := x.Type().Underlying().(*types.Pointer); ok && !x.CommaOk {
			return lc.Locate(x.X)
		}
	case *ssa.ChangeType:
		return lc.Locate(x.X)
	case *ssa.FieldAddr:
		l, found := lc.Locate(x.X)
		if !found {
			return Location{}, false
		}
		name, ok := fieldAddrName(x)
		if !ok {
			return Location{}, false
		}
		l.Path += "." + name
		return l, true
	case *ssa.Lookup:
		if _, isMap := x.X.Type().Underlying().(*types.Map); isMap {
			if l, ok := lc.locateContainer(x.X); ok {
				if step, ok := lc.constMapKeyStep(x); ok {
					l.Path += step
					return l, true
				}
				l.Path += "[?]"
				l.birth = x
				return l, true
			}
		}
	case *ssa.Extract:
		if next, ok := x.Tuple.(*ssa.Next); ok && x.Index == 2 {
			if rng, ok := next.Iter.(*ssa.Range); ok {
				if _, isMap := rng.X.Type().Underlying().(*types.Map); isMap {
					if l, ok := lc.locateContainer(rng.X); ok {
						l.Path += "[*]"
						l.birth = next
						return l, true
					}
				}
			}
		}
		if lookup, ok := x.Tuple.(*ssa.Lookup); ok && x.Index == 0 {
			if _, isMap := lookup.X.Type().Underlying().(*types.Map); isMap {
				if l, ok := lc.locateContainer(lookup.X); ok {
					if step, ok := lc.constMapKeyStep(lookup); ok {
						l.Path += step
						return l, true
					}
					l.Path += "[?]"
					l.birth = lookup
					return l, true
				}
			}
		}
	case *ssa.UnOp:
		if isLoad(x) {
			return lc.locateLoaded(x)
		}
	case *ssa.Call:
		if lc.Result != nil {
			if l, ok := lc.Result(x); ok {
				return l, true
			}
		}
	}
	return Location{Root: v}, true
}

func (lc Locator) constMapKeyStep(lookup *ssa.Lookup) (string, bool) {
	if lc.StableMap == nil || !lc.StableMap(lookup.X) {
		return "", false
	}
	k, ok := lookup.Index.(*ssa.Const)
	if !ok || k.Value == nil {
		return "", false
	}
	switch k.Value.Kind() {
	case constant.Int:
		if idx, exact := constant.Int64Val(k.Value); exact {
			return "[" + strconv.FormatInt(idx, 10) + "]", true
		}
	case constant.String:
		s := constant.StringVal(k.Value)
		if !strings.ContainsAny(s, "[]*.") {
			return "[" + strconv.Quote(s) + "]", true
		}
	}
	return "", false
}

// Contents returns the location of the entries of a map.
func (lc Locator) Contents(m ssa.Value) (Location, bool) {
	l, ok := lc.Locate(m)
	l.Path += "[]"
	return l, ok
}

// Rebase translates a location of a called function to the function that
// calls it. v is the value that the caller has for the root of l: the
// argument for a parameter, or the captured variable.
func (lc Locator) Rebase(l Location, v ssa.Value) (Location, bool) {
	base, ok := Location{}, false
	path := l.Path
	switch v.(type) {
	case *ssa.Alloc, *ssa.FreeVar:
		if rest, loaded := strings.CutPrefix(path, "*"); loaded {
			base, ok = lc.locateContent(v)
			path = rest
			break
		}
		base, ok = lc.Locate(v)
	default:
		base, ok = lc.Locate(v)
	}
	if !ok {
		return Location{}, false
	}
	for lc.steps < MaxSteps && base.Path == "" && strings.HasPrefix(path, ".") {
		alloc, ok := base.Root.(*ssa.Alloc)
		if !ok {
			break
		}
		star := strings.IndexByte(path, '*')
		if star < 0 {
			break
		}
		field := path[1:star]
		if strings.ContainsAny(field, ".[") {
			break
		}
		fa, st, ok := soleFieldStore(alloc, field)
		if !ok || lc.Stable == nil || !lc.Stable(fa) || !IsSharedValue(st.Val, st) {
			break
		}
		lc.steps++
		next, ok := lc.Locate(st.Val)
		if !ok {
			break
		}
		base = next
		path = path[star+1:]
	}
	base.Path += path
	return base, true
}

// locateLoaded returns the location behind a pointer or map that was
// loaded from memory.
func (lc Locator) locateLoaded(load *ssa.UnOp) (Location, bool) {
	if idx, ok := load.X.(*ssa.IndexAddr); ok {
		if _, isSlice := idx.X.Type().Underlying().(*types.Slice); isSlice {
			if l, ok := lc.locateContainer(idx.X); ok {
				l.Path += sliceIndexStep(idx) + "*"
				l.birth = elementBirth(idx, load)
				return l, true
			}
		}
		// The element is not known, but the loaded value is one value.
		return Location{Root: load}, true
	}
	if l, ok := lc.locateContent(load.X); ok {
		return l, true
	}
	field, ok := load.X.(*ssa.FieldAddr)
	if !ok {
		return Location{}, false
	}
	// The field can change, but the loaded value is one value.
	l := Location{Root: load}
	if owner, ok := lc.Locate(field); ok {
		l.name = owner.String()
	}
	return l, true
}

// locateContainer is Locate for the slice or map from which the code loads an element. It fails if a field that can change gave the
// container: the loaded element is one value, and its place in the container tells less.
func (lc Locator) locateContainer(v ssa.Value) (Location, bool) {
	l, ok := lc.Locate(v)
	if load, isLoad := l.Root.(*ssa.UnOp); isLoad {
		if _, field := load.X.(*ssa.FieldAddr); field {
			return Location{}, false
		}
	}
	return l, ok
}

// elementBirth returns the instruction after which the code uses another element: the
// start of the body of the loop that increases the index, and otherwise instr. The head of
// the loop is not correct, because it also runs before the code after the loop.
func elementBirth(idx *ssa.IndexAddr, instr ssa.Instruction) ssa.Instruction {
	step, ok := idx.Index.(ssa.Instruction)
	if !ok || sliceIndexStep(idx) == "[?]" {
		return instr
	}
	for _, body := range step.Block().Succs {
		if body != step.Block() && body.Dominates(idx.Block()) {
			return body.Instrs[0]
		}
	}
	return instr
}

// sliceIndexStep classifies a slice index instruction:
//   - "[*]" for a full range "for i := range s" / "for i := 0; i < len(s); i++";
//   - "[0..]" for a 0-based unit-stride loop with another upper bound;
//   - "[?]" for any other index (partitioned, strided, or non-loop).
func sliceIndexStep(idx *ssa.IndexAddr) string {
	var phi *ssa.Phi
	var wantStart int64
	switch x := idx.Index.(type) {
	case *ssa.Phi:
		phi, wantStart = x, 0
	case *ssa.BinOp:
		if x.Op != token.ADD {
			return "[?]"
		}
		if p, ok := x.X.(*ssa.Phi); ok && isIntConst(x.Y, 1) {
			phi, wantStart = p, -1
		} else if p, ok := x.Y.(*ssa.Phi); ok && isIntConst(x.X, 1) {
			phi, wantStart = p, -1
		} else {
			return "[?]"
		}
	default:
		return "[?]"
	}
	if len(phi.Edges) != 2 {
		return "[?]"
	}
	hasStart, hasStep := false, false
	for _, e := range phi.Edges {
		if isIntConst(e, wantStart) {
			hasStart = true
		} else if bin, ok := e.(*ssa.BinOp); ok && bin.Op == token.ADD &&
			((bin.X == phi && isIntConst(bin.Y, 1)) || (bin.Y == phi && isIntConst(bin.X, 1))) {
			hasStep = true
		}
	}
	if !hasStart || !hasStep {
		return "[?]"
	}
	hdr := phi.Block()
	br, ok := lastInstr(hdr).(*ssa.If)
	if !ok {
		return "[?]"
	}
	cmp, ok := br.Cond.(*ssa.BinOp)
	if !ok || (cmp.Op != token.LSS && cmp.Op != token.LEQ) || cmp.X != idx.Index {
		return "[?]"
	}
	if cmp.Op == token.LSS {
		if call, ok := cmp.Y.(*ssa.Call); ok && len(call.Call.Args) == 1 && sameSliceVal(call.Call.Args[0], idx.X) {
			if b, ok := call.Call.Value.(*ssa.Builtin); ok && b.Name() == "len" {
				if isUnconditionalFullLoop(hdr, idx.Block()) {
					return "[*]"
				}
				return "[0..]"
			}
		}
	}
	return "[0..]"
}

// SameSweep reports whether the load or store at uses the elements of a slice
// one after the other, in a loop that also contains the instruction other. The
// loads or stores that run after other then use other elements than those before
// it:
//
//	for i := range s {
//		s[i] = make(chan int)
//		go use(s, i)
//	}
func SameSweep(at, other ssa.Instruction) bool {
	var addr ssa.Value
	switch x := at.(type) {
	case *ssa.Store:
		addr = x.Addr
	case *ssa.UnOp:
		addr = x.X
	}
	for range MaxSteps {
		switch x := addr.(type) {
		case *ssa.FieldAddr:
			addr = x.X
		case *ssa.UnOp:
			addr = x.X
		case *ssa.IndexAddr:
			if step := sliceIndexStep(x); step == "[?]" {
				return false
			}
			phi, ok := x.Index.(*ssa.Phi)
			if sum, isSum := x.Index.(*ssa.BinOp); isSum {
				if phi, ok = sum.X.(*ssa.Phi); !ok {
					phi, ok = sum.Y.(*ssa.Phi)
				}
			}
			if !ok {
				return false
			}
			body, _ := NaturalLoop(phi.Block())
			return body[other.Block()]
		default:
			return false
		}
	}
	return false
}

// NaturalLoop returns the blocks of the loop that starts at hdr, and the blocks
// that jump back to hdr.
func NaturalLoop(hdr *ssa.BasicBlock) (body map[*ssa.BasicBlock]bool, backEdges []*ssa.BasicBlock) {
	body = map[*ssa.BasicBlock]bool{hdr: true}
	var work []*ssa.BasicBlock
	add := func(b *ssa.BasicBlock) {
		if !body[b] {
			body[b] = true
			work = append(work, b)
		}
	}
	for _, pred := range hdr.Preds {
		if hdr.Dominates(pred) {
			backEdges = append(backEdges, pred)
			add(pred)
		}
	}
	for len(work) > 0 {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		for _, pred := range b.Preds {
			add(pred)
		}
	}
	return body, backEdges
}

// isUnconditionalFullLoop reports whether the natural loop headed by hdr has
// no early exits (break/return/panic) and executes accessBlock on every
// iteration. Only then is the index guaranteed to visit every element 0..len-1.
func isUnconditionalFullLoop(hdr, accessBlock *ssa.BasicBlock) bool {
	if hdr == nil || accessBlock == nil {
		return false
	}
	body, backEdges := NaturalLoop(hdr)
	if len(backEdges) == 0 {
		return false
	}
	for b := range body {
		if b == hdr {
			continue
		}
		if len(b.Succs) == 0 {
			return false
		}
		for _, succ := range b.Succs {
			if !body[succ] {
				return false
			}
		}
	}
	for _, be := range backEdges {
		if !accessBlock.Dominates(be) {
			return false
		}
	}
	return true
}

func sameSliceVal(a, b ssa.Value) bool {
	if a == b {
		return true
	}
	la, okA := a.(*ssa.UnOp)
	lb, okB := b.(*ssa.UnOp)
	return okA && okB && isLoad(la) && isLoad(lb) && la.X == lb.X
}

func isIntConst(v ssa.Value, want int64) bool {
	k, ok := v.(*ssa.Const)
	if !ok || k.Value == nil {
		return false
	}
	n, exact := constant.Int64Val(k.Value)
	return exact && n == want
}

// locateContent returns the location behind the pointer or map that is
// stored at the address cell.
func (lc Locator) locateContent(cell ssa.Value) (Location, bool) {
	if lc.steps++; lc.steps > MaxSteps {
		return Location{}, false
	}
	switch x := cell.(type) {
	case *ssa.Alloc:
		// A variable that is assigned once stands for its value.
		store, ok := soleStore(x)
		if !ok || store.Parent() != x.Parent() {
			return Location{}, false
		}
		l, ok := lc.Locate(store.Val)
		if name := variableName(x); name != "" && l.Path == "" {
			l.name = name
		}
		return l, ok
	case *ssa.FreeVar:
		// A variable of an enclosing function. It must not change
		// there or in any closure.
		alloc, ok := Variable(x)
		if !ok {
			return Location{}, false
		}
		if _, ok := soleStore(alloc); !ok {
			return Location{}, false
		}
	case *ssa.FieldAddr:
		if lc.Stable == nil || !lc.Stable(cell) {
			return Location{}, false
		}
		if alloc, ok := x.X.(*ssa.Alloc); ok {
			if name, ok := fieldAddrName(x); ok {
				if _, st, ok := soleFieldStore(alloc, name); ok && IsSharedValue(st.Val, st) {
					return lc.Locate(st.Val)
				}
			}
		}
	default:
		if lc.Stable == nil || !lc.Stable(cell) {
			return Location{}, false
		}
	}
	l, ok := lc.Locate(cell)
	l.Path += "*"
	return l, ok
}

// soleFieldStore returns the unique store to fieldName of the local
// allocation alloc in alloc's function, provided alloc is not overwritten
// as a whole and the field's address does not escape.
func soleFieldStore(alloc *ssa.Alloc, fieldName string) (*ssa.FieldAddr, *ssa.Store, bool) {
	if alloc.Referrers() == nil {
		return nil, nil, false
	}
	var fa *ssa.FieldAddr
	var store *ssa.Store
	var zeroStores []*ssa.Store
	for _, ref := range *alloc.Referrers() {
		switch r := ref.(type) {
		case *ssa.Store:
			if r.Addr == alloc {
				if k, ok := r.Val.(*ssa.Const); ok && k.Value == nil {
					zeroStores = append(zeroStores, r)
					continue
				}
				return nil, nil, false
			}
		case *ssa.FieldAddr:
			name, ok := fieldAddrName(r)
			if !ok || name != fieldName || r.Referrers() == nil {
				continue
			}
			for _, fref := range *r.Referrers() {
				switch fr := fref.(type) {
				case *ssa.UnOp, *ssa.DebugRef:
				case *ssa.Store:
					if fr.Addr != r || fr.Parent() != alloc.Parent() || store != nil {
						return nil, nil, false
					}
					fa, store = r, fr
				default:
					return nil, nil, false
				}
			}
		}
	}
	if store == nil {
		return nil, nil, false
	}
	for _, zs := range zeroStores {
		if !Dominates(zs, store) {
			return nil, nil, false
		}
	}
	return fa, store, true
}

// SoleFieldStore returns the FieldAddr and Store instruction for the unique
// store to fieldName of the local allocation alloc in alloc's function.
func SoleFieldStore(alloc *ssa.Alloc, fieldName string) (*ssa.FieldAddr, *ssa.Store, bool) {
	return soleFieldStore(alloc, fieldName)
}

// SoleFieldStoreValue returns the FieldAddr and stored value for the unique
// store to fieldName of the local allocation alloc in alloc's function.
func SoleFieldStoreValue(alloc *ssa.Alloc, fieldName string) (*ssa.FieldAddr, ssa.Value, bool) {
	fa, st, ok := soleFieldStore(alloc, fieldName)
	if !ok {
		return nil, nil, false
	}
	return fa, st.Val, true
}

// IsSharedValue reports whether v is reachable outside the single store st
// (either it comes from outside the function, or another instruction in the
// function also uses it). Forwarding a field to an unshared local allocation
// or call result would hide the field path from callers of the function.
func IsSharedValue(v ssa.Value, st *ssa.Store) bool {
	switch v.(type) {
	case *ssa.Parameter, *ssa.Global, *ssa.FreeVar:
		return true
	}
	if v.Referrers() == nil {
		return false
	}
	for _, ref := range *v.Referrers() {
		if ref == st {
			continue
		}
		if _, ok := ref.(*ssa.DebugRef); ok {
			continue
		}
		return true
	}
	return false
}

// variableName returns the name of the variable that an allocation
// holds, or "" if the allocation has no variable.
func variableName(a *ssa.Alloc) string {
	switch a.Comment {
	case "complit", "new", "varargs", "slicelit", "makeslice":
		return ""
	}
	if strings.ContainsAny(a.Comment, " .()") {
		return ""
	}
	return a.Comment
}

// CapturedValue returns the value that the enclosing function binds to a
// captured variable when it creates the closure.
func CapturedValue(fv *ssa.FreeVar) (ssa.Value, bool) { return freeVarBinding(fv) }

// Variable walks from a captured FreeVar out through enclosing closures to the
// outer variable. It returns (v, true) if v is not a *ssa.FreeVar.
func Variable(v ssa.Value) (ssa.Value, bool) {
	for {
		fv, ok := v.(*ssa.FreeVar)
		if !ok {
			return v, true
		}
		if v, ok = freeVarBinding(fv); !ok {
			return nil, false
		}
	}
}

// IsSelfStore reports whether a store writes the value that the variable
// already holds. SSA form has such a store for "return x" if x is a named
// result. The compiler does not write in this case.
func IsSelfStore(s *ssa.Store) bool {
	load, ok := s.Val.(*ssa.UnOp)
	return ok && isLoad(load) && load.X == s.Addr
}

// SoleValue returns the value of a variable that is assigned once. cell is
// the address of the variable, in the function that declares it or in a
// closure that captures it. Before the assignment, the variable has its zero value; see SoleValueAt.
func SoleValue(cell ssa.Value) (ssa.Value, bool) {
	store, ok := soleAssignment(cell)
	if !ok {
		return nil, false
	}
	return store.Val, true
}

// SoleValueAt returns the value that load surely gives, because the variable is assigned once, and before the load. If a closure loads
// the variable, the assignment comes before the closure exists.
func SoleValueAt(load *ssa.UnOp) (ssa.Value, bool) {
	store, ok := soleAssignment(load.X)
	if !ok {
		return nil, false
	}
	at := ssa.Instruction(load)
	for at.Parent() != store.Parent() {
		closure := ClosureOf(at.Parent())
		if closure == nil {
			return nil, false // a closure assigns the variable, and possibly it did not run
		}
		at = closure
	}
	return store.Val, Dominates(store, at)
}

// SetsBefore reports whether the only assignment of the variable possibly runs before load, in the function of the variable. If a closure
// loads the variable, the order is not known.
func SetsBefore(load *ssa.UnOp) bool {
	store, ok := soleAssignment(load.X)
	if !ok {
		return false
	}
	if _, isOwn := store.Addr.(*ssa.Alloc); !isOwn {
		return false // a closure assigns it
	}
	return store.Parent() != load.Parent() || Reaches(store, load, func(ssa.Instruction) bool { return false }, nil)
}

func soleAssignment(cell ssa.Value) (*ssa.Store, bool) {
	cell, ok := Variable(cell)
	if !ok {
		return nil, false
	}
	alloc, ok := cell.(*ssa.Alloc)
	if !ok {
		return nil, false
	}
	Work(alloc.Parent(), 1)
	return soleStore(alloc)
}
