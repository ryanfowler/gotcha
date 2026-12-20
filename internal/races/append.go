package races

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// sliceView uses absolute element offsets in a single backing array.
// end and limit are the exclusive length and capacity bounds.
type sliceView struct {
	array             ssa.Value
	start, end, limit int64
}

func bound(v ssa.Value, fallback int64) (int64, bool) {
	if v == nil {
		return fallback, true
	}
	k, ok := v.(*ssa.Const)
	if !ok || k.Value == nil || k.Value.Kind() != constant.Int {
		return 0, false
	}
	n, ok := constant.Int64Val(k.Value)
	return n, ok && n >= 0
}

func appendCount(src ssa.Value) (int64, bool) {
	if k, ok := src.(*ssa.Const); ok && k.Value != nil && k.Value.Kind() == constant.String {
		return int64(len(constant.StringVal(k.Value))), true
	}
	if view, ok := viewOf(src, 0); ok {
		return view.end - view.start, true
	}
	return 0, false
}

func viewOf(v ssa.Value, depth int) (sliceView, bool) {
	if depth >= engine.MaxSteps {
		return sliceView{}, false
	}
	switch x := v.(type) {
	case *ssa.ChangeType:
		return viewOf(x.X, depth+1)
	case *ssa.UnOp:
		if x.Op == token.MUL {
			if value, ok := engine.SoleValue(x.X); ok {
				return viewOf(value, depth+1)
			}
		}
	case *ssa.Call:
		if b, ok := x.Call.Value.(*ssa.Builtin); ok && b.Name() == "append" && len(x.Call.Args) == 2 {
			base, ok := viewOf(x.Call.Args[0], depth+1)
			if !ok {
				return sliceView{}, false
			}
			n, ok := appendCount(x.Call.Args[1])
			if !ok || n < 0 || base.end+n > base.limit {
				return sliceView{}, false
			}
			return sliceView{base.array, base.start, base.end + n, base.limit}, true
		}
	// Go SSA lowers a constant-capacity make to a slice of an array.
	// A MakeSlice has a dynamic capacity, so leave it unresolved.
	case *ssa.Slice:
		base, ok := viewOf(x.X, depth+1)
		if !ok {
			return sliceView{}, false
		}
		low, lok := bound(x.Low, 0)
		high, hok := bound(x.High, base.end-base.start)
		max, mok := bound(x.Max, base.limit-base.start)
		if lok && hok && mok && low <= high && high <= max && max <= base.limit-base.start {
			return sliceView{base.array, base.start + low, base.start + high, base.start + max}, true
		}
	}
	if ptr, ok := v.Type().Underlying().(*types.Pointer); ok {
		if arr, ok := ptr.Elem().Underlying().(*types.Array); ok {
			return sliceView{v, 0, arr.Len(), arr.Len()}, true
		}
	}
	return sliceView{}, false
}

// appendWrite keeps the element count symbolic with respect to the
// destination. Only the caller may know the actual slice and its capacity.
func (c *checker) appendWrite(instr ssa.CallInstruction, lc engine.Locator, dst, src ssa.Value) (access, bool) {
	slice, ok := dst.Type().Underlying().(*types.Slice)
	if !ok {
		return access{}, false
	}
	n, _ := appendCount(src)
	if n == 0 || !engine.Sized(slice.Elem()) || c.pass.TypesSizes.Sizeof(slice.Elem()) <= 0 {
		return access{}, false
	}
	// A reslice inside a closure is local, but its array can belong to
	// the parent. Resolve its offset before translating the access.
	if view, known := viewOf(dst, 0); known {
		if n > view.limit-view.end {
			return access{}, false
		}
		loc := engine.Location{Root: view.array, Path: indexPath(view.end)}
		if _, isField := view.array.(*ssa.FieldAddr); isField {
			if fl, ok := lc.Locate(view.array); ok {
				fl.Path += indexPath(view.end)
				loc = fl
			}
		}
		return access{at: instr, pos: instr.Pos(), loc: loc, use: useAppendAt, write: true, appendLen: n}, true
	}
	// A helper can reslice a parameter before appending. Its high
	// bound gives the first write relative to the caller's slice.
	// A three-index slice may reduce the available capacity further.
	if sub, ok := dst.(*ssa.Slice); ok && sub.High != nil {
		low, lok := bound(sub.Low, 0)
		high, hok := bound(sub.High, 0)
		if !lok || !hok || low > high {
			return access{}, false
		}
		if sub.Max != nil {
			limit, ok := bound(sub.Max, 0)
			if !ok || limit-high < n {
				return access{}, false
			}
		}
		loc, ok := lc.Locate(sub.X)
		if !ok {
			return access{}, false
		}
		loc.Path += indexPath(high)
		return access{at: instr, pos: instr.Pos(), loc: loc, use: useAppendAt, write: true, appendLen: n}, true
	}
	loc, ok := lc.Locate(dst)
	if !ok {
		return access{}, false
	}
	return access{at: instr, pos: instr.Pos(), loc: loc, use: useAppend, write: true, appendLen: n}, true
}

// elementRange resolves a pending append, a constant-index access, a full-slice
// access ([*]), or a copy access ([0..]) to its backing array location, raw SSA
// array value (when known), and half-open element interval [start, end).
// Note: copy is only resolved when a.at is the builtin copy call itself, and
// clear/copy on struct array fields are not resolved through the field fallback.
func elementRange(a *access) (engine.Location, ssa.Value, int64, int64, bool) {
	path := a.loc.Path
	switch a.use {
	case useAppend:
		if path != "" {
			return engine.Location{}, nil, 0, 0, false
		}
	case useMemory, useAppendAt:
		if path == "" {
			return engine.Location{}, nil, 0, 0, false
		}
	default:
		return engine.Location{}, nil, 0, 0, false
	}
	v, ok := viewOf(a.loc.Root, 0)
	if !ok {
		if a.use == useAppendAt {
			if prefix, idx, limit, ok := resolveFieldArray(a.loc.Root, path); ok {
				if a.appendLen > 0 && idx+a.appendLen <= limit {
					return engine.Location{Root: a.loc.Root, Path: prefix}, nil, idx, idx + a.appendLen, true
				}
			}
		}
		return engine.Location{}, nil, 0, 0, false
	}
	arrLoc, ok := (engine.Locator{}).Locate(v.array)
	if !ok {
		return engine.Location{}, nil, 0, 0, false
	}
	if a.use == useAppend {
		if a.appendLen > v.limit-v.end {
			return engine.Location{}, nil, 0, 0, false
		}
		return arrLoc, v.array, v.end, v.end + a.appendLen, true
	}
	if a.use == useMemory && path == "[*]" {
		if v.end <= v.start {
			return engine.Location{}, nil, 0, 0, false
		}
		return arrLoc, v.array, v.start, v.end, true
	}
	if a.use == useMemory && path == "[0..]" {
		n, ok := copyAccessLen(a, v)
		if !ok || n <= 0 {
			return engine.Location{}, nil, 0, 0, false
		}
		return arrLoc, v.array, v.start, v.start + n, true
	}
	if !strings.HasPrefix(path, "[") {
		return engine.Location{}, nil, 0, 0, false
	}
	digits, rest, ok := strings.Cut(path[1:], "]")
	if !ok {
		return engine.Location{}, nil, 0, 0, false
	}
	if rest != "" {
		// The whole element includes inline fields and array elements,
		// but not the data behind a pointer, map or slice stored in it.
		element := a.loc
		element.Path = path[:len(path)-len(rest)]
		if a.use != useMemory || !element.Overlaps(a.loc) {
			return engine.Location{}, nil, 0, 0, false
		}
	}
	idx, err := strconv.ParseInt(digits, 10, 64)
	if err != nil || idx < 0 || idx >= v.limit-v.start {
		return engine.Location{}, nil, 0, 0, false
	}
	start := v.start + idx
	if a.use == useAppendAt {
		if a.appendLen > v.limit-start {
			return engine.Location{}, nil, 0, 0, false
		}
		return arrLoc, v.array, start, start + a.appendLen, true
	}
	if start >= v.end {
		return engine.Location{}, nil, 0, 0, false
	}
	return arrLoc, v.array, start, start + 1, true
}

// resolveFieldArray walks root's type along path to the final constant index
// step [k] (e.g. ".cells[0].data[1]"), requiring every step to stay inline
// (no pointer/slice dereference "*" or dynamic index "[?]") and the final
// indexed container to be a fixed-size Go array. Returns the prefix before [k],
// index k, and the array's length.
func resolveFieldArray(root ssa.Value, path string) (prefix string, idx, limit int64, ok bool) {
	if root == nil || strings.Contains(path, "*") || strings.Contains(path, "[?]") {
		return "", 0, 0, false
	}
	t := root.Type()
	if ptr, isPtr := t.Underlying().(*types.Pointer); isPtr {
		t = ptr.Elem()
	}
	pos := 0
	for pos < len(path) {
		switch path[pos] {
		case '.':
			st, isStruct := t.Underlying().(*types.Struct)
			if !isStruct {
				return "", 0, 0, false
			}
			end := pos + 1
			for end < len(path) && path[end] != '.' && path[end] != '[' {
				end++
			}
			name := path[pos+1 : end]
			found := false
			for i := range st.NumFields() {
				if st.Field(i).Name() == name {
					t, found = st.Field(i).Type(), true
					break
				}
			}
			if !found {
				return "", 0, 0, false
			}
			pos = end
		case '[':
			arr, isArr := t.Underlying().(*types.Array)
			if !isArr {
				return "", 0, 0, false
			}
			closeIdx := strings.IndexByte(path[pos+1:], ']')
			if closeIdx < 0 {
				return "", 0, 0, false
			}
			digits := path[pos+1 : pos+1+closeIdx]
			k, err := strconv.ParseInt(digits, 10, 64)
			if err != nil || k < 0 || k > arr.Len() {
				return "", 0, 0, false
			}
			nextPos := pos + 1 + closeIdx + 1
			if nextPos == len(path) {
				return path[:pos], k, arr.Len(), true
			}
			if k >= arr.Len() {
				return "", 0, 0, false
			}
			t = arr.Elem()
			pos = nextPos
		default:
			return "", 0, 0, false
		}
	}
	return "", 0, 0, false
}

// memoryIndexInArray checks whether a useMemory access a indexes into the
// array at arrLoc (e.g. arrLoc = {b, ".cells[0].data"}, a.loc = {b, ".cells[0].data[1]"}
// or {b, ".cells[1].data[2]"} for arrLoc = {b, ".cells"}).
func memoryIndexInArray(a *access, arrLoc engine.Location) (int64, int64, bool) {
	if a.use != useMemory || a.loc.Root != arrLoc.Root {
		return 0, 0, false
	}
	prefix := arrLoc.Path + "["
	if !strings.HasPrefix(a.loc.Path, prefix) {
		return 0, 0, false
	}
	digits, rest, ok := strings.Cut(a.loc.Path[len(prefix):], "]")
	if !ok {
		return 0, 0, false
	}
	if rest != "" {
		element := a.loc
		element.Path = a.loc.Path[:len(a.loc.Path)-len(rest)]
		if !element.Overlaps(a.loc) {
			return 0, 0, false
		}
	}
	idx, err := strconv.ParseInt(digits, 10, 64)
	if err != nil || idx < 0 {
		return 0, 0, false
	}
	return idx, idx + 1, true
}

func copyAccessLen(a *access, v sliceView) (int64, bool) {
	call, ok := a.at.(ssa.CallInstruction)
	if !ok {
		return 0, false
	}
	b, ok := call.Common().Value.(*ssa.Builtin)
	if !ok || b.Name() != "copy" || len(call.Common().Args) != 2 {
		return 0, false
	}
	other := call.Common().Args[1]
	if !a.write {
		other = call.Common().Args[0]
	}
	otherLen, ok := appendCount(other)
	if !ok {
		return 0, false
	}
	return min(v.end-v.start, otherLen), true
}

func indexPath(i int64) string { return "[" + strconv.FormatInt(i, 10) + "]" }

// appendConflict resolves copies of the two accesses to one element
// in their intersection. Ordering uses the birth of the backing array.
func (c *checker) appendConflict(x, y access) (access, access, bool) {
	locA, rawA, aStart, aEnd, okA := elementRange(&x)
	locB, rawB, bStart, bEnd, okB := elementRange(&y)
	if okA && !okB {
		if bs, be, ok := memoryIndexInArray(&y, locA); ok {
			locB, rawB, bStart, bEnd, okB = locA, rawA, bs, be, true
		}
	} else if !okA && okB {
		if as, ae, ok := memoryIndexInArray(&x, locB); ok {
			locA, rawA, aStart, aEnd, okA = locB, rawB, as, ae, true
		}
	}
	if !okA || !okB || aStart >= bEnd || bStart >= aEnd || !locA.Same(locB) {
		return x, y, false
	}
	if strings.Contains(locA.Path, "[?]") && (rawA == nil || rawA != rawB) {
		return x, y, false
	}
	if impossibleSliceGuard(x.at) || impossibleSliceGuard(y.at) || impossibleSliceGuard(x.bodyAt) || impossibleSliceGuard(y.bodyAt) {
		return x, y, false
	}
	if alloc, ok := locA.Root.(*ssa.Alloc); ok && alloc.Comment == "makeslice" {
		locA = locA.WithRootName(c.makeSliceName(alloc.Pos()))
	}
	locA.Path += indexPath(max(aStart, bStart))
	x.loc, y.loc = locA, locA
	x.use, y.use = useMemory, useMemory
	return x, y, true
}

// makeSliceName recovers the variable on the left of a make expression.
// SSA only carries the synthetic array type for this allocation.
func (c *checker) makeSliceName(pos token.Pos) string {
	file := c.fileContaining(pos)
	if file == nil {
		return ""
	}
	var name string
	ast.Inspect(file, func(node ast.Node) bool {
		if node == nil || pos < node.Pos() || pos >= node.End() {
			return false
		}
		switch stmt := node.(type) {
		case *ast.AssignStmt:
			if len(stmt.Lhs) == len(stmt.Rhs) {
				for i, rhs := range stmt.Rhs {
					if call, ok := rhs.(*ast.CallExpr); ok && call.Lparen == pos {
						if id, ok := stmt.Lhs[i].(*ast.Ident); ok {
							name = id.Name
						}
					}
				}
			}
		case *ast.ValueSpec:
			if len(stmt.Names) == len(stmt.Values) {
				for i, rhs := range stmt.Values {
					if call, ok := rhs.(*ast.CallExpr); ok && call.Lparen == pos {
						name = stmt.Names[i].Name
					}
				}
			}
		}
		return true
	})
	return name
}

// An imported append can be safe in one caller and racy in another.
// Identify the finding by the call and keep the append as evidence.
func (a access) reportPos() token.Pos {
	if a.appendLen != 0 && a.at != nil && a.at.Pos().IsValid() {
		return a.at.Pos()
	}
	return a.pos
}

// impossibleSliceGuard rejects a caller that only launches or accesses
// the array when a known length or capacity comparison has the other result.
func impossibleSliceGuard(at ssa.Instruction) bool {
	if at == nil {
		return false
	}
	size := func(v ssa.Value) (int64, bool) {
		call, ok := v.(*ssa.Call)
		if !ok {
			return bound(v, 0)
		}
		b, ok := call.Call.Value.(*ssa.Builtin)
		if !ok || len(call.Call.Args) != 1 {
			return 0, false
		}
		view, ok := viewOf(call.Call.Args[0], 0)
		if !ok {
			return 0, false
		}
		switch b.Name() {
		case "len":
			return view.end - view.start, true
		case "cap":
			return view.limit - view.start, true
		}
		return 0, false
	}
	dead := false
	visitGuards(at, func(g guard) bool {
		cmp, ok := g.cond.(*ssa.BinOp)
		if !ok || g.loop || g.after {
			return true
		}
		switch cmp.Op {
		case token.EQL, token.NEQ, token.LSS, token.GTR, token.LEQ, token.GEQ:
			x, xok := size(cmp.X)
			y, yok := size(cmp.Y)
			dead = xok && yok && constant.Compare(constant.MakeInt64(x), cmp.Op, constant.MakeInt64(y)) != g.holds
		}
		return !dead
	})
	return dead
}
