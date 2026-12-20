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
	default:
		if ptr, ok := v.Type().Underlying().(*types.Pointer); ok {
			if arr, ok := ptr.Elem().Underlying().(*types.Array); ok {
				return sliceView{v, 0, arr.Len(), arr.Len()}, true
			}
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
	var n int64
	if k, ok := src.(*ssa.Const); ok && k.Value != nil && k.Value.Kind() == constant.String {
		n = int64(len(constant.StringVal(k.Value)))
	} else if view, ok := viewOf(src, 0); ok {
		n = view.end - view.start
	}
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

// elementRange resolves a pending append or a single constant-index access.
// A header access, an unknown index and a sweep of the visible prefix do
// not establish an overlap with spare capacity.
func elementRange(a *access) (sliceView, bool) {
	path := a.loc.Path
	switch a.use {
	case useAppend:
		if path != "" {
			return sliceView{}, false
		}
	case useMemory, useAppendAt:
		if !strings.HasPrefix(path, "[") {
			return sliceView{}, false
		}
	default:
		return sliceView{}, false
	}
	v, ok := viewOf(a.loc.Root, 0)
	if !ok {
		return sliceView{}, false
	}
	if a.use == useAppend {
		if a.appendLen > v.limit-v.end {
			return sliceView{}, false
		}
		v.start, v.end = v.end, v.end+a.appendLen
		return v, true
	}
	digits, rest, ok := strings.Cut(path[1:], "]")
	if !ok {
		return sliceView{}, false
	}
	if rest != "" {
		// The whole element includes inline fields and array elements,
		// but not the data behind a pointer, map or slice stored in it.
		element := a.loc
		element.Path = path[:len(path)-len(rest)]
		if a.use != useMemory || !element.Overlaps(a.loc) {
			return sliceView{}, false
		}
	}
	idx, err := strconv.ParseInt(digits, 10, 64)
	if err != nil || idx < 0 || idx >= v.limit-v.start {
		return sliceView{}, false
	}
	v.start += idx
	if a.use == useAppendAt {
		if a.appendLen > v.limit-v.start {
			return sliceView{}, false
		}
		v.end = v.start + a.appendLen
	} else {
		if v.start >= v.end {
			return sliceView{}, false
		}
		v.end = v.start + 1
	}
	return v, true
}

func indexPath(i int64) string { return "[" + strconv.FormatInt(i, 10) + "]" }

// appendConflict resolves copies of the two accesses to one element
// in their intersection. Ordering uses the birth of the backing array.
func (c *checker) appendConflict(x, y access) (access, access, bool) {
	a, ok := elementRange(&x)
	if !ok {
		return x, y, false
	}
	b, ok := elementRange(&y)
	if !ok || a.array != b.array || a.start >= b.end || b.start >= a.end {
		return x, y, false
	}
	if impossibleSliceGuard(x.at) || impossibleSliceGuard(y.at) || impossibleSliceGuard(x.bodyAt) || impossibleSliceGuard(y.bodyAt) {
		return x, y, false
	}
	loc, ok := (engine.Locator{}).Locate(a.array)
	if !ok {
		return x, y, false
	}
	if alloc, ok := a.array.(*ssa.Alloc); ok && alloc.Comment == "makeslice" {
		loc = loc.WithRootName(c.makeSliceName(alloc.Pos()))
	}
	loc.Path += indexPath(max(a.start, b.start))
	x.loc, y.loc = loc, loc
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
