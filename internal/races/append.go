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

// sliceView uses element offsets in a single backing array.
// When sym is nil, start/end/limit are absolute constant offsets.
// When sym is non-nil, end/limit are offsets relative to symbolic base sym
// (used for dynamic makes such as make([]T, n, n+k) and reslices s[:n+a:n+b]).
type sliceView struct {
	array             ssa.Value
	sym               ssa.Value
	start, end, limit int64
	limitLowerBound   bool
}

const maxLinearOffset = 1 << 20

func isSafeIndexInt(t types.Type) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && (b.Kind() == types.Int || b.Kind() == types.Int64)
}

// isImmutableLenBase reports whether v is a value whose length cannot change
// between separate len(v) calls on the same SSA value (slices and strings).
// Maps and channels are excluded because their lengths can mutate in place.
func isImmutableLenBase(v ssa.Value) bool {
	if v == nil {
		return false
	}
	switch t := v.Type().Underlying().(type) {
	case *types.Slice:
		return true
	case *types.Basic:
		return t.Info()&types.IsString != 0
	}
	return false
}

// parseLinear decomposes v into (sym, offset, nonNeg, ok) representing
// sym + offset (with sym == nil for a pure integer constant). nonNeg is true
// when sym is proven >= 0 (e.g. derived from builtin len/cap). To avoid
// wraparound on small integer types, symbolic arithmetic is restricted to
// int/int64 with small bounded offsets.
//
// parseLinear, viewOf, appendCount and helperSliceView call each other. depth
// counts the steps of all of them, because a variable can be assigned from itself.
func parseLinear(v ssa.Value, depth int) (ssa.Value, int64, bool, bool) {
	if v == nil || depth >= engine.MaxSteps {
		return nil, 0, false, false
	}
	if k, ok := v.(*ssa.Const); ok && k.Value != nil && k.Value.Kind() == constant.Int {
		n, exact := constant.Int64Val(k.Value)
		return nil, n, n >= 0, exact && n >= 0 && n <= maxLinearOffset
	}
	if !isSafeIndexInt(v.Type()) {
		return nil, 0, false, false
	}
	if bin, ok := v.(*ssa.BinOp); ok {
		switch bin.Op {
		case token.ADD:
			if k, ok := bin.Y.(*ssa.Const); ok && k.Value != nil && k.Value.Kind() == constant.Int {
				if n, exact := constant.Int64Val(k.Value); exact && n >= -maxLinearOffset && n <= maxLinearOffset {
					if sym, baseOff, nn, bok := parseLinear(bin.X, depth+1); bok {
						off := baseOff + n
						if off >= -maxLinearOffset && off <= maxLinearOffset && (sym != nil || off >= 0) {
							return sym, off, nn, true
						}
					}
				}
			}
			if k, ok := bin.X.(*ssa.Const); ok && k.Value != nil && k.Value.Kind() == constant.Int {
				if n, exact := constant.Int64Val(k.Value); exact && n >= -maxLinearOffset && n <= maxLinearOffset {
					if sym, baseOff, nn, bok := parseLinear(bin.Y, depth+1); bok {
						off := baseOff + n
						if off >= -maxLinearOffset && off <= maxLinearOffset && (sym != nil || off >= 0) {
							return sym, off, nn, true
						}
					}
				}
			}
			return nil, 0, false, false
		case token.SUB:
			if k, ok := bin.Y.(*ssa.Const); ok && k.Value != nil && k.Value.Kind() == constant.Int {
				if n, exact := constant.Int64Val(k.Value); exact && n >= -maxLinearOffset && n <= maxLinearOffset {
					if sym, baseOff, nn, bok := parseLinear(bin.X, depth+1); bok {
						off := baseOff - n
						if off >= -maxLinearOffset && off <= maxLinearOffset && (sym != nil || off >= 0) {
							return sym, off, nn, true
						}
					}
				}
			}
			return nil, 0, false, false
		}
		return nil, 0, false, false
	}
	if call, ok := v.(*ssa.Call); ok {
		if b, ok := call.Call.Value.(*ssa.Builtin); ok && len(call.Call.Args) == 1 {
			switch b.Name() {
			case "len":
				arg := call.Call.Args[0]
				if ms, ok := arg.(*ssa.MakeSlice); ok {
					sym, off, nn, ok := parseLinear(ms.Len, depth+1)
					return sym, off, nn || off <= 0, ok
				}
				if sl, ok := arg.(*ssa.Slice); ok {
					if view, ok := viewOf(sl, depth+1); ok && view.sym == nil {
						return nil, view.end - view.start, true, true
					}
				}
				if isImmutableLenBase(arg) {
					return arg, 0, true, true
				}
				// Mutable containers (map, chan): preserve the call identity
				// while recording that len(...) >= 0.
				return v, 0, true, true
			case "cap":
				return v, 0, true, true
			}
		}
	}
	return v, 0, false, true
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

func appendCount(src ssa.Value, depth int) (int64, bool) {
	if k, ok := src.(*ssa.Const); ok && k.Value != nil && k.Value.Kind() == constant.String {
		return int64(len(constant.StringVal(k.Value))), true
	}
	if view, ok := viewOf(src, depth); ok && view.sym == nil {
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
			n, ok := appendCount(x.Call.Args[1], depth+1)
			if !ok || n < 0 || base.end+n > base.limit {
				return sliceView{}, false
			}
			return sliceView{base.array, base.sym, base.start, base.end + n, base.limit, base.limitLowerBound}, true
		}
		if callee := x.Call.StaticCallee(); callee != nil && !x.Call.IsInvoke() && callee.Pkg != nil && len(callee.Blocks) > 0 && callee.Signature.Results().Len() == 1 {
			if view, ok := helperSliceView(callee, x.Call.Args, depth+1); ok {
				return view, true
			}
		}
	case *ssa.MakeSlice:
		lenSym, lenOff, lenNN, lok := parseLinear(x.Len, depth+1)
		if !lok {
			return sliceView{}, false
		}
		capSym, capOff, capNN, cok := lenSym, lenOff, lenNN, true
		if x.Cap != x.Len {
			capSym, capOff, capNN, cok = parseLinear(x.Cap, depth+1)
		}
		if cok && lenSym == capSym && capOff >= lenOff {
			if lenSym == nil {
				if lenOff >= 0 {
					return sliceView{array: x, start: 0, end: lenOff, limit: capOff}, true
				}
			} else {
				return sliceView{array: x, sym: lenSym, start: 0, end: lenOff, limit: capOff}, true
			}
		}
		// make([]T, c, nonNeg+k) where c >= 0 and k >= c: since nonNeg >= 0,
		// cap >= k >= c is guaranteed with limit as a lower bound.
		if cok && lenSym == nil && lenOff >= 0 && capSym != nil && capNN && capOff >= lenOff {
			return sliceView{array: x, start: 0, end: lenOff, limit: capOff, limitLowerBound: true}, true
		}
	case *ssa.Slice:
		base, ok := viewOf(x.X, depth+1)
		if !ok {
			// Any slice s resliced as s[low:len(s)-k] (low >= 0, k >= 1) has at
			// least k spare elements in s's backing array, since cap(s) >= len(s)
			// and the slice expression panics if len(s) < low+k.
			if _, isSlice := x.X.Type().Underlying().(*types.Slice); x.High != nil && isSlice {
				low, lok := bound(x.Low, 0)
				if !lok || low < 0 {
					return sliceView{}, false
				}
				hSym, hiOff, _, hok := parseLinear(x.High, depth+1)
				if hok && hSym == x.X && hiOff < 0 {
					maxOff := int64(0)
					lowerBound := true
					if x.Max != nil {
						mSym, mo, _, mok := parseLinear(x.Max, depth+1)
						if !mok || mSym != x.X || mo < hiOff || mo > 0 {
							return sliceView{}, false
						}
						maxOff = mo
						lowerBound = false
					}
					return sliceView{array: x.X, sym: x.X, start: low, end: hiOff, limit: maxOff, limitLowerBound: lowerBound}, true
				}
			}
			return sliceView{}, false
		}
		if base.sym != nil {
			// Dynamic symbolic slice: require low == 0 (or omitted), and high/max
			// linear in base.sym. Indices into base are offset by base.start in
			// the backing array.
			if base.start > maxLinearOffset {
				return sliceView{}, false
			}
			if x.Low != nil {
				if low, lok := bound(x.Low, 0); !lok || low != 0 {
					return sliceView{}, false
				}
			}
			hiOff := base.end
			if x.High != nil {
				hSym, ho, _, hok := parseLinear(x.High, depth+1)
				if !hok || hSym != base.sym {
					return sliceView{}, false
				}
				hiOff = ho + base.start
			}
			maxOff := base.limit
			lowerBound := base.limitLowerBound
			if x.Max != nil {
				mSym, mo, _, mok := parseLinear(x.Max, depth+1)
				if !mok || mSym != base.sym {
					return sliceView{}, false
				}
				maxOff = mo + base.start
				lowerBound = false
			}
			if hiOff <= maxOff && (maxOff <= base.limit || base.limitLowerBound) {
				return sliceView{array: base.array, sym: base.sym, start: base.start, end: hiOff, limit: maxOff, limitLowerBound: lowerBound}, true
			}
			return sliceView{}, false
		}
		low, lok := bound(x.Low, 0)
		high, hok := bound(x.High, base.end-base.start)
		if !hok && x.High != nil {
			if hSym, ho, _, ok := parseLinear(x.High, depth+1); ok && hSym == nil {
				high, hok = ho, true
			}
		}
		max, mok := bound(x.Max, base.limit-base.start)
		if !mok && x.Max != nil {
			if mSym, mo, _, ok := parseLinear(x.Max, depth+1); ok && mSym == nil {
				max, mok = mo, true
			}
		}
		if lok && hok && mok && low <= high && high <= max && (max <= base.limit-base.start || (base.limitLowerBound && x.Max != nil)) {
			lowerBound := base.limitLowerBound && x.Max == nil
			return sliceView{base.array, nil, base.start + low, base.start + high, base.start + max, lowerBound}, true
		}
	}
	if ptr, ok := v.Type().Underlying().(*types.Pointer); ok {
		if arr, ok := ptr.Elem().Underlying().(*types.Array); ok {
			return sliceView{v, nil, 0, arr.Len(), arr.Len(), false}, true
		}
	}
	return sliceView{}, false
}

// helperSliceView resolves a same-package helper function that unconditionally
// returns one of its slice parameters (or a constant reslice of that parameter)
// without any deferred functions that could mutate named results.
func helperSliceView(callee *ssa.Function, args []ssa.Value, depth int) (sliceView, bool) {
	if depth >= engine.MaxSteps {
		return sliceView{}, false
	}
	// Reject helpers with any defer that could modify named results.
	for _, b := range callee.Blocks {
		for _, instr := range b.Instrs {
			if _, isDefer := instr.(*ssa.Defer); isDefer {
				return sliceView{}, false
			}
		}
	}
	var retVal ssa.Value
	for _, b := range callee.Blocks {
		if len(b.Instrs) == 0 || b == callee.Recover {
			continue
		}
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || len(ret.Results) != 1 {
			continue
		}
		v := engine.ReturnedValue(ret, 0)
		if retVal != nil && retVal != v {
			return sliceView{}, false
		}
		retVal = v
	}
	if retVal == nil {
		return sliceView{}, false
	}
	// Peel at most one reslice around a parameter.
	switch x := retVal.(type) {
	case *ssa.Parameter:
		for i, p := range callee.Params {
			if p == x && i < len(args) {
				return viewOf(args[i], depth+1)
			}
		}
	case *ssa.Slice:
		param, ok := x.X.(*ssa.Parameter)
		if !ok {
			return sliceView{}, false
		}
		for i, p := range callee.Params {
			if p == param && i < len(args) {
				base, ok := viewOf(args[i], depth+1)
				if !ok || base.sym != nil {
					return sliceView{}, false
				}
				low, lok := bound(x.Low, 0)
				high, hok := bound(x.High, base.end-base.start)
				max, mok := bound(x.Max, base.limit-base.start)
				if lok && hok && mok && low <= high && high <= max && max <= base.limit-base.start {
					return sliceView{base.array, nil, base.start + low, base.start + high, base.start + max, base.limitLowerBound && x.Max == nil}, true
				}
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
	n, _ := appendCount(src, 0)
	if n == 0 || !engine.Sized(slice.Elem()) || c.pass.TypesSizes.Sizeof(slice.Elem()) <= 0 {
		return access{}, false
	}
	// A reslice inside a closure is local, but its array can belong to
	// the parent. Resolve its offset before translating the access.
	if view, known := viewOf(dst, 0); known {
		if n > view.limit-view.end {
			return access{}, false
		}
		if view.sym != nil {
			// Dynamic symbolic slice: keep useAppend on dst so elementRange
			// recovers (view.array, view.sym, view.end, view.end+n).
			loc, ok := lc.Locate(dst)
			if !ok {
				return access{}, false
			}
			return access{at: instr, pos: instr.Pos(), loc: loc, use: useAppend, write: true, appendLen: n}, true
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
func elementRange(a *access) (engine.Location, ssa.Value, ssa.Value, int64, int64, bool) {
	path := a.loc.Path
	switch a.use {
	case useAppend:
		if path != "" {
			return engine.Location{}, nil, nil, 0, 0, false
		}
	case useMemory, useAppendAt:
		if path == "" {
			return engine.Location{}, nil, nil, 0, 0, false
		}
	default:
		return engine.Location{}, nil, nil, 0, 0, false
	}
	v, ok := viewOf(a.loc.Root, 0)
	if !ok {
		if a.use == useAppendAt {
			if prefix, idx, limit, ok := resolveFieldArray(a.loc.Root, path); ok {
				if a.appendLen > 0 && idx+a.appendLen <= limit {
					return engine.Location{Root: a.loc.Root, Path: prefix}, nil, nil, idx, idx + a.appendLen, true
				}
			}
		}
		return engine.Location{}, nil, nil, 0, 0, false
	}
	arrLoc, ok := (engine.Locator{}).Locate(v.array)
	if !ok {
		return engine.Location{}, nil, nil, 0, 0, false
	}
	if a.use == useAppend {
		if a.appendLen > v.limit-v.end {
			return engine.Location{}, nil, nil, 0, 0, false
		}
		return arrLoc, v.array, v.sym, v.end, v.end + a.appendLen, true
	}
	if v.sym != nil {
		// Symbolic dynamic views only compare append intervals relative to v.sym.
		return engine.Location{}, nil, nil, 0, 0, false
	}
	if a.use == useMemory && path == "[*]" {
		if v.end <= v.start {
			return engine.Location{}, nil, nil, 0, 0, false
		}
		return arrLoc, v.array, nil, v.start, v.end, true
	}
	if a.use == useMemory && path == "[0..]" {
		n, ok := copyAccessLen(a, v)
		if !ok || n <= 0 {
			return engine.Location{}, nil, nil, 0, 0, false
		}
		return arrLoc, v.array, nil, v.start, v.start + n, true
	}
	steps, ok := engine.ParsePath(path)
	if !ok || len(steps) == 0 || steps[0].Kind != engine.StepIndex {
		return engine.Location{}, nil, nil, 0, 0, false
	}
	if len(steps) > 1 {
		// The whole element includes inline fields and array elements,
		// but not the data behind a pointer, map or slice stored in it.
		element := a.loc
		element.Path = steps[0].String()
		if a.use != useMemory || !element.Overlaps(a.loc) {
			return engine.Location{}, nil, nil, 0, 0, false
		}
	}
	idx := steps[0].Index
	if idx < 0 || idx >= v.limit-v.start {
		return engine.Location{}, nil, nil, 0, 0, false
	}
	start := v.start + idx
	if a.use == useAppendAt {
		if a.appendLen > v.limit-start {
			return engine.Location{}, nil, nil, 0, 0, false
		}
		return arrLoc, v.array, nil, start, start + a.appendLen, true
	}
	if start >= v.end {
		return engine.Location{}, nil, nil, 0, 0, false
	}
	return arrLoc, v.array, nil, start, start + 1, true
}

// resolveFieldArray walks root's type along path to the final constant index
// step [k] (e.g. ".cells[0].data[1]"), requiring every step to stay inline
// (no pointer/slice dereference "*" or dynamic index "[?]") and the final
// indexed container to be a fixed-size Go array. Returns the prefix before [k],
// index k, and the array's length.
func resolveFieldArray(root ssa.Value, path string) (prefix string, idx, limit int64, ok bool) {
	if root == nil {
		return "", 0, 0, false
	}
	steps, parsed := engine.ParsePath(path)
	if !parsed || len(steps) == 0 {
		return "", 0, 0, false
	}
	t := root.Type()
	if ptr, isPtr := t.Underlying().(*types.Pointer); isPtr {
		t = ptr.Elem()
	}
	for i, step := range steps {
		switch step.Kind {
		case engine.StepField:
			st, isStruct := t.Underlying().(*types.Struct)
			if !isStruct {
				return "", 0, 0, false
			}
			found := false
			for j := range st.NumFields() {
				if st.Field(j).Name() == step.Name {
					t, found = st.Field(j).Type(), true
					break
				}
			}
			if !found {
				return "", 0, 0, false
			}
		case engine.StepIndex:
			arr, isArr := t.Underlying().(*types.Array)
			if !isArr || step.Index < 0 || step.Index > arr.Len() {
				return "", 0, 0, false
			}
			if i == len(steps)-1 {
				return engine.FormatPath(steps[:i]), step.Index, arr.Len(), true
			}
			if step.Index >= arr.Len() {
				return "", 0, 0, false
			}
			t = arr.Elem()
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
	arrSteps, ok1 := engine.ParsePath(arrLoc.Path)
	accSteps, ok2 := engine.ParsePath(a.loc.Path)
	if !ok1 || !ok2 || len(accSteps) <= len(arrSteps) {
		return 0, 0, false
	}
	for i := range arrSteps {
		if accSteps[i] != arrSteps[i] {
			return 0, 0, false
		}
	}
	elemStep := accSteps[len(arrSteps)]
	if elemStep.Kind != engine.StepIndex || elemStep.Index < 0 {
		return 0, 0, false
	}
	if len(accSteps) > len(arrSteps)+1 {
		element := a.loc
		element.Path = engine.FormatPath(accSteps[:len(arrSteps)+1])
		if !element.Overlaps(a.loc) {
			return 0, 0, false
		}
	}
	return elemStep.Index, elemStep.Index + 1, true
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
	otherLen, ok := appendCount(other, 0)
	if !ok {
		return 0, false
	}
	return min(v.end-v.start, otherLen), true
}

func indexPath(i int64) string { return "[" + strconv.FormatInt(i, 10) + "]" }

// appendConflict resolves copies of the two accesses to one element
// in their intersection. Ordering uses the birth of the backing array.
func (c *checker) appendConflict(x, y access) (access, access, bool) {
	locA, rawA, symA, aStart, aEnd, okA := elementRange(&x)
	locB, rawB, symB, bStart, bEnd, okB := elementRange(&y)
	if okA && !okB && symA == nil {
		if bs, be, ok := memoryIndexInArray(&y, locA); ok {
			locB, rawB, symB, bStart, bEnd, okB = locA, rawA, nil, bs, be, true
		}
	} else if !okA && okB && symB == nil {
		if as, ae, ok := memoryIndexInArray(&x, locB); ok {
			locA, rawA, symA, aStart, aEnd, okA = locB, rawB, nil, as, ae, true
		}
	}
	if !okA || !okB || symA != symB || aStart >= bEnd || bStart >= aEnd || !locA.Same(locB) {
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
	} else if ms, ok := locA.Root.(*ssa.MakeSlice); ok {
		if name := c.makeSliceName(ms.Pos()); name != "" {
			locA = locA.WithRootName(name)
		}
	}
	if symA == nil {
		locA.Path += indexPath(max(aStart, bStart))
	} else {
		locA.Path += "[*]"
	}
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
	size := func(v ssa.Value) (ssa.Value, int64, bool, bool) {
		call, ok := v.(*ssa.Call)
		if !ok {
			n, bok := bound(v, 0)
			return nil, n, false, bok
		}
		b, ok := call.Call.Value.(*ssa.Builtin)
		if !ok || len(call.Call.Args) != 1 {
			return nil, 0, false, false
		}
		view, ok := viewOf(call.Call.Args[0], 0)
		if !ok {
			return nil, 0, false, false
		}
		switch b.Name() {
		case "len":
			return view.sym, view.end - view.start, false, true
		case "cap":
			return view.sym, view.limit - view.start, view.limitLowerBound, true
		}
		return nil, 0, false, false
	}
	dead := false
	visitGuards(at, func(g guard) bool {
		cmp, ok := g.cond.(*ssa.BinOp)
		if !ok || g.loop || g.after {
			return true
		}
		switch cmp.Op {
		case token.EQL, token.NEQ, token.LSS, token.GTR, token.LEQ, token.GEQ:
			xSym, x, xLB, xok := size(cmp.X)
			ySym, y, yLB, yok := size(cmp.Y)
			if !xok || !yok || xSym != ySym {
				return true
			}
			if !xLB && !yLB {
				dead = constant.Compare(constant.MakeInt64(x), cmp.Op, constant.MakeInt64(y)) != g.holds
			} else if !xLB && yLB {
				// x is exact, actualY >= y.
				switch {
				case x < y:
					dead = constant.Compare(constant.MakeInt64(x), cmp.Op, constant.MakeInt64(y)) != g.holds
				case x == y:
					if cmp.Op == token.GTR {
						dead = g.holds // x > actualY is impossible
					} else if cmp.Op == token.LEQ {
						dead = !g.holds // x <= actualY is always true
					}
				}
			} else if xLB && !yLB {
				// actualX >= x, y is exact.
				switch {
				case x > y:
					dead = constant.Compare(constant.MakeInt64(x), cmp.Op, constant.MakeInt64(y)) != g.holds
				case x == y:
					if cmp.Op == token.LSS {
						dead = g.holds // actualX < y is impossible
					} else if cmp.Op == token.GEQ {
						dead = !g.holds // actualX >= y is always true
					}
				}
			}
		}
		return !dead
	})
	return dead
}
