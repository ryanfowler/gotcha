package races

import (
	"go/constant"
	"go/token"
	"go/types"
	"strings"

	"golang.org/x/tools/go/ssa"
)

func isNonBodyHTTPReqField(v ssa.Value) bool {
	fa, ok := v.(*ssa.FieldAddr)
	if !ok {
		return false
	}
	ptr, ok := types.Unalias(fa.X.Type()).(*types.Pointer)
	if !ok || !isNamed(ptr.Elem(), "net/http", "Request") {
		return false
	}
	st, ok := ptr.Elem().Underlying().(*types.Struct)
	if !ok || fa.Field < 0 || fa.Field >= st.NumFields() {
		return false
	}
	name := st.Field(fa.Field).Name()
	return name != "Body" && name != "GetBody"
}

// poolUseKind reports how instr uses an alias of a pooled object after Put.
// Returns ("", 0) if instr is not a hazardous post-Put use.
func (c *checker) poolUseKind(instr ssa.Instruction, aliases map[ssa.Value]bool, root ssa.Value, wrappers map[*ssa.Function]int, retSlots map[*ssa.Alloc][]*ssa.Return) (string, token.Pos) {
	switch x := instr.(type) {
	case *ssa.UnOp:
		if x.Op == token.MUL && aliases[x.X] {
			if isNonBodyHTTPReqField(x.X) {
				return "", token.NoPos
			}
			return "read", x.Pos()
		}
	case *ssa.Store:
		if aliases[x.Addr] {
			return "written", x.Pos()
		}
		if aliases[x.Val] {
			switch addr := x.Addr.(type) {
			case *ssa.Alloc:
				// Direct Put followed by return in a function with any defer
				// stores into a synthetic return-slot Alloc.
				for _, ret := range retSlots[addr] {
					if storeReachesReturn(x, addr, ret) {
						return "returned", x.Pos()
					}
				}
			case *ssa.FieldAddr, *ssa.Global:
				return "stored", x.Pos()
			case *ssa.IndexAddr:
				if arr, isLocalArr := addr.X.(*ssa.Alloc); isLocalArr {
					if isPercentPVariadicStore(arr, addr.Index) {
						return "", token.NoPos
					}
					return "used", x.Pos()
				}
				return "stored", x.Pos()
			}
		}
	case *ssa.Lookup:
		if aliases[x.X] {
			return "read", x.Pos()
		}
	case *ssa.MapUpdate:
		if aliases[x.Map] {
			return "written", x.Pos()
		}
		if aliases[x.Value] {
			return "stored", x.Pos()
		}
	case *ssa.Range:
		if aliases[x.X] {
			return "iterated", x.Pos()
		}
	case *ssa.Send:
		if aliases[x.X] {
			return "sent on a channel", x.Pos()
		}
	case *ssa.Return:
		for _, res := range x.Results {
			if aliases[res] {
				return "returned", x.Pos()
			}
		}
	case *ssa.Call:
		if arg, ok := c.poolPutArg(&x.Call, wrappers); ok {
			if poolRootValue(x.Parent(), arg) == root {
				return "double-put", x.Pos()
			}
		}
		if isSafePostPutBuiltin(&x.Call) {
			return "", token.NoPos
		}
		if callUsesAlias(&x.Call, aliases) {
			return "used", x.Pos()
		}
	case *ssa.Defer:
		if arg, ok := c.poolPutArg(&x.Call, wrappers); ok {
			if poolRootValue(x.Parent(), arg) == root {
				// Handled by Case 3 (direct Put + defer Put).
				return "", token.NoPos
			}
		}
		if isSafePostPutBuiltin(&x.Call) {
			return "", token.NoPos
		}
		if callUsesAlias(&x.Call, aliases) {
			return "used", x.Pos()
		}
	case *ssa.Go:
		if callUsesAlias(&x.Call, aliases) {
			return "used in a goroutine", x.Pos()
		}
	}
	return "", token.NoPos
}

// isPercentPVariadicStore reports whether a store into local variadic array arr
// at index idx is used exclusively as a %p or %T argument in a printf-style
// call (any Call, Defer, or Go whose arguments end with a constant format
// string followed by the variadic []any slice).
func isPercentPVariadicStore(arr *ssa.Alloc, idxVal ssa.Value) bool {
	ic, ok := idxVal.(*ssa.Const)
	if !ok || ic.Value == nil {
		return false
	}
	slot, ok := constant.Int64Val(ic.Value)
	if !ok || slot < 0 {
		return false
	}
	refs := arr.Referrers()
	if refs == nil {
		return false
	}
	var sl *ssa.Slice
	for _, r := range *refs {
		switch x := r.(type) {
		case *ssa.IndexAddr, *ssa.DebugRef:
		case *ssa.Slice:
			if sl != nil {
				return false
			}
			sl = x
		default:
			return false
		}
	}
	if sl == nil || sl.Referrers() == nil {
		return false
	}
	var call ssa.CallInstruction
	for _, r := range *sl.Referrers() {
		switch x := r.(type) {
		case ssa.CallInstruction:
			if call != nil {
				return false
			}
			call = x
		case *ssa.DebugRef:
		default:
			return false
		}
	}
	if call == nil {
		return false
	}
	args := call.Common().Args
	if len(args) < 2 || args[len(args)-1] != sl {
		return false
	}
	fc, ok := args[len(args)-2].(*ssa.Const)
	if !ok || fc.Value == nil || fc.Value.Kind() != constant.String {
		return false
	}
	return formatArgIsOnlySafeVerb(constant.StringVal(fc.Value), int(slot))
}

// formatArgIsOnlySafeVerb reports whether the 0-based variadic argument slot in
// printf format string format is formatted exclusively with %p or %T (neither
// of which dereferences the pointer). Supports flags, width/precision (*), and
// explicit argument indexes ([n]).
func formatArgIsOnlySafeVerb(format string, slot int) bool {
	parseBracketIndex := func(s string, pos int) (idx int, next int, ok bool) {
		if pos >= len(s) || s[pos] != '[' {
			return -1, pos, false
		}
		j := pos + 1
		if j >= len(s) || s[j] < '0' || s[j] > '9' {
			return -1, pos, false
		}
		val := 0
		for j < len(s) && s[j] >= '0' && s[j] <= '9' {
			val = val*10 + int(s[j]-'0')
			j++
		}
		if j >= len(s) || s[j] != ']' || val < 1 {
			return -1, pos, false
		}
		return val - 1, j + 1, true
	}

	seen := false
	nextArg := 0
	for i := 0; i < len(format); i++ {
		if format[i] != '%' {
			continue
		}
		i++
		if i >= len(format) {
			return false
		}
		if format[i] == '%' {
			continue
		}
		// Flags.
		for i < len(format) && strings.ContainsRune("+-# 0", rune(format[i])) {
			i++
		}
		// Optional explicit index before width/verb.
		verbArg := -1
		if idx, next, ok := parseBracketIndex(format, i); ok {
			verbArg = idx
			i = next
		}
		// Width: digits or '*' (possibly with preceding [n]).
		if i < len(format) && format[i] == '*' {
			wArg := nextArg
			if verbArg >= 0 {
				wArg = verbArg
				verbArg = -1
			}
			if wArg == slot {
				return false
			}
			nextArg = wArg + 1
			i++
		} else {
			for i < len(format) && format[i] >= '0' && format[i] <= '9' {
				i++
			}
		}
		// Optional precision.
		if i < len(format) && format[i] == '.' {
			i++
			pIdx := -1
			if idx, next, ok := parseBracketIndex(format, i); ok {
				pIdx = idx
				i = next
			}
			if i < len(format) && format[i] == '*' {
				pArg := nextArg
				if pIdx >= 0 {
					pArg = pIdx
				}
				if pArg == slot {
					return false
				}
				nextArg = pArg + 1
				i++
			} else {
				for i < len(format) && format[i] >= '0' && format[i] <= '9' {
					i++
				}
			}
		}
		// Optional explicit index immediately before verb.
		if idx, next, ok := parseBracketIndex(format, i); ok {
			verbArg = idx
			i = next
		}
		if i >= len(format) {
			return false
		}
		verb := format[i]
		if verbArg < 0 {
			verbArg = nextArg
		}
		if verbArg == slot {
			if verb != 'p' && verb != 'T' {
				return false
			}
			seen = true
		}
		nextArg = verbArg + 1
	}
	return seen
}

// isSafePostPutBuiltin reports whether common is a builtin that only inspects
// a slice header (len/cap) without touching its backing array.
func isSafePostPutBuiltin(common *ssa.CallCommon) bool {
	b, ok := common.Value.(*ssa.Builtin)
	if !ok || len(common.Args) != 1 {
		return false
	}
	if b.Name() != "len" && b.Name() != "cap" {
		return false
	}
	// For slices, len/cap only reads the local slice header.
	// For maps, len(m) reads the map header concurrently with mutations.
	_, isSlice := common.Args[0].Type().Underlying().(*types.Slice)
	return isSlice
}

func callUsesAlias(common *ssa.CallCommon, aliases map[ssa.Value]bool) bool {
	if common.IsInvoke() && aliases[common.Value] {
		return true
	}
	for _, arg := range common.Args {
		if aliases[arg] {
			return true
		}
	}
	return false
}
