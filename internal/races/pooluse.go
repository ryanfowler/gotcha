package races

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

func isNonBodyHTTPReqField(v ssa.Value) bool {
	fa, ok := v.(*ssa.FieldAddr)
	if !ok {
		return false
	}
	ptr, ok := types.Unalias(fa.X.Type()).(*types.Pointer)
	if !ok || !engine.IsNamed(ptr.Elem(), "net/http", "Request") {
		return false
	}
	f, ok := engine.FieldVar(fa)
	if !ok {
		return false
	}
	name := f.Name()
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
					if isAddressPrint(arr) {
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

// isAddressPrint reports whether arr has the arguments of a call with a constant format, such as fmt.Printf, that possibly prints only the
// address or the type of one of them. The check does not find out which argument that is.
func isAddressPrint(arr *ssa.Alloc) bool {
	for _, ref := range *arr.Referrers() {
		args, ok := ref.(*ssa.Slice)
		if !ok {
			continue
		}
		for _, use := range *args.Referrers() {
			call, ok := use.(ssa.CallInstruction)
			if !ok || len(call.Common().Args) < 2 {
				continue
			}
			format, ok := call.Common().Args[len(call.Common().Args)-2].(*ssa.Const)
			if ok && format.Value != nil && format.Value.Kind() == constant.String && printsAddress(constant.StringVal(format.Value)) {
				return true
			}
		}
	}
	return false
}

// printsAddress reports whether the format has a verb %p or %T, possibly with flags, a width, or an index.
func printsAddress(format string) bool {
	verbs := strings.Split(strings.ReplaceAll(format, "%%", ""), "%")
	return slices.ContainsFunc(verbs[1:], func(text string) bool {
		verb := strings.TrimLeft(text, "+-# 0123456789.*[]")
		return strings.HasPrefix(verb, "p") || strings.HasPrefix(verb, "T")
	})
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
