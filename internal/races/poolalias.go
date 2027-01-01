package races

import (
	"go/token"
	"go/types"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

func unwrapMakeInterface(v ssa.Value) ssa.Value {
	for {
		switch x := v.(type) {
		case *ssa.MakeInterface:
			v = x.X
		case *ssa.ChangeInterface:
			v = x.X
		case *ssa.ChangeType:
			v = x.X
		default:
			return v
		}
	}
}

// collectReturnSlots maps each unescaped synthetic return-slot Alloc in fn to
// all Return instructions that load it.
func collectReturnSlots(fn *ssa.Function) map[*ssa.Alloc][]*ssa.Return {
	var slots map[*ssa.Alloc][]*ssa.Return
	for _, b := range fn.Blocks {
		if b == fn.Recover || (b != fn.Blocks[0] && len(b.Preds) == 0) || engine.Excluded(b) {
			continue
		}
		for _, instr := range b.Instrs {
			ret, ok := instr.(*ssa.Return)
			if !ok {
				continue
			}
			for _, res := range ret.Results {
				load, ok := res.(*ssa.UnOp)
				if !ok || load.Op != token.MUL {
					continue
				}
				alloc, ok := load.X.(*ssa.Alloc)
				if !ok || !isUnescapedReturnSlot(fn, alloc) {
					continue
				}
				if slots == nil {
					slots = make(map[*ssa.Alloc][]*ssa.Return)
				}
				slots[alloc] = append(slots[alloc], ret)
			}
		}
	}
	return slots
}

// collectPoolAliases returns the values of walkPoolAliases that can still use the memory of the object when one of ends
// runs. The code owns a slice that it read from the object, if each path replaces the object after that:
//
//	out := buf.Bytes()
//	*buf = bytes.Buffer{} // the memory belongs to out now
//	pool.Put(buf)
//
// Without ends, the result has all values.
func collectPoolAliases(fn *ssa.Function, root ssa.Value, ends ...ssa.Instruction) map[ssa.Value]bool {
	all := walkPoolAliases(fn, root, func(ssa.Instruction, ssa.Value) bool { return false })
	if len(ends) == 0 {
		return all
	}
	r := replacements{fn: fn, root: root, aliases: all, ends: ends}
	return walkPoolAliases(fn, root, r.giveMemoryTo)
}

// walkPoolAliases collects SSA values in the same function that directly
// alias root's backing memory: root itself, loads from an unmutated local
// capture cell storing root, address derivations (FieldAddr, IndexAddr),
// subslices (Slice), (*bytes.Buffer).Bytes()/AvailableBuffer(), local pure
// backing-slice getters (via engine.ResultAliasesParamBacking), and direct
// dereference *root when root is *[]T or *map[K]V.
//
// It does not follow loads of pointer, interface, map, or slice-element fields,
// because those may hold caller-owned or freshly allocated objects rather than
// pooled backing storage. It also does not follow the result of an instruction
// that reads the memory of the object at place if isOwned returns true.
func walkPoolAliases(fn *ssa.Function, root ssa.Value, isOwned func(read ssa.Instruction, place ssa.Value) bool) map[ssa.Value]bool {
	aliases := map[ssa.Value]bool{root: true}
	rootVals := map[ssa.Value]bool{root: true}
	queue := []ssa.Value{root}
	add := func(v ssa.Value) {
		if v != nil && !aliases[v] {
			aliases[v] = true
			queue = append(queue, v)
		}
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		refs := cur.Referrers()
		if refs == nil {
			continue
		}
		for _, r := range *refs {
			switch x := r.(type) {
			case *ssa.Store:
				// Follow root stored into an unmutated local capture cell
				// (e.g. when a closure captures buf or bp).
				if cur == root && x.Val == root && x.Parent() == fn {
					if alloc, ok := x.Addr.(*ssa.Alloc); ok {
						if val, ok := soleLocalStoreValue(alloc); ok && val == root {
							if arefs := alloc.Referrers(); arefs != nil {
								for _, ar := range *arefs {
									if load, ok := ar.(*ssa.UnOp); ok && load.Op == token.MUL && load.Parent() == fn {
										rootVals[load] = true
										add(load)
									}
								}
							}
						}
					}
				}
			case *ssa.MakeInterface:
				if x.X == cur {
					add(x)
				}
			case *ssa.ChangeInterface:
				if x.X == cur {
					add(x)
				}
			case *ssa.ChangeType:
				if x.X == cur {
					add(x)
				}
			case *ssa.FieldAddr:
				if x.X == cur {
					add(x)
				}
			case *ssa.IndexAddr:
				if x.X == cur {
					add(x)
				}
			case *ssa.Slice:
				if x.X == cur {
					add(x)
				}
			case *ssa.UnOp:
				// Only follow direct dereference *root (or *captureLoad) for pooled *[]T / *map[K]V.
				if x.Op == token.MUL && rootVals[x.X] && !isOwned(x, x.X) {
					switch x.Type().Underlying().(type) {
					case *types.Slice, *types.Map:
						add(x)
					}
				}
			case *ssa.Call:
				if isBytesBufferAliasMethod(&x.Call, cur) {
					if !isOwned(x, cur) {
						add(x)
					}
				} else if resIdx, ok := retainingWrapperResult(&x.Call, cur); ok {
					if resIdx < 0 {
						add(x)
					} else if crefs := x.Referrers(); crefs != nil {
						for _, cr := range *crefs {
							if ext, ok := cr.(*ssa.Extract); ok && ext.Index == resIdx {
								add(ext)
							}
						}
					}
				} else if callee := x.Call.StaticCallee(); callee != nil && !x.Call.IsInvoke() && callee.Signature != nil {
					if callee.Signature.Results().Len() == 1 {
						if idx, ok := engine.ResultAliasesParamBacking(callee, 0); ok && idx < len(x.Call.Args) && x.Call.Args[idx] == cur {
							add(x)
						}
					} else if crefs := x.Referrers(); crefs != nil {
						for _, cr := range *crefs {
							if ext, ok := cr.(*ssa.Extract); ok {
								if idx, ok := engine.ResultAliasesParamBacking(callee, ext.Index); ok && idx < len(x.Call.Args) && x.Call.Args[idx] == cur {
									add(ext)
								}
							}
						}
					}
				}
			}
		}
	}
	return aliases
}

// retainingWrapperResult reports whether common is a known stdlib wrapper
// constructor that retains cur's backing storage without copying (such as
// bytes.NewReader, io.NopCloser, bufio.NewReader, or http.NewRequest).
// Returns (-1, true) for single-value results or (tupleIdx, true) for tuple results.
func retainingWrapperResult(common *ssa.CallCommon, cur ssa.Value) (int, bool) {
	if common.IsInvoke() {
		return 0, false
	}
	callee := common.StaticCallee()
	if callee == nil {
		return 0, false
	}
	obj, ok := callee.Object().(*types.Func)
	if !ok || obj.Pkg() == nil {
		return 0, false
	}
	pkg := obj.Pkg().Path()
	name := obj.Name()
	switch pkg {
	case "bytes":
		if (name == "NewReader" || name == "NewBuffer") && len(common.Args) == 1 && common.Args[0] == cur {
			return -1, true
		}
	case "io":
		if name == "NopCloser" && len(common.Args) == 1 && common.Args[0] == cur {
			return -1, true
		}
		if name == "LimitReader" && len(common.Args) == 2 && common.Args[0] == cur {
			return -1, true
		}
	case "bufio":
		if (name == "NewReader" || name == "NewReaderSize") && len(common.Args) >= 1 && common.Args[0] == cur {
			return -1, true
		}
	case "net/http":
		if name == "NewRequest" && len(common.Args) == 3 && common.Args[2] == cur {
			return 0, true
		}
		if name == "NewRequestWithContext" && len(common.Args) == 4 && common.Args[3] == cur {
			return 0, true
		}
	}
	return 0, false
}

// isBytesBufferAliasMethod reports whether call is (*bytes.Buffer).Bytes() or
// (*bytes.Buffer).AvailableBuffer() called with receiver recv.
func isBytesBufferAliasMethod(common *ssa.CallCommon, recv ssa.Value) bool {
	return len(common.Args) == 1 && common.Args[0] == recv &&
		engine.FuncIs(engine.CalleeOf(common), "(*bytes.Buffer).Bytes", "(*bytes.Buffer).AvailableBuffer")
}

// isReturnedPoolAlias reports whether retVal aliases the pooled object root
// when ret executes (under an active defer Put(root)).
func isReturnedPoolAlias(retVal, root ssa.Value, retAliases map[ssa.Value]bool, ret *ssa.Return, fieldDetached bool) bool {
	if !retAliases[retVal] {
		return false
	}
	// If retVal came from dereferencing *bp (where bp is *[]T or *map[K]V)
	// or from a local pure backing-slice getter (e.g. b.Bytes()), check whether
	// the pooled object's backing slice was detached or populated with
	// caller-owned data before the return.
	if src, target := findPoolAliasSource(retVal, root); src != nil {
		if fieldDetached || hasInterveningDetach(src, target, ret) {
			return false
		}
	}
	return true
}

func findPoolAliasSource(v, root ssa.Value) (ssa.Instruction, ssa.Value) {
	seen := make(map[ssa.Value]bool)
	for v != nil && !seen[v] {
		seen[v] = true
		switch x := v.(type) {
		case *ssa.UnOp:
			if x.Op == token.MUL {
				if x.X == root {
					return x, x.X
				}
				// Also match *bp where bp was loaded from a local capture cell storing root.
				if cellLoad, ok := x.X.(*ssa.UnOp); ok && cellLoad.Op == token.MUL {
					if val, ok := soleLocalStoreValue(cellLoad.X); ok && val == root {
						return x, x.X
					}
				}
			}
			return nil, nil
		case *ssa.Call:
			if callee := x.Call.StaticCallee(); callee != nil && !x.Call.IsInvoke() && !isBytesBufferAliasMethod(&x.Call, root) {
				if idx, ok := engine.ResultAliasesParamBacking(callee, 0); ok && idx < len(x.Call.Args) {
					arg := x.Call.Args[idx]
					if innerSrc, innerTarget := findPoolAliasSource(arg, root); innerSrc != nil {
						return innerSrc, innerTarget
					}
					if target, ok := poolAliasTarget(arg, root, x.Parent()); ok {
						return x, target
					}
				}
			}
			return nil, nil
		case *ssa.Extract:
			if call, ok := x.Tuple.(*ssa.Call); ok {
				if callee := call.Call.StaticCallee(); callee != nil && !call.Call.IsInvoke() {
					if idx, ok := engine.ResultAliasesParamBacking(callee, x.Index); ok && idx < len(call.Call.Args) {
						arg := call.Call.Args[idx]
						if innerSrc, innerTarget := findPoolAliasSource(arg, root); innerSrc != nil {
							return innerSrc, innerTarget
						}
						if target, ok := poolAliasTarget(arg, root, call.Parent()); ok {
							return call, target
						}
					}
				}
			}
			return nil, nil
		case *ssa.Slice:
			v = x.X
		case *ssa.IndexAddr:
			v = x.X
		case *ssa.MakeInterface:
			v = x.X
		case *ssa.ChangeInterface:
			v = x.X
		case *ssa.ChangeType:
			v = x.X
		default:
			return nil, nil
		}
	}
	return nil, nil
}

func poolAliasTarget(v, root ssa.Value, fn *ssa.Function) (ssa.Value, bool) {
	seen := make(map[ssa.Value]bool)
	for v != nil && !seen[v] {
		seen[v] = true
		if v == root {
			return v, true
		}
		switch x := v.(type) {
		case *ssa.UnOp:
			if x.Op == token.MUL {
				if val, ok := soleLocalStoreValue(x.X); ok && val == root {
					return x, true
				}
			}
			return nil, false
		case *ssa.FieldAddr:
			v = x.X
		case *ssa.ChangeType:
			v = x.X
		case *ssa.MakeInterface:
			v = x.X
		case *ssa.ChangeInterface:
			v = x.X
		default:
			return nil, false
		}
	}
	return nil, false
}
