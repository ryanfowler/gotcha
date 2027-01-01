package inspect

import (
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// Code can read the body of a response, and then store a reader of the same data in the field Body:
//
//	data, err := io.ReadAll(resp.Body)
//	...
//	resp.Body = io.NopCloser(bytes.NewReader(data))
//
// A later read of resp.Body then does not use the connection.

// BodyChanges tells which body the field Body of a response has at a place in a function.
type BodyChanges struct {
	stores []*ssa.Store // the stores in the field Body of a response
	// fresh has the stores of a value that surely has no body of a response in it.
	fresh map[*ssa.Store]bool
	// inLiteral reports that a function literal, which not only a defer statement uses, has such a store.
	inLiteral bool
}

// BodyChangesIn finds the changes of the field Body in fn.
func BodyChangesIn(fn *ssa.Function) BodyChanges {
	b := BodyChanges{fresh: make(map[*ssa.Store]bool)}
	engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.Store:
			if IsResponseBody(x.Addr) {
				b.stores = append(b.stores, x)
			}
		case *ssa.MakeClosure:
			b.inLiteral = b.inLiteral || !engine.OnlyDeferred(x) && storesBody(x.Fn.(*ssa.Function))
		}
		return false
	})
	// A value can come from a body that an earlier store replaced.
	for grows := true; grows; {
		grows = false
		for _, store := range b.stores {
			if !b.fresh[store] && b.isFresh(store.Val, 0) {
				b.fresh[store], grows = true, true
			}
		}
	}
	return b
}

// storesBody reports whether fn, or a literal in it, stores a value in the field Body of a response.
func storesBody(fn *ssa.Function) bool {
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		store, ok := instr.(*ssa.Store)
		return ok && IsResponseBody(store.Addr)
	}) || slices.ContainsFunc(fn.AnonFuncs, storesBody)
}

// IsNewAt reports whether the body of response at the instruction at is surely one that the code stored there, and that has nothing of the
// body that the response had first.
func (b BodyChanges) IsNewAt(response ssa.Value, at ssa.Instruction) bool {
	if len(b.fresh) == 0 || b.inLiteral {
		return false
	}
	replaces := func(instr ssa.Instruction) bool {
		store, ok := instr.(*ssa.Store)
		return ok && b.fresh[store] && sameResponse(store.Addr.(*ssa.FieldAddr).X, response)
	}
	first := at.Parent().Blocks[0].Instrs[0]
	if made := madeAt(response); made != nil && made.Parent() == at.Parent() {
		first = made
	}
	if replaces(first) || first == at || engine.Reaches(first, at, replaces, nil) {
		return false
	}
	isReplaced := false
	return !engine.AnyInstr(at.Parent(), func(instr ssa.Instruction) bool {
		if replaces(instr) {
			isReplaced = isReplaced || engine.Reaches(instr, at, Never, nil)
			return false
		}
		return b.canRestore(instr, response) && engine.Reaches(instr, at, replaces, nil)
	}) && isReplaced
}

// canRestore reports whether instr possibly stores the first body of response again.
func (b BodyChanges) canRestore(instr ssa.Instruction, response ssa.Value) bool {
	switch x := instr.(type) {
	case *ssa.Store:
		return slices.Contains(b.stores, x) || possiblySame(x.Addr, response) || possiblySame(x.Val, response) && !isLocalPlace(x.Addr)
	case ssa.CallInstruction:
		return slices.ContainsFunc(x.Common().Args, func(arg ssa.Value) bool { return IsReader(arg.Type()) && !isMemory(MadeFrom(arg).Type()) }) &&
			canReplace(x.Common(), response, 0)
	}
	return false
}

// MayReplace returns a function that reports whether an instruction possibly gives response a body that does not read the old one.
func (b BodyChanges) MayReplace(response ssa.Value) func(ssa.Instruction) bool {
	return func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.Store:
			if field, ok := x.Addr.(*ssa.FieldAddr); ok && slices.Contains(b.stores, x) {
				return possiblySame(field.X, response) && !wrapsBody(x.Val, field.X, 0)
			}
			return possiblySame(x.Addr, response) || possiblySame(x.Val, response) && !staysInObject(x.Addr)
		case *ssa.Defer:
			return false // it runs at the end of the function
		case ssa.CallInstruction:
			return canReplace(x.Common(), response, 0)
		case *ssa.MakeClosure:
			return !engine.OnlyDeferred(x) && literalCanReplace(x.Fn.(*ssa.Function))
		}
		return false
	}
}

// isLocalPlace reports whether address is the one of a local variable or of a part of a local object.
func isLocalPlace(address ssa.Value) bool {
	if field, ok := address.(*ssa.FieldAddr); ok {
		address = field.X
	}
	_, ok := address.(*ssa.Alloc)
	return ok
}

// staysInObject reports whether address is the one of a local variable or of a part of a local object, and no other code gets this object
// before the function returns. Code that gets the object can replace the body of a response in it.
func staysInObject(address ssa.Value) bool {
	if field, ok := address.(*ssa.FieldAddr); ok {
		address = field.X
	}
	object, ok := address.(*ssa.Alloc)
	return ok && !slices.ContainsFunc(*object.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.Return, *ssa.Defer, *ssa.MakeClosure: // MayReplace examines the closure
			return false
		case *ssa.Store:
			return x.Val == object
		case *ssa.UnOp: // a copy of the object also has the response
			_, isObject := x.Type().Underlying().(*types.Struct)
			return isObject && slices.ContainsFunc(*x.Referrers(), func(use ssa.Instruction) bool {
				_, returns := use.(*ssa.Return)
				_, isField := use.(*ssa.Field)
				return !returns && !isField
			})
		case *ssa.FieldAddr:
			return slices.ContainsFunc(*x.Referrers(), func(use ssa.Instruction) bool {
				store, ok := use.(*ssa.Store)
				return !engine.OnlyLoads(use) && (!ok || store.Addr != x)
			})
		}
		_, isDebug := ref.(*ssa.DebugRef)
		return !isDebug
	})
}

// responseOf returns the value that v copies.
func responseOf(v ssa.Value) ssa.Value { return engine.Origin(engine.LastValue(v)) }

// sameResponse reports whether a and b are surely the same response.
func sameResponse(a, b ssa.Value) bool { return a == b || responseOf(a) == responseOf(b) }

// possiblySame reports whether v is possibly the response: it is one, and not the result of a different call or a new object.
func possiblySame(v, response ssa.Value) bool {
	v = MadeFrom(v)
	if !types.Identical(v.Type(), response.Type()) {
		return false
	}
	isMade := func(v ssa.Value) bool {
		switch v.(type) {
		case *ssa.Extract, *ssa.Alloc:
			return true
		}
		return false
	}
	a, b := responseOf(v), responseOf(response)
	return a == b || !isMade(a) || !isMade(b)
}

// madeAt returns the instruction that gives the response, or nil.
func madeAt(response ssa.Value) ssa.Instruction {
	response = responseOf(response)
	if result, ok := response.(*ssa.Extract); ok {
		response = result.Tuple
	}
	made, _ := response.(ssa.Instruction)
	return made
}

// canReplace reports whether the call gets the response and possibly stores a new body in it.
func canReplace(call *ssa.CallCommon, response ssa.Value, depth int) bool {
	callee := call.StaticCallee()
	for i, arg := range call.Args {
		if field, ok := arg.(*ssa.FieldAddr); ok && IsResponseBody(field) && possiblySame(field.X, response) {
			return true
		}
		if !possiblySame(arg, response) {
			continue
		}
		switch _, isBuiltin := call.Value.(*ssa.Builtin); {
		case isBuiltin:
		case callee == nil || depth > maxReplaceCalls:
			return true
		case callee.Pkg != nil && engine.IsStdlibPkg(callee.Pkg.Pkg.Path()):
			if callee.Pkg.Pkg.Path() == "net/http/httputil" { // DumpResponse keeps the data in memory
				return true
			}
		case len(callee.Blocks) == 0 || i >= len(callee.Params) || paramCanReplace(callee.Params[i], depth):
			return true
		}
	}
	return false
}

// maxReplaceCalls is the number of calls through which canReplace follows a response.
const maxReplaceCalls = 2

// paramCanReplace reports whether the code that uses v, a response or an interface value with it, possibly stores a new body in it.
func paramCanReplace(v ssa.Value, depth int) bool {
	return slices.ContainsFunc(*v.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.DebugRef, *ssa.BinOp, *ssa.Return, *ssa.UnOp:
			return false
		case *ssa.FieldAddr:
			return IsResponseBody(x) && !engine.OnlyLoads(x)
		case ssa.CallInstruction:
			return canReplace(x.Common(), v, depth+1)
		}
		return true
	})
}

// literalCanReplace reports whether the literal possibly stores a new body in some response.
func literalCanReplace(literal *ssa.Function) bool {
	return storesBody(literal) || engine.AnyInstr(literal, func(instr ssa.Instruction) bool {
		call, ok := instr.(ssa.CallInstruction)
		return ok && slices.ContainsFunc(call.Common().Args, func(arg ssa.Value) bool {
			return engine.PointsTo(arg.Type(), "net/http.Response") && canReplace(call.Common(), arg, 0)
		})
	})
}

// maxBodyParts is the number of steps from a stored value to the values from which the code makes it.
const maxBodyParts = 10

// isFresh reports whether v surely has no part of the first body of a response.
func (b BodyChanges) isFresh(v ssa.Value, depth int) bool {
	if depth > maxBodyParts {
		return false
	}
	if v = MadeFrom(v); isData(v.Type()) || isMemory(v.Type()) {
		return true
	}
	isFresh := func(v ssa.Value) bool { return b.isFresh(v, depth+1) }
	isFreshPart := func(v ssa.Value) bool { return IsOnlyCloser(v.Type()) || isFresh(v) }
	switch x := v.(type) {
	case *ssa.Const:
		return true
	case *ssa.Extract:
		return isFresh(x.Tuple)
	case *ssa.Phi:
		return !slices.ContainsFunc(x.Edges, func(edge ssa.Value) bool { return edge != x && !isFresh(edge) })
	case *ssa.UnOp:
		switch from := x.X.(type) {
		case *ssa.Global:
			return from.RelString(nil) == "net/http.NoBody"
		case *ssa.FieldAddr:
			return IsResponseBody(from) && b.IsNewAt(from.X, x)
		case *ssa.Alloc:
			return everyPart(from, isFreshPart)
		}
	case *ssa.Alloc:
		return everyPart(x, isFreshPart)
	case *ssa.Slice:
		return isFresh(x.X)
	case *ssa.Call:
		// A different function can give a body that the code kept in a variable.
		callee := x.Call.StaticCallee()
		return callee != nil && callee.Pkg != nil && engine.IsStdlibPkg(callee.Pkg.Pkg.Path()) &&
			!slices.ContainsFunc(x.Call.Args, func(arg ssa.Value) bool { return !isFresh(arg) })
	}
	return false
}

// isData reports whether a value of type t is only data, so it cannot have a reader in it.
func isData(t types.Type) bool {
	switch x := t.Underlying().(type) {
	case *types.Basic:
		return x.Kind() != types.UnsafePointer
	case *types.Slice:
		return isData(x.Elem())
	case *types.Array:
		return isData(x.Elem())
	}
	return false
}

// isMemory reports whether t is a reader of a copy of data.
func isMemory(t types.Type) bool { return TypeIs(t, "bytes.Buffer", "bytes.Reader", "strings.Reader") }

// IsOnlyCloser reports whether t is an io.Closer. Code often keeps the old body only to close it:
//
//	resp.Body = struct{ io.Reader; io.Closer }{bytes.NewReader(data), resp.Body}
func IsOnlyCloser(t types.Type) bool { return engine.TypeIs(t, "io.Closer") }

// everyPart reports whether the code only sets the parts of the new object, and the value of each part fulfils holds.
func everyPart(object *ssa.Alloc, holds func(ssa.Value) bool) bool {
	isSet := func(ref ssa.Instruction, address ssa.Value) bool {
		store, ok := ref.(*ssa.Store)
		return ok && store.Addr == address && holds(store.Val)
	}
	return !slices.ContainsFunc(*object.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.DebugRef, *ssa.UnOp, *ssa.MakeInterface, *ssa.Slice:
			return false
		case *ssa.FieldAddr, *ssa.IndexAddr:
			part := x.(ssa.Value)
			return slices.ContainsFunc(*part.Referrers(), func(ref ssa.Instruction) bool { return !engine.OnlyLoads(ref) && !isSet(ref, part) })
		}
		return !isSet(ref, object)
	})
}

// passesReader are the functions whose result reads only from the argument with the given index.
var passesReader = engine.NewFuncTable(map[string]int{
	"io.NopCloser": 0, "io/ioutil.NopCloser": 0, "io.LimitReader": 0, "io.TeeReader": 0, "bufio.NewReader": 0, "bufio.NewReaderSize": 0,
	"net/http.MaxBytesReader": 1,
})

// wrapsBody reports whether v surely reads from the body that response has where the code makes v.
func wrapsBody(v, response ssa.Value, depth int) bool {
	v = MadeFrom(v)
	if depth > maxBodyParts {
		return false
	}
	switch x := v.(type) {
	case *ssa.Call:
		if i, ok := passesReader.Of(x.Call.StaticCallee()); ok {
			return wrapsBody(x.Call.Args[i], response, depth+1)
		}
	case *ssa.UnOp:
		switch from := x.X.(type) {
		case *ssa.FieldAddr:
			return IsResponseBody(from) && sameResponse(from.X, response)
		case *ssa.Alloc:
			return wrapsBody(from, response, depth+1)
		}
	case *ssa.Alloc:
		wraps := false
		return everyPart(x, func(part ssa.Value) bool {
			if !IsReader(part.Type()) {
				return true
			}
			wraps = true
			return wrapsBody(part, response, depth+1)
		}) && wraps
	}
	return false
}
