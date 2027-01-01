package engine

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// ErrorGlobal returns the package variable of type error that v is loaded from, or nil. It
// ignores a variable of the same package that has no value in its declaration.
func ErrorGlobal(v ssa.Value) *ssa.Global {
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL || !types.Identical(load.Type(), types.Universe.Lookup("error").Type()) {
		return nil
	}
	global, _ := load.X.(*ssa.Global)
	if global == nil || global.Pkg == load.Parent().Pkg && !declaredWithValue(global) {
		return nil
	}
	return global
}

// SentinelError returns the package variable that v is loaded from, if it is a sentinel
// error, such as io.EOF, or nil. By convention, code does not change such a variable. The
// name shows a sentinel of another package. A variable of this package must also get its
// value in its declaration, because a variable without a value is nil.
func SentinelError(v ssa.Value) *ssa.Global {
	global := ErrorGlobal(v)
	if global == nil || !strings.HasPrefix(strings.ToLower(global.Name()), "err") && global.Name() != "EOF" {
		return nil
	}
	return global
}

// declaredWithValue reports whether the declaration of a package variable gives it a
// value that is not nil.
func declaredWithValue(global *ssa.Global) bool {
	return slices.ContainsFunc(global.Pkg.Func("init").Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			store, ok := instr.(*ssa.Store)
			return ok && store.Addr == global && !IsNilConst(store.Val)
		})
	})
}

// UnchangedVariable returns the local variable, and the path of fields in it, that
// v is loaded from. It returns false if the variable can get another value: the
// function must store to it one time, before the load, and must not give its
// address to other code. A closure that only reads the variable is correct.
func UnchangedVariable(v ssa.Value) (*ssa.Alloc, []int, bool) {
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return nil, nil, false
	}
	var fields []int
	addr := load.X
	for {
		field, ok := addr.(*ssa.FieldAddr)
		if !ok {
			break
		}
		fields = append(fields, field.Field)
		addr = field.X
	}
	variable, ok := addr.(*ssa.Alloc)
	if !ok {
		return nil, nil, false
	}
	var store *ssa.Store
	for _, ref := range *variable.Referrers() {
		if s, ok := ref.(*ssa.Store); ok && s.Addr == variable && store == nil {
			store = s
		} else if closure, ok := ref.(*ssa.MakeClosure); ok && OnlyReads(closure, variable) {
			continue
		} else if !OnlyLoads(ref) {
			return nil, nil, false
		}
	}
	if store == nil || !Dominates(store, load) || repeats(store) {
		return nil, nil, false
	}
	return variable, fields, true
}

// ChangesOf returns a function that reports whether an instruction can give the
// variable with the address addr a new value: a store, or, if other code has the address, a
// call or an operation that waits for another goroutine. Other code always has the address of a variable
// that is not local. A closure that only a defer statement uses does not run before the
// function returns.
func ChangesOf(addr ssa.Value) func(ssa.Instruction) bool {
	variable, private := addr.(*ssa.Alloc)
	changedByDefer := !private
	isUnsafe := false // the code makes a pointer or a list of a different type from the address
	if private {
		for _, ref := range *variable.Referrers() {
			switch x := ref.(type) {
			case *ssa.Store:
				private = private && x.Val != variable
			case *ssa.MakeClosure:
				reads := OnlyReads(x, variable)
				private = private && (reads || OnlyDeferred(x))
				changedByDefer = changedByDefer || !reads
			default:
				private = private && OnlyLoads(ref)
				isUnsafe = isUnsafe || leavesTypes(ref)
			}
		}
		changedByDefer = changedByDefer || !private
	}
	return func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.Store:
			return x.Addr == addr || !private && mayPointTo(x.Addr, addr, isUnsafe)
		case *ssa.Call:
			_, builtin := x.Call.Value.(*ssa.Builtin)
			return !private && (!builtin || isUnsafe)
		case *ssa.Select, *ssa.Send:
			return !private
		case *ssa.UnOp:
			return !private && x.Op == token.ARROW
		case *ssa.RunDefers:
			return changedByDefer
		}
		return false
	}
}

// leavesTypes reports whether an instruction that gets the address of a variable makes a pointer or a list of a different type from it: a
// conversion to unsafe.Pointer, or a builtin function such as unsafe.Slice.
func leavesTypes(instr ssa.Instruction) bool {
	switch x := instr.(type) {
	case *ssa.Convert:
		return true
	case *ssa.Call:
		_, builtin := x.Call.Value.(*ssa.Builtin)
		return builtin
	}
	return false
}

// mayPointTo reports whether pointer, the address of a store, can be the address addr of a variable that other code has. isUnsafe tells that
// the code can have it as a pointer of a different type.
func mayPointTo(pointer, addr ssa.Value, isUnsafe bool) bool {
	switch pointer.(type) {
	case *ssa.Alloc, *ssa.Global:
		return false // a different variable
	case *ssa.FieldAddr:
		return isUnsafe
	}
	return isUnsafe || types.Identical(pointer.Type(), addr.Type())
}

// OnlyDeferred reports whether only defer statements use the closure.
func OnlyDeferred(closure *ssa.MakeClosure) bool {
	return !slices.ContainsFunc(*closure.Referrers(), func(ref ssa.Instruction) bool {
		switch ref.(type) {
		case *ssa.Defer, *ssa.DebugRef:
			return false
		}
		return true
	})
}

// OnlyReads reports whether the closure only loads the variable that it captures.
func OnlyReads(closure *ssa.MakeClosure, variable *ssa.Alloc) bool {
	for i, captured := range closure.Bindings {
		if captured != variable {
			continue
		}
		uses := *closure.Fn.(*ssa.Function).FreeVars[i].Referrers()
		if slices.ContainsFunc(uses, func(ref ssa.Instruction) bool { return !OnlyLoads(ref) }) {
			return false
		}
	}
	return true
}

// OnlyLoads reports whether ref, which uses the address of a variable, only loads
// the variable or a field of it.
func OnlyLoads(ref ssa.Instruction) bool {
	switch x := ref.(type) {
	case *ssa.UnOp, *ssa.DebugRef:
		return true
	case *ssa.FieldAddr:
		return !slices.ContainsFunc(*x.Referrers(), func(r ssa.Instruction) bool { return !OnlyLoads(r) })
	}
	return false
}

// ExaminesArguments reports whether a call is a question about its arguments,
// such as isArchive(path): a function that gets only strings, numbers, and
// bools, and returns a bool. Such a function is taken to give the same answer
// each time.
func ExaminesArguments(call *ssa.Call) bool {
	callee := call.Call.StaticCallee()
	if callee == nil || len(call.Call.Args) == 0 || len(callee.FreeVars) > 0 || !isBasic(call.Type(), types.IsBoolean) {
		return false
	}
	for _, arg := range call.Call.Args {
		if !isBasic(arg.Type(), types.IsBoolean|types.IsNumeric|types.IsString) {
			return false
		}
	}
	return true
}

// IsAlwaysNil reports whether v is the last result of a call of a function that always gives
// nil for it. Generated code has such functions, for example a validation with nothing to
// examine. A function also has such an error if it only satisfies an interface.
func IsAlwaysNil(v ssa.Value) bool {
	call, _ := v.(*ssa.Call)
	if result, ok := v.(*ssa.Extract); ok {
		if result.Index != result.Tuple.Type().(*types.Tuple).Len()-1 {
			return false
		}
		call, _ = result.Tuple.(*ssa.Call)
	}
	if call == nil {
		return false
	}
	callee := call.Call.StaticCallee()
	return callee != nil && lastIsNil(callee)
}

// lastIsNil reports whether each return of fn gives the constant nil as its last result.
func lastIsNil(fn *ssa.Function) bool {
	returns := false
	for _, b := range fn.Blocks {
		if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok {
			if len(ret.Results) == 0 || !IsNilConst(ret.Results[len(ret.Results)-1]) {
				return false
			}
			returns = true
		}
	}
	return returns
}

// IsNotEmpty reports whether v is a string with a constant part, such as "a" + b + c.
func IsNotEmpty(v ssa.Value) bool {
	var seen map[*ssa.BinOp]bool // the sums without a constant part
	var visit func(v ssa.Value) bool
	visit = func(v ssa.Value) bool {
		sum, ok := v.(*ssa.BinOp)
		if !ok || sum.Op != token.ADD {
			return IsConstString(v, false)
		}
		if seen[sum] {
			return false
		}
		if seen == nil {
			seen = make(map[*ssa.BinOp]bool)
		}
		seen[sum] = true
		return visit(sum.X) || visit(sum.Y)
	}
	return visit(v)
}

// IsConstString reports whether v is a constant string that is empty, or that is not.
func IsConstString(v ssa.Value, empty bool) bool {
	k, ok := v.(*ssa.Const)
	return ok && k.Value != nil && k.Value.Kind() == constant.String && (constant.StringVal(k.Value) == "") == empty
}

// HasEntry reports whether the map of rng always has an entry when the loop starts: the
// function makes the map, adds an entry, and gives the map to no code that can remove it.
func HasEntry(rng *ssa.Range) bool {
	m, ok := rng.X.(*ssa.MakeMap)
	if !ok {
		return false
	}
	added := false
	for _, use := range *m.Referrers() {
		switch x := use.(type) {
		case *ssa.DebugRef, *ssa.Lookup, *ssa.Range:
		case *ssa.MapUpdate:
			if x.Map != m || x.Value == m {
				return false
			}
			added = added || Dominates(x, rng)
		case *ssa.Call:
			if b, ok := x.Call.Value.(*ssa.Builtin); !ok || b.Name() != "len" {
				return false
			}
		default:
			return false
		}
	}
	return added
}

// repeats reports whether instr can run again after it runs, in one run of its function.
func repeats(instr ssa.Instruction) bool {
	return Reaches(instr, instr, func(ssa.Instruction) bool { return false }, nil)
}

func isBasic(t types.Type, info types.BasicInfo) bool {
	basic, ok := t.Underlying().(*types.Basic)
	return ok && basic.Info()&info != 0
}
