package leaks

import (
	"fmt"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// checkEarlyUses reports a use of a response or a resource that comes before the test of
// the error, as in
//
//	resp, err := http.Get(url)
//	defer resp.Body.Close()
//	if err != nil {
//		return err
//	}
//
// If the call fails, the response is nil, and the use panics. The same is true if the code
// ignores the error:
//
//	resp, _ := http.Get(url)
//	defer resp.Body.Close()
func (c *checker) checkEarlyUses() {
	for _, fn := range c.prog.Funcs {
		for _, b := range fn.Blocks {
			if unreachableBlock(b) {
				continue
			}
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok {
					continue
				}
				if what := c.nilOnFailure(&call.Call); what != "" {
					c.checkEarlyUse(fn, call, what)
				}
			}
		}
	}
}

// nilOnFailure returns the name of the thing that a call opens if the call gives nil for
// it when it fails, and nil has no methods that work. It returns "" for other calls. A
// helper function can give something else with its error.
func (c *checker) nilOnFailure(call *ssa.CallCommon) string {
	if callee, results := calleeOf(call), call.Signature().Results(); c.getsObject(call) ||
		callee != nil && callee.Pkg() != nil && callee.Pkg().Path() == "net/http" && results.Len() == 2 && pointee(results.At(0).Type()) == "net/http.Response" {
		return "response"
	}
	fn := call.StaticCallee()
	if fn != nil && (fn.String() == "os.Stat" || fn.String() == "os.Lstat") {
		return fileInfo
	}
	if fn != nil {
		r := acquirers[fn.RelString(nil)]
		if r != nil && !nilWorks[types.TypeString(call.Signature().Results().At(0).Type(), nil)] {
			return r.name
		}
		if r != nil || c.helperOf(fn) != nil {
			return ""
		}
	}
	if r := c.resourceFrom(call); r != nil {
		return r.name
	}
	if fn != nil && c.failures[fn] {
		return plainValue
	}
	return ""
}

// plainValue is the name of the result of a function that opens nothing, but gives nil with
// an error.
const plainValue = "value"

// fileInfo is the name of the result of os.Stat.
const fileInfo = "file information"

// nilWorks holds the types whose method Close gives an error, or does nothing, for nil. A query of
// pgx gives a result set that holds the error.
var nilWorks = map[string]bool{
	"*os.File":                             true,
	"*net.TCPConn":                         true,
	"*net.UDPConn":                         true,
	"*net.UnixConn":                        true,
	"*net.IPConn":                          true,
	"*net.TCPListener":                     true,
	"*net.UnixListener":                    true,
	"*github.com/nats-io/nats.go.Conn":     true,
	"*github.com/minio/minio-go/v6.Object": true,
	"*github.com/minio/minio-go/v7.Object": true,
	"github.com/jackc/pgx/v4.Rows":         true,
	"github.com/jackc/pgx/v5.Rows":         true,
}

// checkEarlyUse examines the instructions that always run after call, up to the first test.
func (c *checker) checkEarlyUse(fn *ssa.Function, call *ssa.Call, what string) {
	a := acquired(call)
	if a.value == nil {
		return
	}
	ignored := a.err == nil || len(*a.err.Referrers()) == 0
	if ignored && what == plainValue {
		return // the call possibly cannot fail with these arguments
	}
	if ignored && what == fileInfo && usedPath(call) {
		return // for example, the code made the file
	}
	var failures []edge
	if !ignored {
		if failures = nilCheckEdges(a.err, false); len(failures) == 0 {
			return
		}
	}
	for _, instr := range alwaysAfter(call) {
		if !ignored && usesValue(instr, a.err) {
			return
		}
		pos, deferred := panicsOnNil(instr, a.value)
		if call, ok := instr.(ssa.CallInstruction); ok && what == plainValue && !readsReceiver(call.Common()) {
			continue
		}
		if ignored && !pos.IsValid() && givesValue(instr, a.value) {
			return // such as require.NotNil(t, resp)
		}
		if !pos.IsValid() || deferred && !ignored && !slices.ContainsFunc(failures, returnsAfter) {
			continue
		}
		source := calleeOf(&call.Call).Name()
		consequence := "this code then panics"
		if deferred {
			consequence = "this call then panics when the function returns"
		}
		title, fix := "the "+what+" is used, but the error of the call is ignored", "examine the error of the call first"
		evidence := []report.Evidence{
			{Pos: call.Pos(), Label: "the call gives the " + what + " and an error here"},
			{Pos: pos, Label: "the code uses the " + what + " here", Kind: report.StepConflict},
		}
		if !ignored {
			test := failures[0][0].Instrs[len(failures[0][0].Instrs)-1].(*ssa.If).Cond.Pos()
			title, fix = "the "+what+" is used before the error check", "move it after the error check at "+c.at(test)
			evidence = append(evidence, report.Evidence{Pos: test, Label: "the code examines the error here"})
		}
		c.emit(fn, report.RuleEarlyUse, pos, engine.Frame(fn).RelString(c.pass.Pkg), title,
			fmt.Sprintf("the %s from %s is nil if the call fails, and %s; %s", what, source, consequence, fix), evidence)
		return
	}
}

// usedPath reports whether code before the call of os.Stat gives the same path to a function.
func usedPath(stat *ssa.Call) bool {
	path := origin(stat.Call.Args[0])
	if _, constant := path.(*ssa.Const); constant {
		return false
	}
	for _, b := range stat.Parent().Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(ssa.CallInstruction)
			if ok && engine.MayPrecede(call, stat, nil) &&
				slices.ContainsFunc(call.Common().Args, func(arg ssa.Value) bool { return sameOrigin(origin(arg), path) }) {
				return true
			}
		}
	}
	return false
}

// givesValue reports whether instr gives v to a function that can examine it.
func givesValue(instr ssa.Instruction, v ssa.Value) bool {
	if boxed, ok := instr.(*ssa.MakeInterface); ok {
		return holds(boxed.X, v)
	}
	call, ok := instr.(*ssa.Call)
	return ok && slices.ContainsFunc(call.Call.Args, func(arg ssa.Value) bool { return holds(arg, v) })
}

// alwaysAfter returns the instructions that always run after instr, up to the first branch
// or the end of the program.
func alwaysAfter(instr ssa.Instruction) []ssa.Instruction {
	b := instr.Block()
	after := b.Instrs[slices.Index(b.Instrs, instr)+1:]
	for seen := []*ssa.BasicBlock{b}; len(b.Succs) == 1 && !slices.Contains(seen, b.Succs[0]); seen = append(seen, b) {
		b = b.Succs[0]
		after = slices.Concat(after, b.Instrs)
	}
	end := slices.IndexFunc(after, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		return ok && isNoReturnCall(call)
	})
	if end >= 0 {
		after = after[:end]
	}
	return after
}

// usesValue reports whether instr can examine v, or a variable that holds it.
func usesValue(instr ssa.Instruction, v ssa.Value) bool {
	if store, ok := instr.(*ssa.Store); ok && store.Val == v {
		return false
	}
	if load, ok := instr.(*ssa.UnOp); ok && holds(load, v) {
		return true
	}
	return slices.ContainsFunc(instr.Operands(nil), func(op *ssa.Value) bool { return *op == v })
}

// holds reports whether x is v, or the value of a variable that gets only v.
func holds(x, v ssa.Value) bool {
	if x == v {
		return true
	}
	load, ok := x.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return false
	}
	val, ok := engine.SoleValue(load.X)
	return ok && val == v
}

// panicsOnNil returns the position of the code that panics if v is nil when instr runs. For
// a deferred call that panics at the end of the function, deferred is true.
func panicsOnNil(instr ssa.Instruction, v ssa.Value) (pos token.Pos, deferred bool) {
	if field, ok := instr.(*ssa.FieldAddr); ok && holds(field.X, v) {
		return field.Pos(), false
	}
	call, ok := instr.(ssa.CallInstruction)
	if !ok {
		return token.NoPos, false
	}
	common := call.Common()
	if common.IsInvoke() {
		if holds(common.Value, v) {
			return call.Pos(), false
		}
		return token.NoPos, false
	}
	_, deferred = instr.(*ssa.Defer)
	if callee := common.StaticCallee(); callee != nil && callee.Signature.Recv() != nil && len(common.Args) > 0 && holds(common.Args[0], v) {
		return call.Pos(), deferred
	}
	if closure, ok := common.Value.(*ssa.MakeClosure); ok && deferred {
		for _, inner := range closure.Fn.(*ssa.Function).Blocks[0].Instrs {
			if at, _ := panicsOnNil(inner, v); at.IsValid() {
				return at, true
			}
		}
	}
	return token.NoPos, false
}

// readsReceiver reports whether a method always reads its receiver, so that a call of it
// with nil panics. A method can also work for nil.
func readsReceiver(call *ssa.CallCommon) bool {
	if call.IsInvoke() {
		return true
	}
	fn := call.StaticCallee()
	return fn != nil && len(fn.Blocks) > 0 && fn.Signature.Recv() != nil && slices.ContainsFunc(fn.Blocks[0].Instrs, func(instr ssa.Instruction) bool {
		field, ok := instr.(*ssa.FieldAddr)
		return ok && field.X == fn.Params[0]
	})
}

// returnsAfter reports whether the function can return after the edge e. A program that
// stops, as with log.Fatal, does not run the deferred calls.
func returnsAfter(e edge) bool {
	seen := make(map[*ssa.BasicBlock]bool)
	var visit func(b *ssa.BasicBlock) bool
	visit = func(b *ssa.BasicBlock) bool {
		if seen[b] {
			return false
		}
		seen[b] = true
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Return:
				return true
			case *ssa.Call:
				if isNoReturnCall(x) {
					return false
				}
			}
		}
		return slices.ContainsFunc(b.Succs, visit)
	}
	return visit(e[1])
}
