package inspect

import (
	"go/constant"
	"go/token"
	"go/types"
	"math"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// MaxContextDepth is the number of steps to the function that made a context.
const MaxContextDepth = 12

// Cancels reports whether instr calls, or defers, the cancel function that the call made
// gives.
func Cancels(instr ssa.Instruction, made *ssa.Call) bool {
	call, ok := instr.(ssa.CallInstruction)
	if _, isGo := instr.(*ssa.Go); !ok || isGo {
		return false
	}
	isCancel := func(v ssa.Value) bool {
		if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
			v, _ = engine.SoleValue(load.X)
		}
		ext, ok := v.(*ssa.Extract)
		return ok && ext.Index == 1 && ext.Tuple == made
	}
	if call.Common().IsInvoke() {
		return false // a method of the second result, such as a trace span
	}
	if isCancel(call.Common().Value) {
		return true
	}
	// A closure must call it on each path.
	lit, ok := call.Common().Value.(*ssa.MakeClosure)
	if !ok {
		return false
	}
	return !slices.ContainsFunc(lit.Fn.(*ssa.Function).Blocks, func(b *ssa.BasicBlock) bool {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		return ok && b != b.Parent().Recover && ReachesFromEntry(b.Parent(), ret, func(inner ssa.Instruction) bool {
			call, ok := inner.(*ssa.Call)
			return ok && isCancel(call.Call.Value)
		}, nil)
	})
}

// IsErrorOf reports whether v is the error that the call read gives, or its gRPC code.
func IsErrorOf(v ssa.Value, read ssa.Instruction) bool {
	if code, ok := v.(*ssa.Call); ok {
		if callee := engine.CalleeOf(&code.Call); engine.FuncIs(callee, "google.golang.org/grpc/status.Code") {
			v = code.Call.Args[0]
		}
	}
	v = engine.Origin(v)
	if result, ok := v.(*ssa.Extract); ok {
		v = result.Tuple
	}
	call, ok := v.(*ssa.Call)
	return ok && call == read
}

// IsDefinitelyNonNil reports whether the comparison v == nil is always false. An interface that holds
// a nil pointer is not equal to nil. engine.NeverNil answers a different question: whether the code can
// use the object of v, so it looks at the pointer in the interface.
func IsDefinitelyNonNil(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.Alloc, *ssa.MakeSlice, *ssa.MakeMap, *ssa.MakeChan, *ssa.MakeClosure, *ssa.Global, *ssa.MakeInterface:
		return true
	case *ssa.ChangeType:
		return IsDefinitelyNonNil(x.X)
	}
	return false
}

func SoleAllocStore(fn *ssa.Function, alloc *ssa.Alloc) *ssa.Store {
	refs := alloc.Referrers()
	if refs == nil {
		return nil
	}
	var st *ssa.Store
	for _, r := range *refs {
		if s, ok := r.(*ssa.Store); ok && s.Addr == alloc {
			if st != nil || s.Parent() != fn {
				return nil
			}
			st = s
		}
	}
	return st
}

func BoolConstVal(v ssa.Value) (bool, bool) {
	k, ok := v.(*ssa.Const)
	if !ok || k.Value == nil || k.Value.Kind() != constant.Bool {
		return false, false
	}
	return constant.BoolVal(k.Value), true
}

// A loop over a value that always has an element has an iteration:
//
//	for id, name := range map[int]string{web: "web", push: "push"} {
//		loggers[id] = newLogger(file, name)
//	}
//
// A path that goes from the code before the loop directly to the code after it does
// not exist.

// DecidedStep returns the block that comes after to on a path that gets there from
// block from. It returns nil if the step to block to does not decide the branch at the
// end of the block.
func DecidedStep(from, to *ssa.BasicBlock) *ssa.BasicBlock {
	// If the two sides of a branch go to the block, the step does not tell the edge.
	if len(to.Instrs) == 0 || len(from.Succs) == 2 && from.Succs[0] == from.Succs[1] {
		return nil
	}
	branch, ok := to.Instrs[len(to.Instrs)-1].(*ssa.If)
	if !ok {
		return nil
	}
	switch v := valueAfter(branch.Cond, from, to); {
	case v == nil || v.Kind() != constant.Bool:
		return nil
	case constant.BoolVal(v):
		return to.Succs[0]
	}
	return to.Succs[1]
}

// valueAfter returns the constant that v, an operand of the branch at the end of block
// to, has after a step from block from to block to. It returns nil if v is not known.
func valueAfter(v ssa.Value, from, to *ssa.BasicBlock) constant.Value {
	switch x := v.(type) {
	case *ssa.Const:
		return x.Value
	case *ssa.Call:
		if n, ok := engine.ConstantLen(x); ok {
			return constant.MakeInt64(n)
		}
	}
	// A value from a different block can be from an earlier iteration.
	if instr, ok := v.(ssa.Instruction); !ok || instr.Block() != to {
		return nil
	}
	switch x := v.(type) {
	case *ssa.Phi:
		if k, ok := x.Edges[slices.Index(to.Preds, from)].(*ssa.Const); ok {
			return k.Value
		}
	case *ssa.UnOp:
		if x.Op != token.NOT {
			return nil
		}
		if operand := valueAfter(x.X, from, to); operand != nil {
			return constant.UnaryOp(token.NOT, operand, 0)
		}
	case *ssa.BinOp:
		isText := IsBasic(x.X.Type(), types.IsString) && (x.Op == token.EQL || x.Op == token.NEQ)
		if !isText && !IsBasic(x.X.Type(), types.IsInteger) {
			return nil
		}
		a, b := valueAfter(x.X, from, to), valueAfter(x.Y, from, to)
		if a == nil || b == nil {
			return nil
		}
		switch x.Op {
		case token.ADD:
			// Each integer type can hold these sums. A different sum can overflow.
			sum, exact := constant.Int64Val(constant.BinaryOp(a, token.ADD, b))
			if exact && 0 <= sum && sum <= math.MaxInt8 {
				return constant.MakeInt64(sum)
			}
		case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
			return constant.MakeBool(constant.Compare(a, x.Op, b))
		}
	case *ssa.Extract:
		next, ok := x.Tuple.(*ssa.Next)
		if !ok || x.Index != 0 || to.Dominates(from) {
			return nil
		}
		if rng, ok := next.Iter.(*ssa.Range); ok && hasEntry(rng) {
			return constant.MakeBool(true)
		}
	}
	return nil
}

// hasEntry reports whether the map of rng always has an entry when the loop starts: the
// function makes the map, adds an entry, and gives the map to no code that can remove it.
func hasEntry(rng *ssa.Range) bool {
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
			added = added || engine.Dominates(x, rng)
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

// retries matches the names of functions and packages that call a function again if it fails.
var retries = NameWords{Contains: Words("retry retries backoff untilsuccess")}

// RetryOf returns the call that calls the function literal fn again after a failure, or nil.
func (c *Checker) RetryOf(fn *ssa.Function) ssa.CallInstruction {
	if fn.Parent() == nil {
		return nil
	}
	for _, b := range fn.Parent().Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok {
				continue
			}
			callee := engine.CalleeOf(&call.Call)
			if callee == nil || !c.callsAgain(callee, call.Call.StaticCallee()) {
				continue
			}
			if slices.ContainsFunc(call.Call.Args, func(arg ssa.Value) bool {
				closure, ok := MadeFrom(arg).(*ssa.MakeClosure)
				return ok && closure.Fn == fn
			}) {
				return call
			}
		}
	}
	return nil
}

// singleTry matches the names of functions that do not try again.
var singleTry = NameWords{Contains: Words("once noretry no_retry withoutretry without_retry")}

// callsAgain reports whether callee calls a function that it gets as a parameter again after a failure. Its code, body,
// tells it. For a function of a different module without code, the name is a part of the documentation.
func (c *Checker) callsAgain(callee *types.Func, body *ssa.Function) bool {
	return c.callsAgainWithin(callee, body, maxRetryCalls)
}

// maxRetryCalls is the largest number of functions that give their parameter to each other before one calls it.
const maxRetryCalls = 3

func (c *Checker) callsAgainWithin(callee *types.Func, body *ssa.Function, depth int) bool {
	if body == nil || len(body.Blocks) == 0 {
		return !InKnownModule(c.Pass, callee.Pkg()) && retries.Matches(callee.FullName()) && !singleTry.Matches(callee.Name())
	}
	isParameter := func(v ssa.Value) bool {
		_, isParam := engine.Origin(MadeFrom(v)).(*ssa.Parameter)
		_, isFunc := v.Type().Underlying().(*types.Signature)
		return isParam && isFunc
	}
	return depth > 0 && engine.AnyInstr(body, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if !ok {
			return false
		}
		if !call.Call.IsInvoke() && isParameter(call.Call.Value) {
			return repeatsAfterError(call)
		}
		next := engine.CalleeOf(&call.Call)
		return next != nil && slices.ContainsFunc(call.Call.Args, isParameter) && c.callsAgainWithin(next, call.Call.StaticCallee(), depth-1)
	})
}

// repeatsAfterError reports whether call can run again with the same arguments after it gave an error. A call with other
// arguments does the work for the next element.
func repeatsAfterError(call *ssa.Call) bool {
	err := errorResult(call)
	if err == nil || slices.ContainsFunc(call.Call.Args, func(arg ssa.Value) bool {
		made, ok := engine.Origin(arg).(ssa.Instruction)
		return ok && Repeats(made)
	}) {
		return false
	}
	succeeded := EdgesIfNil(call.Parent(), err)
	return engine.Reaches(call, call, Never, func(from, to *ssa.BasicBlock) bool { return slices.Contains(succeeded, Edge{from, to}) })
}

// errorResult returns the last result of call if it is an error that the code uses, or nil.
func errorResult(call *ssa.Call) ssa.Value {
	if IsError(call.Type()) {
		return call
	}
	for _, ref := range *call.Referrers() {
		if result, ok := ref.(*ssa.Extract); ok && IsError(result.Type()) {
			return result
		}
	}
	return nil
}

// waitName matches the names of functions that can wait for other goroutines.
var waitName = NameWords{MatchCase: true, Starts: Words("Wait Join Shutdown Stop Close Sleep Lock Run Graceful Drain")}

// maxWaitCalls is the largest number of calls that CanWait follows.
const maxWaitCalls = 4

// WaitsHere reports whether instr can wait for another goroutine.
func WaitsHere(instr ssa.Instruction, depth int) bool {
	switch x := instr.(type) {
	case *ssa.UnOp:
		return x.Op == token.ARROW
	case *ssa.Select:
		return x.Blocking
	case *ssa.Send:
		return true
	case *ssa.Call:
		return CanWait(&x.Call, depth)
	case *ssa.Defer:
		return CanWait(&x.Call, depth)
	}
	return false
}

// CanWait reports whether a call can wait for another goroutine. The names of the
// functions tell this if their code is not known.
func CanWait(call *ssa.CallCommon, depth int) bool {
	if _, ok := call.Value.(*ssa.Builtin); ok {
		return false
	}
	if call.IsInvoke() {
		return waitName.Matches(call.Method.Name())
	}
	callee := call.StaticCallee()
	if callee == nil {
		return !isCancelFunc(engine.Origin(call.Value))
	}
	if len(callee.Blocks) == 0 {
		return waitName.Matches(callee.Name()) && !closesFile(callee) && !stopsTicker(callee)
	}
	if depth == maxWaitCalls {
		return true
	}
	return slices.ContainsFunc(callee.Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool { return WaitsHere(instr, depth+1) })
	})
}

// closesFile reports whether fn closes a file or a connection. This does not wait for
// goroutines of the program.
func closesFile(fn *ssa.Function) bool {
	return fn.Name() == "Close" && fn.Pkg != nil && slices.Contains([]string{"os", "net", "io"}, fn.Pkg.Pkg.Path())
}

// stopsTicker reports whether fn stops a ticker or a timer. This does not wait.
func stopsTicker(fn *ssa.Function) bool {
	return fn.Name() == "Stop" && fn.Signature.Recv() != nil && IsTicker(fn.Signature.Recv().Type())
}

// SoleCall returns the call, the defer statement, or the go statement that runs the
// function literal fn, if this is the only use of the literal.
func SoleCall(fn *ssa.Function) ssa.CallInstruction {
	if fn.Parent() == nil {
		return nil
	}
	var sole ssa.CallInstruction
	for _, b := range fn.Parent().Blocks {
		for _, instr := range b.Instrs {
			for _, op := range instr.Operands(nil) {
				if lit, ok := (*op).(*ssa.MakeClosure); *op == nil || *op != fn && !(ok && lit.Fn == fn) {
					continue
				}
				if _, ok := instr.(*ssa.MakeClosure); ok {
					continue
				}
				call, ok := instr.(ssa.CallInstruction)
				if !ok || call.Common().Value != *op || sole != nil {
					return nil
				}
				sole = call
			}
		}
	}
	return sole
}

// isCancelFunc reports whether v is the cancel function of a context.
func isCancelFunc(v ssa.Value) bool {
	result, ok := v.(*ssa.Extract)
	if !ok || result.Index != 1 {
		return false
	}
	call, ok := result.Tuple.(*ssa.Call)
	return ok && (IsContextFunc(call, "WithCancel", "WithCancelCause", "WithTimeout", "WithTimeoutCause", "WithDeadline", "WithDeadlineCause") ||
		engine.SSAFuncIs(call.Call.StaticCallee(), "os/signal.NotifyContext"))
}

func IsContextFunc(call *ssa.Call, names ...string) bool {
	callee := call.Call.StaticCallee()
	return callee != nil && callee.Pkg != nil && callee.Pkg.Pkg.Path() == "context" && slices.Contains(names, callee.Name())
}

// SameOrigin reports whether two results of origin are the same value: one value, or
// two reads of a package variable or of a field that their functions do not change.
func SameOrigin(a, b ssa.Value) bool {
	if a == b {
		return true
	}
	x, ok := a.(*ssa.UnOp)
	y, ok2 := b.(*ssa.UnOp)
	return ok && ok2 && x.Op == token.MUL && y.Op == token.MUL && SameVariable(x.X, y.X) &&
		!Changes(x.Parent(), x.X) && !Changes(y.Parent(), x.X)
}

// SameVariable reports whether two addresses are those of one package variable, or of
// one field of an object.
func SameVariable(a, b ssa.Value) bool {
	if g, ok := a.(*ssa.Global); ok {
		return g == b
	}
	f, ok := a.(*ssa.FieldAddr)
	g, ok2 := b.(*ssa.FieldAddr)
	return ok && ok2 && f.Field == g.Field && SameOrigin(engine.Origin(f.X), engine.Origin(g.X))
}

// Changes reports whether fn assigns the variable with the given address.
func Changes(fn *ssa.Function, addr ssa.Value) bool {
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			store, ok := instr.(*ssa.Store)
			return ok && SameVariable(store.Addr, addr)
		})
	})
}

// endsProcess matches the functions that write a message and end the process.
var endsProcess = engine.NewFuncSet(map[string]string{
	"log (*log.Logger) github.com/golang/glog k8s.io/klog/v* github.com/sirupsen/logrus " +
		"(*github.com/sirupsen/logrus.Logger) (*github.com/sirupsen/logrus.Entry) " +
		"(github.com/sirupsen/logrus.FieldLogger) (github.com/sirupsen/logrus.StdLogger) " +
		"(github.com/sirupsen/logrus.Ext1FieldLogger) (*go.uber.org/zap.Logger) (*go.uber.org/zap.SugaredLogger)": "Fatal Fatalf Fatalln Fatalw",
})

// LogsFatal reports whether call writes a message and ends the program, as in log.Fatal(err). With zerolog, this is
// log.Fatal().Err(err).Msg("server").
func LogsFatal(call *ssa.Call) bool {
	if endsProcess.HasFunc(engine.CalleeOf(&call.Call)) {
		return true
	}
	if last := call.Call.StaticCallee(); last == nil || !slices.Contains([]string{"Msg", "Msgf", "Send"}, last.Name()) {
		return false
	}
	for range engine.MaxSteps {
		callee := call.Call.StaticCallee()
		if !strings.HasPrefix(packagePath(callee), "github.com/rs/zerolog") {
			return false
		}
		if callee.Name() == "Fatal" {
			return true
		}
		if len(call.Call.Args) == 0 {
			return false
		}
		event, ok := call.Call.Args[0].(*ssa.Call)
		if !ok {
			return false
		}
		call = event
	}
	return false
}

// FailureBefore returns the error that is not nil whenever instr runs, because the nearest check of an error examines it.
func FailureBefore(instr ssa.Instruction) (err ssa.Value) {
	engine.VisitConditions(instr, func(branch *ssa.If, holds bool) bool {
		check, ok := FactOf(branch.Cond, holds)
		if ok && check.IsNilCheck() && !check.Holds && IsError(check.X.Type()) {
			err = check.X
		}
		return err == nil
	})
	return err
}

// VariableOf returns the address of the variable that v is loaded from, or v.
func VariableOf(v ssa.Value) ssa.Value {
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		return load.X
	}
	return v
}

// Never matches no instruction. It is for engine.Reaches and similar functions, if nothing ends the search.
func Never(ssa.Instruction) bool { return false }

// Repeats is engine.Program.InLoop for code that has no Program: it reports whether instr can run again after it
// runs, in one run of its function.
func Repeats(instr ssa.Instruction) bool { return engine.Reaches(instr, instr, Never, nil) }

// ReachesFromEntry reports whether a path from the start of fn leads to instr and
// executes no instruction for which stop returns true. The path does not take a
// blocked edge.
func ReachesFromEntry(fn *ssa.Function, instr ssa.Instruction, stop func(ssa.Instruction) bool, blocked func(from, to *ssa.BasicBlock) bool) bool {
	first := fn.Blocks[0].Instrs[0]
	return !stop(first) && (first == instr || engine.Reaches(first, instr, stop, blocked))
}

// EdgesIfNil returns the edges that fn takes only if v is nil. v can also be the
// address of the variable or the field that holds the value, or one of its loads.
func EdgesIfNil(fn *ssa.Function, v ssa.Value) []Edge {
	var edges []Edge
	variable := VariableOf(v)
	for _, b := range fn.Blocks {
		for _, succ := range b.Succs {
			if f, ok := FactAfter(b, succ); ok && f.IsNilCheck() && f.Holds {
				if tested := VariableOf(f.X); tested == variable || SameVariable(tested, variable) {
					edges = append(edges, Edge{b, succ})
				}
			}
		}
	}
	return edges
}

// StoppingErrors returns the indexes of the parameters of fn that are an error, and with which
// fn cannot return if the error is not nil.
func StoppingErrors(fn *ssa.Function) []int {
	if fn == nil || len(fn.Blocks) == 0 {
		return nil
	}
	var indexes []int
	for i, param := range fn.Params {
		if !IsError(param.Type()) {
			continue
		}
		nilEdges := EdgesIfNil(fn, param)
		blocked := func(from, to *ssa.BasicBlock) bool { return slices.Contains(nilEdges, Edge{from, to}) }
		returns := slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
			ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
			return ok && !UnreachableBlock(b) && ReachesFromEntry(fn, ret, Never, blocked)
		})
		if len(nilEdges) > 0 && !returns {
			indexes = append(indexes, i)
		}
	}
	return indexes
}

// ReturnsFailure reports whether ret runs only after a failure.
func ReturnsFailure(ret *ssa.Return) bool {
	if n := len(ret.Results); n > 0 && IsError(ret.Results[n-1].Type()) {
		err := engine.ReturnedValue(ret, n-1)
		return !engine.IsNilConst(err) && (IsNewError(err) || ErrorGlobal(err) != nil || IsAfterFailure(ret.Block()))
	}
	return IsAfterFailure(ret.Block())
}

// IsAfterFailure reports whether an error is not nil each time that block b runs.
func IsAfterFailure(b *ssa.BasicBlock) bool {
	failed := false
	engine.Conditions(b.Instrs[0], func(branch *ssa.If, holds bool) {
		f, ok := FactOf(branch.Cond, holds)
		failed = failed || ok && f.IsNilCheck() && !f.Holds && IsError(f.X.Type())
	})
	return failed
}

// TickerOf returns the ticker or the timer whose channel is ch, or nil.
func (u Callers) TickerOf(ch ssa.Value) ssa.Value {
	for range engine.MaxSteps {
		ch = engine.Origin(ch)
		switch x := ch.(type) {
		case *ssa.Parameter:
			arg := u.argument(x)
			if arg == nil {
				return nil
			}
			ch = arg
			continue
		case *ssa.UnOp:
			if field, ok := x.X.(*ssa.FieldAddr); ok && IsTicker(field.X.Type()) {
				return field.X
			}
		}
		break
	}
	return nil
}
