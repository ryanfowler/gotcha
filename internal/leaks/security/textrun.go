package security

import (
	"go/constant"
	"go/token"
	"go/types"
	"maps"
	"net/url"
	"path"
	"reflect"
	"slices"
	"strings"
	"unicode/utf8"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
)

// A textRun runs functions of the program with a given text, to learn what the code does with this text. It knows only
// texts, numbers, bools, errors, and the results of url.Parse. It follows the two branches of a condition that it does not
// know. If the condition depends on the text, it follows none: the code possibly examines the text there.
//
// The values are of the type string, int64, bool, *url.URL, nilValue, failure, position, or []any for more than one result.
// A value can also be unknown, or derived if it is unknown and depends on the text.
type textRun struct {
	// give returns the result of call, if the caller of the run knows it.
	give func(call *ssa.Call, args []any) (result any, ok bool)
	// visit gets each call that the run arrives at. It can be nil.
	visit func(call *ssa.Call, args []any)
	steps int // the number of instructions that the run can still use
}

type (
	unknown  struct{}
	derived  struct{}
	nilValue struct{}
	failure  struct{} // an error that is not nil
	position int      // the next byte of a loop over a text
)

const (
	maxRunSteps   = 20000
	maxRunDepth   = 3
	maxRunResults = 8 // of one function
)

// complete reports whether the run did not stop too early.
func (r *textRun) complete() bool { return r.steps > 0 }

// An environment has the state of a function at one point of a run.
type environment struct {
	values map[ssa.Value]any
	forks  map[*ssa.BasicBlock]int // how often the run arrived at the unknown condition of a block
}

func (env environment) clone() environment {
	return environment{maps.Clone(env.values), maps.Clone(env.forks)}
}

// call runs fn and returns the possible results without duplicates. A result is derived if the code possibly examines the
// text in a way that the run does not know.
func (r *textRun) call(fn *ssa.Function, args []any, depth int) (results []any) {
	if len(fn.Blocks) == 0 || depth > maxRunDepth {
		return []any{derived{}}
	}
	env := environment{make(map[ssa.Value]any), make(map[*ssa.BasicBlock]int)}
	for i, param := range fn.Params {
		if i < len(args) {
			env.values[param] = args[i]
		}
	}
	r.block(fn.Blocks[0], 0, env, depth, func(result any) {
		if !slices.ContainsFunc(results, func(known any) bool { return reflect.DeepEqual(known, result) }) {
			results = append(results, result)
		}
	})
	if len(results) > maxRunResults {
		return []any{derived{}}
	}
	return results
}

// block runs the code from the instruction of b with the index start. It calls returns for each possible result of the
// function.
func (r *textRun) block(b *ssa.BasicBlock, start int, env environment, depth int, returns func(result any)) {
	for b != nil {
		var next *ssa.BasicBlock
		for i := start; i < len(b.Instrs); i++ {
			r.steps--
			if r.steps <= 0 {
				return
			}
			switch x := b.Instrs[i].(type) {
			case *ssa.Phi:
			case *ssa.If:
				switch holds := env.value(x.Cond).(type) {
				case bool:
					next = b.Succs[1]
					if holds {
						next = b.Succs[0]
					}
				case derived:
					returns(derived{})
					return
				default:
					if env.forks[b]++; env.forks[b] > 2 {
						return // a loop: the run already knows its first steps
					}
					other := env.clone()
					enterBlock(b.Succs[0], b, other)
					r.block(b.Succs[0], 0, other, depth, returns)
					next = b.Succs[1]
				}
			case *ssa.Jump:
				next = b.Succs[0]
			case *ssa.Return:
				returns(env.results(x))
			case *ssa.Store:
				if variable, ok := x.Addr.(*ssa.Alloc); ok {
					env.values[variable] = env.value(x.Val)
				}
			case *ssa.Call:
				results := r.result(x, env, depth)
				if len(results) == 0 {
					return // the callee does not return
				}
				for _, result := range results[1:] {
					other := env.clone()
					other.values[x] = result
					r.block(b, i+1, other, depth, returns)
				}
				env.values[x] = results[0]
			case ssa.Value:
				result, ok := env.calculate(x)
				if !ok {
					return // the code panics here
				}
				env.values[x] = result
			}
		}
		if next != nil {
			enterBlock(next, b, env)
		}
		b, start = next, 0
	}
}

// enterBlock gives the phis of b their values for a step from the block from.
func enterBlock(b, from *ssa.BasicBlock, env environment) {
	values := make(map[ssa.Value]any)
	for _, instr := range b.Instrs {
		phi, ok := instr.(*ssa.Phi)
		if !ok {
			break
		}
		for i, pred := range b.Preds {
			if pred == from {
				values[phi] = env.value(phi.Edges[i])
			}
		}
	}
	maps.Copy(env.values, values)
}

// result returns the possible results of call.
func (r *textRun) result(call *ssa.Call, env environment, depth int) []any {
	args := make([]any, len(call.Call.Args))
	for i, arg := range call.Call.Args {
		args[i] = env.value(arg)
	}
	if r.visit != nil {
		r.visit(call, args)
	}
	if result, ok := r.give(call, args); ok {
		return []any{result}
	}
	result := env.combine(append([]ssa.Value{call.Call.Value}, call.Call.Args...)...)
	if result == (unknown{}) {
		return []any{result}
	}
	if inspect.IsBuiltin(&call.Call, "len") {
		if text, ok := args[0].(string); ok {
			return []any{int64(len(text))}
		}
		return []any{result}
	}
	callee := engine.CalleeOf(&call.Call)
	if callee == nil {
		return []any{result}
	}
	if fn := textFuncs[callee.FullName()]; fn != nil {
		return []any{callTextFunc(fn, args)}
	}
	if fn := call.Call.StaticCallee(); fn != nil && fn.Pkg != nil && fn.Pkg == call.Parent().Pkg {
		return r.call(fn, args, depth+1)
	}
	return []any{result}
}

// textFuncs has the functions that a run calls itself.
var textFuncs = map[string]any{
	"strings.HasPrefix": strings.HasPrefix, "strings.HasSuffix": strings.HasSuffix, "strings.Contains": strings.Contains,
	"strings.ContainsAny": strings.ContainsAny, "strings.ContainsRune": strings.ContainsRune, "strings.EqualFold": strings.EqualFold,
	"strings.Index": strings.Index, "strings.IndexByte": strings.IndexByte, "strings.IndexAny": strings.IndexAny,
	"strings.IndexRune": strings.IndexRune, "strings.Count": strings.Count,
	"strings.TrimSpace": strings.TrimSpace, "strings.Trim": strings.Trim, "strings.TrimLeft": strings.TrimLeft,
	"strings.TrimRight": strings.TrimRight, "strings.TrimPrefix": strings.TrimPrefix, "strings.TrimSuffix": strings.TrimSuffix,
	"strings.ToLower": strings.ToLower, "strings.ToUpper": strings.ToUpper, "strings.ReplaceAll": strings.ReplaceAll,
	"path.Clean": path.Clean, "net/url.Parse": url.Parse, "net/url.ParseRequestURI": url.ParseRequestURI,
	"net/url.PathUnescape": url.PathUnescape, "net/url.QueryUnescape": url.QueryUnescape,
	"net/url.PathEscape": url.PathEscape, "net/url.QueryEscape": url.QueryEscape,
	"(*net/url.URL).IsAbs": (*url.URL).IsAbs, "(*net/url.URL).String": (*url.URL).String, "(*net/url.URL).Hostname": (*url.URL).Hostname,
	"(*net/url.URL).RequestURI": (*url.URL).RequestURI, "(*net/url.URL).EscapedPath": (*url.URL).EscapedPath,
}

// callTextFunc calls fn, a function of textFuncs. The result is derived if one of args is not known.
func callTextFunc(fn any, args []any) any {
	f := reflect.ValueOf(fn)
	in := make([]reflect.Value, len(args))
	for i, arg := range args {
		v := reflect.ValueOf(arg)
		if t := f.Type().In(i); v.Type() != t {
			if v.Kind() != reflect.Int64 || !v.CanConvert(t) {
				return derived{}
			}
			v = v.Convert(t) // a rune or a byte
		}
		in[i] = v
	}
	var results []any
	for _, out := range f.Call(in) {
		switch x := out.Interface().(type) {
		case nil:
			results = append(results, nilValue{})
		case error:
			results = append(results, failure{})
		case int:
			results = append(results, int64(x))
		case *url.URL:
			if x == nil {
				results = append(results, nilValue{})
			} else {
				results = append(results, x)
			}
		default:
			results = append(results, x)
		}
	}
	if len(results) == 1 {
		return results[0]
	}
	return results
}

// value returns the value of v.
func (env environment) value(v ssa.Value) any {
	if k, ok := v.(*ssa.Const); ok {
		return constantValue(k)
	}
	if known, ok := env.values[v]; ok {
		return known
	}
	return unknown{}
}

func constantValue(k *ssa.Const) any {
	if k.Value == nil {
		if basic, ok := k.Type().Underlying().(*types.Basic); ok && basic.Kind() != types.UntypedNil {
			return unknown{}
		}
		return nilValue{}
	}
	switch k.Value.Kind() {
	case constant.String:
		return constant.StringVal(k.Value)
	case constant.Bool:
		return constant.BoolVal(k.Value)
	case constant.Int:
		if number, exact := constant.Int64Val(k.Value); exact {
			return number
		}
	}
	return unknown{}
}

// results returns the results that ret gives to the caller.
func (env environment) results(ret *ssa.Return) any {
	if len(ret.Results) == 1 {
		return env.value(ret.Results[0])
	}
	results := make([]any, len(ret.Results))
	for i, result := range ret.Results {
		results[i] = env.value(result)
	}
	return results
}

// combine returns the unknown value that the code calculates from the operands. The value depends on the text if one of the
// operands does. The run does not know where a value comes from, so each known value that is not a constant can depend on the
// text.
func (env environment) combine(operands ...ssa.Value) any {
	for _, operand := range operands {
		switch operand.(type) {
		case nil, *ssa.Const, *ssa.Function, *ssa.Builtin:
			continue
		}
		switch env.value(operand).(type) {
		case unknown, nilValue:
		default:
			return derived{}
		}
	}
	return unknown{}
}

// calculate returns the result of instr. ok is false if instr panics.
func (env environment) calculate(instr ssa.Value) (result any, ok bool) {
	switch x := instr.(type) {
	case *ssa.BinOp:
		if result := calculateBinary(x.Op, env.value(x.X), env.value(x.Y)); result != nil {
			return result, true
		}
	case *ssa.UnOp:
		switch v := env.value(x.X).(type) {
		case bool:
			if x.Op == token.NOT {
				return !v, true
			}
		}
		if x.Op == token.MUL {
			return env.value(x.X), true // the entry for an address is the value at this address
		}
	case *ssa.FieldAddr:
		if link, ok := env.value(x.X).(*url.URL); ok {
			if field, ok := engine.FieldVar(x); ok {
				return linkField(link, field.Name()), true
			}
		}
	case *ssa.Extract:
		if results, ok := env.value(x.Tuple).([]any); ok && x.Index < len(results) {
			return results[x.Index], true
		}
	case *ssa.Index:
		text, isText := env.value(x.X).(string)
		if index, ok := env.value(x.Index).(int64); ok && isText {
			if index < 0 || index >= int64(len(text)) {
				return nil, false
			}
			return int64(text[index]), true
		}
	case *ssa.Slice:
		if text, ok := env.value(x.X).(string); ok {
			return env.slice(x, text)
		}
	case *ssa.Convert:
		if result := convert(env.value(x.X), x.X.Type(), x.Type()); result != nil {
			return result, true
		}
	case *ssa.ChangeType:
		return env.value(x.X), true
	case *ssa.MakeInterface:
		return env.value(x.X), true
	case *ssa.Alloc:
		return zeroValue(x.Type().Underlying().(*types.Pointer).Elem()), true
	case *ssa.Range:
		if _, ok := env.value(x.X).(string); ok {
			return position(0), true
		}
	case *ssa.Next:
		if loop, ok := x.Iter.(*ssa.Range); ok {
			if at, ok := env.value(loop).(position); ok {
				return env.next(loop, int(at)), true
			}
		}
	}
	var operands []ssa.Value
	for _, operand := range instr.(ssa.Instruction).Operands(nil) {
		operands = append(operands, *operand)
	}
	return env.combine(operands...), true
}

func zeroValue(t types.Type) any {
	if basic, ok := t.Underlying().(*types.Basic); ok {
		switch info := basic.Info(); {
		case info&types.IsString != 0:
			return ""
		case info&types.IsBoolean != 0:
			return false
		case info&types.IsInteger != 0:
			return int64(0)
		}
	}
	if types.IsInterface(t) {
		return nilValue{}
	}
	return unknown{}
}

// calculateBinary returns the result of an operation, or nil if it is not known.
func calculateBinary(op token.Token, x, y any) any {
	switch a := x.(type) {
	case string:
		if b, ok := y.(string); ok {
			switch op {
			case token.ADD:
				return a + b
			case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
				return compare(op, strings.Compare(a, b))
			}
		}
	case int64:
		if b, ok := y.(int64); ok {
			switch op {
			case token.ADD:
				return a + b
			case token.SUB:
				return a - b
			case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
				return compare(op, int(max(-1, min(1, a-b))))
			}
		}
	case bool:
		if b, ok := y.(bool); ok && (op == token.EQL || op == token.NEQ) {
			return (a == b) == (op == token.EQL)
		}
	}
	if op == token.EQL || op == token.NEQ {
		if equal, known := equalsNil(x, y); known {
			return equal == (op == token.EQL)
		}
	}
	return nil
}

// compare returns the result of op for two values with the given order: -1, 0, or 1.
func compare(op token.Token, order int) bool {
	switch op {
	case token.EQL:
		return order == 0
	case token.NEQ:
		return order != 0
	case token.LSS:
		return order < 0
	case token.LEQ:
		return order <= 0
	case token.GTR:
		return order > 0
	}
	return order >= 0
}

// equalsNil reports whether an error or a pointer is nil. known is false if the values are not a comparison with nil.
func equalsNil(x, y any) (equal, known bool) {
	if x == (nilValue{}) {
		x, y = y, x
	}
	if y != (nilValue{}) {
		return false, false
	}
	switch x.(type) {
	case nilValue:
		return true, true
	case failure, *url.URL:
		return false, true
	}
	return false, false
}

// linkField returns the value of the field of link with the given name.
func linkField(link *url.URL, name string) any {
	switch name {
	case "Scheme":
		return link.Scheme
	case "Opaque":
		return link.Opaque
	case "Host":
		return link.Host
	case "Path":
		return link.Path
	case "RawPath":
		return link.RawPath
	case "RawQuery":
		return link.RawQuery
	case "Fragment":
		return link.Fragment
	case "User":
		if link.User == nil {
			return nilValue{}
		}
		return failure{} // not nil
	}
	return derived{}
}

// slice returns a part of text. ok is false if the code panics.
func (env environment) slice(x *ssa.Slice, text string) (result any, ok bool) {
	bounds := [2]int64{0, int64(len(text))}
	for i, bound := range []ssa.Value{x.Low, x.High} {
		if bound == nil {
			continue
		}
		number, ok := env.value(bound).(int64)
		if !ok {
			return derived{}, true
		}
		bounds[i] = number
	}
	if bounds[0] < 0 || bounds[0] > bounds[1] || bounds[1] > int64(len(text)) {
		return nil, false
	}
	return text[bounds[0]:bounds[1]], true
}

// convert returns the value v with a different type, or nil if it is not known.
func convert(v any, from, to types.Type) any {
	switch x := v.(type) {
	case string:
		if inspect.IsBasic(to, types.IsString) {
			return x
		}
	case int64:
		switch {
		case inspect.IsBasic(to, types.IsInteger):
			return x
		case inspect.IsBasic(to, types.IsString) && inspect.IsBasic(from, types.IsInteger):
			return string(rune(x))
		}
	}
	return nil
}

// next returns the results of a step of loop, which is at the given byte of a text, and moves the loop.
func (env environment) next(loop *ssa.Range, at int) any {
	text := env.value(loop.X).(string)
	if at >= len(text) {
		return []any{false, int64(0), int64(0)}
	}
	char, size := utf8.DecodeRuneInString(text[at:])
	env.values[loop] = position(at + size)
	return []any{true, int64(at), int64(char)}
}
