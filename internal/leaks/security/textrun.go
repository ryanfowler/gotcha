package security

import (
	"cmp"
	"go/constant"
	"go/token"
	"go/types"
	"maps"
	"math"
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
// The values are of the type string, int64, bool, *url.URL, *textList, nilValue, failure, position, or []any for more than one
// result.
// A value can also be unknown, or derived if it is unknown and depends on the text.
type textRun struct {
	// give returns the result of call, if the caller of the run knows it. It is not nil.
	give func(call *ssa.Call, args []any) (result any, ok bool)
	// visit gets each call that the run arrives at. It can be nil.
	visit func(call *ssa.Call, args []any)
	// read returns the value of a field, if the caller of the run knows it, and write gets each value that the code stores
	// in a field. They can be nil.
	read  func(field ssa.Value) (value any, ok bool)
	write func(field *ssa.FieldAddr, value any)
	steps int // the number of instructions that the run can still use
	// lists has the lists of texts in variables of the package, see constantLists. It can be nil.
	lists map[*ssa.Global]*textList
	// folder is the text that the run uses for an unknown text before the given text, as in filepath.Join(dir, name). If it
	// is empty, the full text is derived.
	folder string
	// joined gets the first part of each path that the run makes from the given text: a value, and its text or unknown. It can
	// be nil.
	joined func(first ssa.Value, text any)
	// base is a value that has the text folder, or nil.
	base ssa.Value

	start   ssa.Instruction // see from
	started bool
	stopped bool // the run stopped at a condition that depends on the text
}

type (
	unknown  struct{}
	derived  struct{}
	nilValue struct{}
	failure  struct{} // an error that is not nil
	position int      // the next byte of a loop over a text

	// textList is a list of constant texts.
	textList struct{ texts []string }

	// plain is a known value that the code calculates only from constants, such as the number of a step in a loop.
	plain struct{ value any }
)

const (
	maxRunSteps   = 10000
	maxRunDepth   = 3
	maxRunResults = 8  // of one function
	maxRunStates  = 64 // of one block
	maxRunText    = 4096
)

// complete reports whether the run did not stop too early.
func (r *textRun) complete() bool { return r.steps > 0 }

// An environment has the known and the derived values at one point of a function. An address has the value of the variable
// or of the field.
type environment map[ssa.Value]any

// A functionRun is the part of a textRun for one call of a function.
type functionRun struct {
	*textRun
	depth   int // the number of calls around this one
	returns func(result any)
	// states has the environments with which the run arrived at a block. The run follows equal environments only once.
	states map[*ssa.BasicBlock][]environment
}

// from runs the code of a function from start. The run gives start its result with the function give or read, or follows
// the function that start calls. If a loop comes back to start, the run stops there, because the text is then a new one.
func (r *textRun) from(start ssa.Instruction) {
	r.start, r.started = start, false
	f := functionRun{r, 0, func(any) {}, make(map[*ssa.BasicBlock][]environment)}
	env := make(environment)
	if r.base != nil {
		r.beforeStart(env)
	}
	f.block(start.Block(), slices.Index(start.Block().Instrs, start), env)
}

// beforeStart calculates the texts that depend only on the base and that the function makes in each run before the start, such
// as filepath.Clean(dir) + "/".
func (r *textRun) beforeStart(env environment) {
	env.set(r.base, plain{r.folder})
	for _, b := range r.start.Parent().DomPreorder() {
		if !b.Dominates(r.start.Block()) {
			continue
		}
		for _, instr := range b.Instrs {
			v, ok := instr.(ssa.Value)
			if instr == r.start {
				return
			}
			if !ok {
				continue
			}
			if r.isBase(v) {
				env.set(v, plain{r.folder})
			} else if result, ok := r.constantResult(v, env); ok {
				env.set(v, result)
			} else if _, ok := v.(*ssa.Call); !ok {
				if result, ok := env.calculate(v); ok && result != any(derived{}) {
					env.set(v, plainValue(result))
				}
			}
		}
	}
}

// isBase reports whether v is the base, or a different read of the variable or the field that has it.
func (r *textRun) isBase(v ssa.Value) bool {
	if v == r.base {
		return true
	}
	base, ok := r.base.(*ssa.UnOp)
	load, isLoad := v.(*ssa.UnOp)
	return ok && isLoad && base.Op == token.MUL && load.Op == token.MUL && inspect.SameStorage(base.X, load.X)
}

// constantResult returns the result of a call of a function of textFuncs whose arguments do not depend on the given text.
func (r *textRun) constantResult(v ssa.Value, env environment) (result any, ok bool) {
	call, ok := v.(*ssa.Call)
	if !ok || env.dependent(call.Call.Args...) {
		return nil, false
	}
	callee := engine.CalleeOf(&call.Call)
	if callee == nil || textFuncs[callee.FullName()] == nil {
		return nil, false
	}
	args := make([]any, len(call.Call.Args))
	for i, arg := range call.Call.Args {
		if args[i] = env.value(arg); args[i] == any(unknown{}) {
			return nil, false
		}
	}
	result = callTextFunc(textFuncs[callee.FullName()], args)
	return plain{result}, result != any(derived{})
}

// call runs fn and returns the possible results without duplicates. A result is derived if the code possibly examines the
// text in a way that the run does not know.
func (r *textRun) call(fn *ssa.Function, args []any, depth int) (results []any) {
	if len(fn.Blocks) == 0 || depth > maxRunDepth {
		return []any{derived{}}
	}
	env := make(environment)
	for i, param := range fn.Params {
		if i < len(args) {
			env.set(param, args[i])
		}
		if param == r.base {
			env.set(param, plain{r.folder})
		}
	}
	f := functionRun{r, depth, func(result any) {
		if !slices.ContainsFunc(results, func(known any) bool { return reflect.DeepEqual(known, result) }) {
			results = append(results, result)
		}
	}, make(map[*ssa.BasicBlock][]environment)}
	f.block(fn.Blocks[0], 0, env)
	if len(results) > maxRunResults {
		return []any{derived{}}
	}
	return results
}

// enter runs the code of b after a step from the block from.
func (f functionRun) enter(b, from *ssa.BasicBlock, env environment) {
	enterBlock(b, from, env)
	states := f.states[b]
	if slices.ContainsFunc(states, func(known environment) bool { return maps.EqualFunc(known, env, reflect.DeepEqual) }) {
		return
	}
	if len(states) == maxRunStates { // for example, a loop with many steps
		f.steps = 0
		return
	}
	f.states[b] = append(states, maps.Clone(env))
	f.block(b, 0, env)
}

// block runs the code from the instruction of b with the index start.
func (f functionRun) block(b *ssa.BasicBlock, start int, env environment) {
	for i := start; i < len(b.Instrs); i++ {
		f.steps--
		if f.steps <= 0 {
			return
		}
		if b.Instrs[i] == f.start {
			if f.started {
				return
			}
			f.started = true
		}
		switch x := b.Instrs[i].(type) {
		case *ssa.Phi:
		case *ssa.If:
			switch holds := env.value(x.Cond).(type) {
			case bool:
				next := b.Succs[1]
				if holds {
					next = b.Succs[0]
				}
				f.enter(next, b, env)
			case derived:
				f.stopped = true
				f.returns(derived{})
			default:
				f.enter(b.Succs[0], b, maps.Clone(env))
				f.enter(b.Succs[1], b, env)
			}
			return
		case *ssa.Jump:
			f.enter(b.Succs[0], b, env)
			return
		case *ssa.Return:
			f.returns(env.results(x))
		case *ssa.Store:
			if field, ok := x.Addr.(*ssa.FieldAddr); ok && f.write != nil {
				f.write(field, env.value(x.Val))
			}
			env.store(x)
		case *ssa.Call:
			results := f.result(x, env, f.depth)
			env.forgetArguments(x)
			if x == f.base {
				results = []any{plain{f.folder}}
			}
			if len(results) == 0 {
				return // the callee does not return
			}
			for _, result := range results[1:] {
				other := maps.Clone(env)
				other.set(x, result)
				f.block(b, i+1, other)
			}
			env.set(x, results[0])
		case ssa.Value:
			if f.base != nil && f.isBase(x) {
				env.set(x, plain{f.folder})
				continue
			}
			if list := f.listOf(x); list != nil {
				env.set(x, plain{list})
				continue
			}
			if f.read != nil {
				if value, ok := f.read(x); ok {
					env.set(x, value)
					continue
				}
			}
			if text, ok := f.joinedText(x, env); ok {
				env.set(x, text)
				continue
			}
			result, ok := env.calculate(x)
			if !ok {
				return // the code panics here
			}
			if !env.dependent(operandsOf(x)...) {
				result = plainValue(result)
			}
			env.set(x, result)
		}
	}
}

func operandsOf(v ssa.Value) (operands []ssa.Value) {
	for _, operand := range v.(ssa.Instruction).Operands(nil) {
		operands = append(operands, *operand)
	}
	return operands
}

func plainValue(v any) any {
	switch v.(type) {
	case unknown, derived, plain:
		return v
	}
	return plain{v}
}

// set changes the value of v. It does not keep a long text, because a loop can make a text two times as long in each step.
func (env environment) set(v ssa.Value, value any) {
	if isLongText(value) {
		value = derived{}
	} else if known, ok := value.(plain); ok && isLongText(known.value) {
		value = unknown{}
	}
	if value == any(unknown{}) {
		delete(env, v)
		return
	}
	env[v] = value
}

func isLongText(v any) bool {
	text, ok := v.(string)
	return ok && len(text) > maxRunText
}

// store runs a store to a variable or to a field of a link.
func (env environment) store(store *ssa.Store) {
	switch addr := store.Addr.(type) {
	case *ssa.Alloc:
		env.set(addr, env.entry(store.Val))
	case *ssa.FieldAddr:
		env.forget(env.value(addr.X))
	}
}

// forget makes each value that is link derived, because different code can change its fields.
func (env environment) forget(link any) {
	if _, ok := link.(*url.URL); !ok {
		return
	}
	for v, value := range env {
		if value == link {
			env[v] = derived{}
		}
	}
}

// forgetArguments forgets the variables and the links that call can change, because it gets their addresses.
func (env environment) forgetArguments(call *ssa.Call) {
	if callee := engine.CalleeOf(&call.Call); callee != nil && textFuncs[callee.FullName()] != nil {
		return
	}
	result := env.combine(call.Call.Args...)
	for _, arg := range call.Call.Args {
		env.forget(env.value(arg))
		if variable, ok := arg.(*ssa.Alloc); ok {
			env.set(variable, result)
		}
	}
}

// valueOfVariable returns the value of variable, whose address other code possibly has.
func (env environment) valueOfVariable(variable *ssa.Alloc) any {
	for _, ref := range *variable.Referrers() {
		switch x := ref.(type) {
		case *ssa.MakeClosure, *ssa.Defer, *ssa.Go, *ssa.Phi:
			if isTextOrNumber(variable.Type().Underlying().(*types.Pointer).Elem()) || isBool(variable) {
				return derived{}
			}
		case *ssa.MakeInterface:
			return unknown{}
		case *ssa.Store:
			if x.Val == ssa.Value(variable) {
				return unknown{}
			}
		}
	}
	return env.value(variable)
}

func isBool(variable *ssa.Alloc) bool {
	return inspect.IsBasic(variable.Type().Underlying().(*types.Pointer).Elem(), types.IsBoolean)
}

// enterBlock gives the phis of b their values for a step from the block from.
func enterBlock(b, from *ssa.BasicBlock, env environment) {
	values := make(environment)
	for _, instr := range b.Instrs {
		phi, ok := instr.(*ssa.Phi)
		if !ok {
			break
		}
		for i, pred := range b.Preds {
			if pred == from {
				values[phi] = env.entry(phi.Edges[i])
			}
		}
	}
	for v, value := range values {
		env.set(v, value)
	}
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
	if inspect.IsNewError(call) {
		return []any{failure{}}
	}
	if text, ok := r.joinedText(call, env); ok {
		return []any{text}
	}
	if result, ok := r.constantResult(call, env); ok {
		return []any{result}
	}
	result := env.combine(append([]ssa.Value{call.Call.Value}, call.Call.Args...)...)
	if result == (unknown{}) && ssa.Instruction(call) != r.start {
		return []any{result}
	}
	if inspect.IsBuiltin(&call.Call, "len") {
		switch x := args[0].(type) {
		case string:
			return []any{int64(len(x))}
		case *textList:
			return []any{int64(len(x.texts))}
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
	if callee.FullName() == "slices.Contains" {
		list, isList := args[0].(*textList)
		if text, ok := args[1].(string); ok && isList {
			return []any{slices.Contains(list.texts, text)}
		}
	}
	if fn := call.Call.StaticCallee(); fn != nil && fn.Pkg != nil && fn.Pkg == call.Parent().Pkg {
		for i, arg := range call.Call.Args {
			args[i] = env.entry(arg)
		}
		return r.call(fn, args, depth+1)
	}
	return []any{result}
}

// joinedText returns the path that v makes from the given text and from other texts, which are possibly not known. ok is
// false if v is something else, or if the run has no folder.
func (r *textRun) joinedText(v ssa.Value, env environment) (text any, ok bool) {
	if r.folder == "" {
		return nil, false
	}
	switch x := v.(type) {
	case *ssa.BinOp:
		if x.Op == token.ADD && inspect.IsString(x.Type()) {
			return r.join([]ssa.Value{x.X, x.Y}, env, func(texts []string) string { return texts[0] + texts[1] })
		}
	case *ssa.Call:
		name := inspect.CalleeName(x)
		switch {
		case joinsPath.Has(name) && len(x.Call.Args) == 1:
			if list, ok := x.Call.Args[0].(*ssa.Slice); ok {
				return r.join(inspect.ElementsOf(list), env, func(texts []string) string { return path.Join(texts...) })
			}
		case name == "fmt.Sprintf":
			format, known := inspect.StringConst(x.Call.Args[0])
			list, ok := x.Call.Args[1].(*ssa.Slice)
			if parts := strings.Split(format, "%s"); known && ok && !strings.Contains(strings.Join(parts, ""), "%") {
				elements := inspect.ElementsOf(list)
				if len(elements) != len(parts)-1 {
					return nil, false
				}
				return r.join(elements, env, func(texts []string) string {
					text := parts[0]
					for i, element := range texts {
						text += element + parts[i+1]
					}
					return text
				})
			}
		}
	}
	return nil, false
}

// join returns the text that together makes from the values of elements. ok is false if no element depends on the given
// text, or if one of them is derived.
func (r *textRun) join(elements []ssa.Value, env environment, together func([]string) string) (text any, ok bool) {
	if !env.dependent(elements...) {
		return nil, false
	}
	texts := make([]string, len(elements))
	if r.joined != nil && !env.dependent(elements[0]) {
		r.joined(elements[0], env.value(elements[0]))
	}
	for i, element := range elements {
		switch value := env.value(element).(type) {
		case string:
			texts[i] = value
		case unknown:
			if i == 0 {
				texts[i] = r.folder
			}
		default:
			return derived{}, true
		}
	}
	return together(texts), true
}

// absolutePath is filepath.Abs in a folder that is not important.
func absolutePath(name string) (string, error) {
	if path.IsAbs(name) {
		return path.Clean(name), nil
	}
	return path.Join("/folder", name), nil
}

// isLocalPath is filepath.IsLocal for a path with slashes.
func isLocalPath(name string) bool {
	clean := path.Clean(name)
	return name != "" && !path.IsAbs(name) && clean != ".." && !strings.HasPrefix(clean, "../")
}

func sameText(text string) string { return text }

// textFuncs has the functions that a run calls itself.
var textFuncs = map[string]any{
	"strings.HasPrefix": strings.HasPrefix, "strings.HasSuffix": strings.HasSuffix, "strings.Contains": strings.Contains,
	"strings.ContainsAny": strings.ContainsAny, "strings.ContainsRune": strings.ContainsRune, "strings.EqualFold": strings.EqualFold,
	"strings.Index": strings.Index, "strings.IndexByte": strings.IndexByte, "strings.IndexAny": strings.IndexAny,
	"strings.IndexRune": strings.IndexRune, "strings.Count": strings.Count,
	"strings.TrimSpace": strings.TrimSpace, "strings.Trim": strings.Trim, "strings.TrimLeft": strings.TrimLeft,
	"strings.TrimRight": strings.TrimRight, "strings.TrimPrefix": strings.TrimPrefix, "strings.TrimSuffix": strings.TrimSuffix,
	"strings.CutPrefix": strings.CutPrefix, "strings.CutSuffix": strings.CutSuffix, "strings.Cut": strings.Cut,
	"strings.ToLower": strings.ToLower, "strings.ToUpper": strings.ToUpper, "strings.ReplaceAll": strings.ReplaceAll,
	"strings.Replace": strings.Replace,
	"path.Clean":      path.Clean, "path.Base": path.Base, "path.Dir": path.Dir, "path.Ext": path.Ext, "path.IsAbs": path.IsAbs,
	// The program possibly runs on a different system, so the functions of path/filepath are those of path.
	"path/filepath.Clean": path.Clean, "path/filepath.Base": path.Base, "path/filepath.Dir": path.Dir, "path/filepath.Ext": path.Ext,
	"path/filepath.IsAbs": path.IsAbs, "path/filepath.IsLocal": isLocalPath, "path/filepath.Abs": absolutePath,
	"path/filepath.ToSlash": sameText, "path/filepath.FromSlash": sameText,
	"net/url.Parse": url.Parse, "net/url.ParseRequestURI": url.ParseRequestURI,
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

// listOf returns the list of constant texts that v is, or nil.
func (r *textRun) listOf(v ssa.Value) *textList {
	switch x := v.(type) {
	case *ssa.Slice:
		if onlyReadsList(x) {
			return textListOf(x)
		}
	case *ssa.UnOp:
		if variable, ok := x.X.(*ssa.Global); ok && x.Op == token.MUL {
			return r.lists[variable]
		}
	}
	return nil
}

// textListOf returns the list of constant texts that the code makes with slice, or nil if there is none.
func textListOf(slice *ssa.Slice) *textList {
	list := new(textList)
	for _, element := range inspect.ElementsOf(slice) {
		text, ok := inspect.StringConst(element)
		if !ok {
			return nil
		}
		list.texts = append(list.texts, text)
	}
	if list.texts == nil {
		return nil
	}
	return list
}

// constantLists returns the variables of a package that have a list of constant texts. The functions funcs, with the
// initializer of the package, can only read such a variable.
func constantLists(funcs []*ssa.Function) map[*ssa.Global]*textList {
	lists, changed := make(map[*ssa.Global]*textList), make(map[*ssa.Global]bool)
	for _, fn := range funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if store, ok := instr.(*ssa.Store); ok {
					if variable, ok := store.Addr.(*ssa.Global); ok && lists[variable] == nil {
						if slice, ok := store.Val.(*ssa.Slice); ok {
							if lists[variable] = textListOf(slice); lists[variable] != nil {
								continue
							}
						}
					}
				}
				if load, ok := instr.(*ssa.UnOp); ok && load.Op == token.MUL && onlyReadsList(load) {
					continue
				}
				for _, operand := range instr.Operands(nil) {
					if variable, ok := (*operand).(*ssa.Global); ok {
						changed[variable] = true
					}
				}
			}
		}
	}
	maps.DeleteFunc(lists, func(variable *ssa.Global, list *textList) bool { return list == nil || changed[variable] })
	return lists
}

// onlyReadsList reports whether the code only reads the elements of list.
func onlyReadsList(list ssa.Value) bool {
	return !slices.ContainsFunc(*list.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.IndexAddr:
			return slices.ContainsFunc(*x.Referrers(), func(use ssa.Instruction) bool {
				load, ok := use.(*ssa.UnOp)
				return !ok || load.Op != token.MUL
			})
		case *ssa.Call:
			callee := engine.CalleeOf(&x.Call)
			return !inspect.IsBuiltin(&x.Call, "len") && !engine.FuncIs(callee, "slices.Contains") && !engine.FuncIs(callee, "strings.Join")
		case *ssa.DebugRef:
			return false
		}
		return true
	})
}

// value returns the value of v.
func (env environment) value(v ssa.Value) any {
	if known, ok := env.entry(v).(plain); ok {
		return known.value
	}
	return env.entry(v)
}

// entry returns the value of v, which is plain if it does not depend on the text.
func (env environment) entry(v ssa.Value) any {
	if k, ok := v.(*ssa.Const); ok {
		return plainValue(constantValue(k))
	}
	if known, ok := env[v]; ok {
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

// combine returns the unknown value that the code calculates from the operands.
func (env environment) combine(operands ...ssa.Value) any {
	if env.dependent(operands...) {
		return derived{}
	}
	return unknown{}
}

// dependent reports whether one of the values depends on the text.
func (env environment) dependent(values ...ssa.Value) bool {
	return slices.ContainsFunc(values, func(v ssa.Value) bool {
		if v == nil {
			return false
		}
		switch env.entry(v).(type) {
		case unknown, plain:
			return false
		}
		return true
	})
}

// calculate returns the result of instr. ok is false if instr panics.
func (env environment) calculate(instr ssa.Value) (result any, ok bool) {
	switch x := instr.(type) {
	case *ssa.BinOp:
		if result := calculateBinary(x.Op, env.value(x.X), env.value(x.Y)); result != nil && fits(result, x.Type()) {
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
			if variable, ok := x.X.(*ssa.Alloc); ok {
				return env.valueOfVariable(variable), true
			}
			return env.value(x.X), true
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
	case *ssa.IndexAddr:
		list, isList := env.value(x.X).(*textList)
		if index, ok := env.value(x.Index).(int64); ok && isList {
			if index < 0 || index >= int64(len(list.texts)) {
				return nil, false
			}
			return list.texts[index], true
		}
	case *ssa.Slice:
		if text, ok := env.value(x.X).(string); ok {
			return env.slice(x, text)
		}
	case *ssa.Convert:
		if result := convert(env.value(x.X), x.X.Type(), x.Type()); result != nil && fits(result, x.Type()) {
			return result, true
		}
	case *ssa.ChangeType:
		return env.value(x.X), true
	case *ssa.MakeInterface:
		if v := env.value(x.X); v != any(nilValue{}) {
			return v, true
		}
		return failure{}, true // an interface with a nil pointer is not nil
	case *ssa.Alloc:
		return zeroValue(x.Type().Underlying().(*types.Pointer).Elem()), true
	case *ssa.Range:
		if _, ok := env.value(x.X).(string); ok {
			return position(0), true
		}
	case *ssa.Next:
		if loop, ok := x.Iter.(*ssa.Range); ok {
			if at, ok := env.value(loop).(position); ok {
				if text, ok := env.value(loop.X).(string); ok {
					return env.next(loop, text, int(at)), true
				}
			}
		}
	}
	return env.combine(operandsOf(instr)...), true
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
				return compare(op, cmp.Compare(a, b))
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

// fits reports whether a value of the type t can surely have the value v. Go removes the first bits of a number that is too
// large, but the run does not know this.
func fits(v any, t types.Type) bool {
	number, ok := v.(int64)
	if !ok || 0 <= number && number <= math.MaxInt8 {
		return true
	}
	basic, ok := t.Underlying().(*types.Basic)
	return ok && (basic.Kind() == types.Int || basic.Kind() == types.Int64) && math.MinInt32 <= number && number <= math.MaxInt32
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

// next returns the results of a step of loop, which is at the given byte of text, and moves the loop.
func (env environment) next(loop *ssa.Range, text string, at int) any {
	if at >= len(text) {
		return []any{false, int64(0), int64(0)}
	}
	char, size := utf8.DecodeRuneInString(text[at:])
	env[loop] = position(at + size)
	return []any{true, int64(at), int64(char)}
}
