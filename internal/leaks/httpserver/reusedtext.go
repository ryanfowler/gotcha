package httpserver

import (
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

const (
	pathsFunctions = "PathUnescape QueryUnescape"
	textFunctions  = "TrimSpace Trim TrimLeft TrimRight TrimPrefix TrimSuffix TrimFunc Split SplitN SplitAfter Fields Cut CutPrefix CutSuffix ToLower ToUpper"
)

var (
	// givesReusedText matches the methods whose result uses the memory of a request.
	givesReusedText = engine.NewFuncSet(map[string]string{
		"(*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx) (github.com/gofiber/fiber/v3.Ctx)": "Params Query Get FormValue Cookies Path OriginalURL Hostname Host Body BodyRaw",
	})
	// sharesText matches the functions whose result can use the memory of the first argument.
	sharesText = engine.NewFuncSet(map[string]string{"strings bytes": textFunctions, "net/url": pathsFunctions})
	// keepsArguments matches the methods that keep their arguments in memory for a long time.
	keepsArguments = engine.NewFuncSet(map[string]string{
		"(*sync.Map)": "Store LoadOrStore Swap",
		"(github.com/patrickmn/go-cache.cache) (*github.com/patrickmn/go-cache.cache)": "Set SetDefault Add",
	})
)

// CheckReusedTexts reports the handlers of fiber that keep a text of a request after they return:
//
//	id := c.Params("id")
//	users[id] = user   // the key changes when the next request comes
//	go sendMail(id)    // can send the mail to a different person
//
// fiber uses the memory of the text again for the next request.
func CheckReusedTexts(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) || !usesFiberContext(fn) {
			continue
		}
		reported := make(map[*ssa.Call]bool)
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			text, place := keptText(instr)
			if text == nil || reported[text] || inspect.UnreachableBlock(instr.Block()) {
				return false
			}
			reported[text] = true // one copy corrects all places
			copies := "strings.Clone"
			if !types.Identical(text.Type(), types.Typ[types.String]) {
				copies = "bytes.Clone"
			}
			source := "c." + engine.CalleeOf(&text.Call).Name()
			finding := c.Emit(fn, report.RuleReusedRequestText, engine.PosOf(instr), engine.Frame(fn).RelString(c.Pass.Pkg),
				"a text of the request is kept after the handler returns",
				place+" keeps the result of "+source+" at "+c.At(text.Pos())+", but fiber uses the memory of this text again for the next request, so the text changes after the handler returns; copy it with "+copies,
				[]report.Evidence{
					{Pos: text.Pos(), Label: "the text uses the memory of the request"},
					{Pos: engine.PosOf(instr), Label: place + " keeps the text", Kind: report.StepConflict},
				})
			if finding != nil {
				finding.Unless = claim.FiberCopies
			}
			return false
		})
	}
}

// usesFiberContext reports whether fn, or a function that has fn, gets the context of a request of fiber.
func usesFiberContext(fn *ssa.Function) bool {
	for ; fn != nil; fn = fn.Parent() {
		if slices.ContainsFunc(fn.Params, func(param *ssa.Parameter) bool {
			return inspect.TypeIs(param.Type(), "github.com/gofiber/fiber.Ctx", "github.com/gofiber/fiber/v2.Ctx", "github.com/gofiber/fiber/v3.Ctx")
		}) {
			return true
		}
	}
	return false
}

// keptText returns the call that gives a text of a request, if instr keeps this text after the handler returns, and the
// words for the place that keeps it.
func keptText(instr ssa.Instruction) (text *ssa.Call, place string) {
	switch x := instr.(type) {
	case *ssa.Go:
		if endsAfter(x) == nil || givesWait(x.Parent(), x) {
			return nil, ""
		}
		place = "a goroutine"
		values := slices.Clone(x.Call.Args)
		if closure, ok := x.Call.Value.(*ssa.MakeClosure); ok {
			values = append(values, closure.Bindings...)
		}
		text = firstText(x, values...)
	case *ssa.MapUpdate:
		if place = "a map for all requests"; isShared(x.Map) && !removesKey(x) {
			text = firstText(x, x.Key, x.Value)
		}
	case *ssa.Store:
		if place = "a variable for all requests"; isSharedAddress(x.Addr) {
			text = firstText(x, x.Val)
		}
	case *ssa.Call:
		if place = "a map for all requests"; keepsArguments.HasFunc(engine.CalleeOf(&x.Call)) && isSharedAddress(inspect.ReceiverOf(&x.Call)) {
			text = firstText(x, inspect.ArgsOf(&x.Call)...)
		}
	}
	return text, place
}

// firstText returns the call that gives a text of a request, if one of the values is the text, a part of it, or a value
// that has it, when the instruction at runs.
func firstText(at ssa.Instruction, values ...ssa.Value) *ssa.Call {
	return textSearch{at: at, seen: make(map[ssa.Value]bool)}.first(values)
}

// isShared reports whether v is a map that the program keeps for more than one request.
func isShared(v ssa.Value) bool {
	switch x := engine.Origin(v).(type) {
	case *ssa.MakeMap:
		return !usesFiberContext(x.Parent()) // the function that makes the handler also makes the map
	case *ssa.UnOp:
		return x.Op == token.MUL && isSharedAddress(x.X)
	case *ssa.Lookup:
		return isShared(x.X)
	case *ssa.Extract:
		entry, ok := x.Tuple.(*ssa.Lookup)
		return ok && isShared(entry.X)
	}
	return false
}

// isSharedAddress reports whether address is that of a package variable, or of a field of the receiver of a handler or of
// a shared value.
func isSharedAddress(address ssa.Value) bool {
	for range engine.MaxSteps {
		switch x := address.(type) {
		case *ssa.Global:
			return true
		case *ssa.FieldAddr:
			address = x.X
		case *ssa.IndexAddr:
			address = x.X
		case *ssa.UnOp:
			address = x.X
		case *ssa.FreeVar:
			value, ok := engine.CapturedValue(x)
			if !ok {
				return false
			}
			if variable, ok := value.(*ssa.Alloc); ok && !usesFiberContext(variable.Parent()) {
				return true
			}
			address = value
		case *ssa.Alloc:
			value, ok := engine.SoleValue(x)
			if !ok {
				return false
			}
			address = value
		case *ssa.Lookup:
			return isShared(x.X)
		case *ssa.Extract:
			return isShared(x)
		case *ssa.Parameter:
			// The receiver of a method that also gets the context is the same for all requests.
			fn := x.Parent()
			return fn.Signature.Recv() != nil && fn.Params[0] == x
		default:
			return false
		}
	}
	return false
}

// removesKey reports whether the function of update removes an entry from a shared map of the same type. The entry then possibly stays only
// while the handler runs.
func removesKey(update *ssa.MapUpdate) bool {
	removes := func(instr ssa.Instruction) bool {
		call, ok := instr.(ssa.CallInstruction)
		return ok && inspect.IsBuiltin(call.Common(), "delete") && types.Identical(call.Common().Args[0].Type(), update.Map.Type()) && isShared(call.Common().Args[0])
	}
	fn := update.Parent()
	return engine.AnyInstr(fn, removes) || slices.ContainsFunc(fn.AnonFuncs, func(inner *ssa.Function) bool { return engine.AnyInstr(inner, removes) })
}

// textSearch is a search for a text of a request in the values that the instruction at uses.
type textSearch struct {
	at   ssa.Instruction    // it is possibly in a different function than a variable
	seen map[ssa.Value]bool // the values that the search already examined
}

// first returns the call that gives the text that one of the values has, or nil.
func (s textSearch) first(values []ssa.Value) *ssa.Call {
	for _, v := range values {
		if text := s.find(v); text != nil {
			return text
		}
	}
	return nil
}

func (s textSearch) find(v ssa.Value) *ssa.Call {
	v = engine.Origin(v)
	if s.seen[v] || !canHaveText(v.Type()) {
		return nil
	}
	s.seen[v] = true
	switch x := v.(type) {
	case *ssa.Call:
		callee := engine.CalleeOf(&x.Call)
		switch {
		case givesReusedText.HasFunc(callee):
			return x
		case sharesText.HasFunc(callee):
			return s.find(x.Call.Args[0])
		case inspect.IsBuiltin(&x.Call, "append") && len(x.Call.Args) == 2:
			// append copies the bytes of a text, but not the text that an element refers to.
			if elements, ok := x.Call.Args[1].(*ssa.Slice); ok {
				return s.find(elements)
			}
		}
	case *ssa.Extract:
		if call, ok := x.Tuple.(*ssa.Call); ok && x.Index < 2 && sharesText.HasFunc(engine.CalleeOf(&call.Call)) {
			return s.find(call.Call.Args[0])
		}
	case *ssa.MakeInterface:
		return s.find(x.X)
	case *ssa.Slice:
		return s.find(x.X)
	case *ssa.Phi:
		return s.first(x.Edges)
	case *ssa.UnOp:
		switch address := x.X.(type) {
		case *ssa.IndexAddr: // a part of strings.Split
			if _, ok := engine.Origin(address.X).(*ssa.Call); ok {
				return s.find(address.X)
			}
		case *ssa.Alloc:
			return s.first(storedIn(address, x, false)) // the value is a copy from the time of the load
		}
	case *ssa.Alloc:
		return s.first(storedIn(x, s.at, true))
	}
	return nil
}

// storedIn returns the values that the function of variable stores in it, its fields, and its elements, and that the variable
// can have when the instruction at runs. It ignores a value that the code replaces on each path to at, as in
// id = strings.Clone(id). If keeps is true, at keeps the address of the variable, so the values of later stores count too.
func storedIn(variable *ssa.Alloc, at ssa.Instruction, keeps bool) (values []ssa.Value) {
	var stores []*ssa.Store
	addresses := []ssa.Value{variable}
	for len(addresses) > 0 {
		address := addresses[0]
		addresses = addresses[1:]
		for _, use := range *address.Referrers() {
			switch x := use.(type) {
			case *ssa.Store:
				if x.Addr == address {
					stores = append(stores, x)
				}
			case *ssa.FieldAddr:
				addresses = append(addresses, x)
			case *ssa.IndexAddr:
				addresses = append(addresses, x)
			}
		}
	}
	for _, store := range stores {
		replaces := func(instr ssa.Instruction) bool {
			later, ok := instr.(*ssa.Store)
			return ok && later != store && slices.Contains(stores, later) && hasVariable(later.Addr, store.Addr)
		}
		if store.Parent() != at.Parent() || engine.Reaches(store, at, replaces, nil) || keeps && inspect.CanFollow(at, store) {
			values = append(values, store.Val)
		}
	}
	return values
}

// hasVariable reports whether the variable at the address whole is the variable at part, or a struct or an array that
// contains it.
func hasVariable(whole, part ssa.Value) bool {
	for {
		if engine.SameAddress(whole, part) {
			return true
		}
		switch x := part.(type) {
		case *ssa.FieldAddr:
			part = x.X
		case *ssa.IndexAddr:
			part = x.X
		default:
			return false
		}
	}
}

// canHaveText reports whether a value of type t can refer to the memory of a text.
func canHaveText(t types.Type) bool {
	basic, ok := t.Underlying().(*types.Basic)
	return !ok || basic.Info()&types.IsString != 0
}
