package reach

import (
	"cmp"
	"fmt"
	"path/filepath"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// noted is a place for call.at and entry.at. A run must get to instr, and to one of the places with the numbers before if there are any.
type noted struct {
	instr  ssa.Instruction
	before []int
	isLost bool // instr takes the function to a place that noteGift does not follow
}

func (s *summarizer) notePlace(place noted) int {
	s.noted = append(s.noted, place)
	return len(s.noted)
}

// placeOf returns the doubt about a run that gets to the place with a number, for the function ask of doubtOf.
func (s *summarizer) placeOf(number int, ask func(ssa.Instruction) (string, bool)) (doubt string, found bool) {
	place := s.noted[number-1]
	doubt, found = ask(place.instr)
	if found && len(place.before) > 0 {
		var before string
		before, found = s.doubtOf(place.before, ask)
		doubt = cmp.Or(before, doubt)
	}
	if found && doubt == "" && place.isLost {
		at := s.prog.Position(engine.PosOf(place.instr))
		doubt = fmt.Sprintf("Code that gotcha does not follow uses the function from %s:%d.", filepath.Base(at.Filename), at.Line)
	}
	return doubt, found
}

// noteGift returns the numbers of the places that give the function or the object v to other code. The instruction at uses v. A conversion
// gives nothing away, so noteGift follows its result to the direct uses:
//
//	var service queue.Service = a
//	if on {
//		supervisor.Add(service)
//	}
//
// It also follows a handler through a function that has it as its only result, and through a wrapper; see wrapped.
func (s *summarizer) noteGift(v ssa.Value, at ssa.Instruction) []int {
	var gifts []int
	seen := make(map[ssa.Value]bool)
	var use func(v ssa.Value, instr ssa.Instruction, before []int)
	// use finds the gifts in instr. before has the places on the way to v; see noted.
	use = func(v ssa.Value, instr ssa.Instruction, before []int) {
		isLost := true
		var next []ssa.Value // the values that have the function after instr
		made, _ := instr.(ssa.Value)
		switch x := instr.(type) {
		case *ssa.DebugRef, *ssa.BinOp:
			return
		case *ssa.ChangeType, *ssa.ChangeInterface, *ssa.MakeInterface:
			next = append(next, made)
		case *ssa.Store:
			if field, ok := x.Addr.(*ssa.FieldAddr); ok {
				key, ok := engine.ResolveFieldKey(field)
				isLost = !ok || key.PkgPath == s.pkg.Pkg.Path()
			}
		case *ssa.Return:
			if _, result := onlyResult(x.Parent()); result == nil || !isHandler(result.Type()) {
				break
			}
			calls, known := s.prog.CallsOf(x.Parent())
			for _, call := range calls {
				if result := call.Value(); result != nil {
					next = append(next, result)
				}
			}
			if !known && len(next) > 0 {
				gifts = append(gifts, s.notePlace(noted{x, before, true}))
			}
		case ssa.CallInstruction:
			callee := engine.Declared(x.Common().StaticCallee())
			_, isBuiltin := x.Common().Value.(*ssa.Builtin)
			isLost = isBuiltin || callee != nil && callee.Pkg == s.pkg
			if made == nil || v == x.Common().Value || !isHandler(made.Type()) {
				break
			}
			if !isLost { // such as http.StripPrefix
				next = append(next, made)
			} else if places := s.wrapped(callee, slices.Index(x.Common().Args, v), before); places != nil {
				next, before = append(next, made), places
			}
		}
		if len(next) == 0 {
			gifts = append(gifts, s.notePlace(noted{instr, before, isLost}))
			return
		}
		before = []int{s.notePlace(noted{instr: instr, before: before})}
		for _, value := range next {
			if !seen[value] {
				seen[value] = true
				for _, ref := range *value.Referrers() {
					use(value, ref, before)
				}
			}
		}
	}
	if use(v, at, nil); len(gifts) == 0 {
		return []int{s.notePlace(noted{instr: at, isLost: true})}
	}
	return gifts
}

// wrapped returns the places where the result of fn gives a request to the handler in parameter i:
//
//	func wrap(next http.HandlerFunc) http.HandlerFunc {
//		return func(w http.ResponseWriter, r *http.Request) { next(w, r) }
//	}
//
// It returns nil if the only result of fn is neither such a literal nor the parameter. before has the places on the way to the call of fn.
func (s *summarizer) wrapped(fn *ssa.Function, i int, before []int) (places []int) {
	ret, result := onlyResult(fn)
	if ret == nil {
		return nil
	}
	before = []int{s.notePlace(noted{instr: ret, before: before})}
	if result == fn.Params[i] {
		return before
	}
	if lit := engine.FunctionOf(result); lit != nil {
		engine.AnyInstr(lit, func(instr ssa.Instruction) bool {
			if call, ok := instr.(ssa.CallInstruction); ok && engine.Origin(call.Common().Value) == fn.Params[i] {
				places = append(places, s.notePlace(noted{instr: call, before: before}))
			}
			return false
		})
	}
	return places
}

// onlyResult returns the return statement of fn and its value, or nil if fn does not have exactly one of each.
func onlyResult(fn *ssa.Function) (ret *ssa.Return, result ssa.Value) {
	if fn == nil || fn.Signature.Results().Len() != 1 {
		return nil, nil
	}
	for _, b := range fn.Blocks {
		if x, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok && ret != nil {
			return nil, nil
		} else if ok {
			ret, result = x, engine.Origin(x.Results[0])
		}
	}
	if box, ok := result.(*ssa.MakeInterface); ok {
		result = engine.Origin(box.X)
	}
	return ret, result
}
