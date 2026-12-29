package reach

import (
	"cmp"
	"fmt"
	"path/filepath"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// noted is a place for call.at and entry.at. A run must get to instr, and to conversion if this is not nil.
type noted struct {
	instr, conversion ssa.Instruction
	isLost            bool // instr takes the function to a place that noteGift does not follow
}

func (s *summarizer) notePlace(place noted) int {
	s.noted = append(s.noted, place)
	return len(s.noted)
}

// placeOf returns the doubt about a run that gets to the place with a number, for the function ask of doubtOf.
func (s *summarizer) placeOf(number int, ask func(ssa.Instruction) (string, bool)) (doubt string, found bool) {
	place := s.noted[number-1]
	doubt, found = ask(place.instr)
	if found && place.conversion != nil {
		var before string
		before, found = ask(place.conversion)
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
func (s *summarizer) noteGift(v ssa.Value, at ssa.Instruction) []int {
	var gifts []int
	seen := make(map[ssa.Value]bool)
	var use func(v ssa.Value, instr, conversion ssa.Instruction, isMerged bool)
	// use finds the gifts in instr. conversion is the last one before a variable gets v, or v and other values if isMerged is true.
	use = func(v ssa.Value, instr, conversion ssa.Instruction, isMerged bool) {
		isLost := true
		made, _ := instr.(ssa.Value)
		_, isPhi := instr.(*ssa.Phi)
		follows := isPhi && !isMerged
		switch x := instr.(type) {
		case *ssa.DebugRef, *ssa.BinOp:
			return
		case *ssa.ChangeType, *ssa.ChangeInterface, *ssa.MakeInterface:
			follows = true
		case *ssa.Store:
			if field, ok := x.Addr.(*ssa.FieldAddr); ok {
				key, ok := engine.ResolveFieldKey(field)
				isLost = !ok || key.PkgPath == s.pkg.Pkg.Path()
			}
		case ssa.CallInstruction:
			callee := engine.Declared(x.Common().StaticCallee())
			_, isBuiltin := x.Common().Value.(*ssa.Builtin)
			isLost = isBuiltin || callee != nil && callee.Pkg == s.pkg
			follows = !isLost && v != x.Common().Value && made != nil && isHandler(made.Type()) // such as http.StripPrefix
		}
		if !follows {
			gifts = append(gifts, s.notePlace(noted{instr, conversion, isLost}))
			return
		}
		if !isPhi && !isMerged {
			conversion = instr
		}
		if !seen[made] {
			seen[made] = true
			for _, ref := range *made.Referrers() {
				use(made, ref, conversion, isMerged || isPhi)
			}
		}
	}
	if use(v, at, nil, false); len(gifts) == 0 {
		return []int{s.notePlace(noted{instr: at, isLost: true})}
	}
	return gifts
}
