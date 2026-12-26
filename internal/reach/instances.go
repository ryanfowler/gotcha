package reach

import (
	"fmt"
	"go/types"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file answers one question: do two runs that start with objects of one type start
// with the same object? They do if one value of the code goes to both runs, or if the
// program makes only one object of the type.

// valueName names the value v, which the instruction at gives to a run, in the whole
// program. The name stands for one value for each call of the function that has v; see
// sameValue. at can be nil.
func valueName(v ssa.Value, at ssa.Instruction) string {
	v = engine.Origin(v)
	fn := v.Parent()
	if fn == nil {
		return ""
	}
	name := claim.FuncID(fn) + "#" + v.Name()
	if object, ok := objectOf(v, fn); ok {
		if object.Global != "" {
			return "var " + join(object.Global, object.Path)
		}
		name = fmt.Sprintf("%s#%d.%s", claim.FuncID(engine.Frame(fn)), object.Param, object.Path)
	}
	if at != nil {
		engine.Conditions(at, func(branch *ssa.If, holds bool) {
			name += fmt.Sprintf("%s%s:%d=%t", inBranch, at.Parent().Name(), branch.Block().Index, holds)
		})
	}
	return name
}

// inBranch comes before each branch of an if statement in the name of a value.
const inBranch = " if "

// sameValue reports whether two names of valueName stand for one value. The code must give
// it to both runs during one call of the function: two branches of one if statement belong
// to two calls, which can have different values.
func sameValue(a, b string) bool {
	aSteps, bSteps := strings.Split(a, inBranch), strings.Split(b, inBranch)
	if a == "" || aSteps[0] != bSteps[0] {
		return false
	}
	for _, step := range aSteps[1:] {
		block, holds, _ := strings.Cut(step, "=")
		for _, other := range bSteps[1:] {
			if otherBlock, otherHolds, _ := strings.Cut(other, "="); block == otherBlock && holds != otherHolds {
				return false
			}
		}
	}
	return true
}

// making is the place where a package makes the objects of a type.
type making struct {
	Func string `json:"f,omitempty"`
	// Many is true if there is more than one such place, or if it makes more than one
	// object each time that Func runs.
	Many bool `json:"m,omitempty"`
}

// instances finds where a package makes objects of the struct types.
type instances struct {
	prog   *engine.Program
	made   map[string]making   // by the name of the type
	filled map[types.Type]bool // the arguments of fill
}

func newInstances(prog *engine.Program, pkg *ssa.Package) *instances {
	s := &instances{prog, make(map[string]making), make(map[types.Type]bool)}
	init := pkg.Func("init")
	for _, member := range pkg.Members {
		if g, ok := member.(*ssa.Global); ok {
			s.add(engine.Deref(g.Type()), init, false)
		}
	}
	s.function(init)
	return s
}

// function adds the objects that fn makes. An object that cannot leave fn does not count.
func (s *instances) function(fn *ssa.Function) {
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Alloc:
				if x.Heap {
					s.add(engine.Deref(x.Type()), fn, s.prog.InLoop(x))
				}
			case *ssa.MakeSlice:
				if slice, ok := x.Type().Underlying().(*types.Slice); ok {
					s.add(slice.Elem(), fn, true)
				}
			case *ssa.MakeMap:
				if m, ok := x.Type().Underlying().(*types.Map); ok {
					s.add(m.Elem(), fn, true)
				}
			case *ssa.MakeInterface:
				if iface, ok := x.Type().Underlying().(*types.Interface); ok && iface.Empty() {
					s.reflected(x, fn)
				}
			case ssa.CallInstruction:
				// The body of a generic function does not tell which types it makes. The code of
				// sync/atomic makes no object.
				if callee := x.Common().StaticCallee(); callee != nil && !inPackage(callee, "sync/atomic") {
					for _, t := range callee.TypeArgs() {
						s.add(t, fn, true)
					}
				}
			}
		}
	}
}

// maxFill limits the steps from a value to the objects that other code can make for it.
const maxFill = 4

// reflected adds the objects that other code can make if it gets the value of box, as
// json.Unmarshal(data, &servers) does. The value itself is no new object, but reflect.New can
// also make one from its type.
func (s *instances) reflected(box *ssa.MakeInterface, fn *ssa.Function) {
	t := box.X.Type()
	elem := engine.Deref(t)
	for _, ref := range *box.Referrers() {
		if call, ok := ref.(ssa.CallInstruction); ok && inPackage(call.Common().StaticCallee(), "reflect") {
			s.add(elem, fn, true)
		}
	}
	s.fill(elem, fn, 0)
}

// fill adds the objects that code can make to give a value of type t its contents.
func (s *instances) fill(t types.Type, fn *ssa.Function, depth int) {
	if depth > maxFill || s.filled[t] {
		return
	}
	s.filled[t] = true
	var part types.Type
	switch x := t.Underlying().(type) {
	case *types.Struct:
		for field := range x.Fields() {
			if field.Exported() {
				s.fill(field.Type(), fn, depth+1)
			}
		}
		return
	case *types.Pointer:
		part = x.Elem()
	case *types.Slice:
		part = x.Elem()
	case *types.Array:
		part = x.Elem()
	case *types.Map:
		part = x.Elem()
	default:
		return
	}
	s.add(part, fn, true)
	s.fill(part, fn, depth+1)
}

// inPackage reports whether fn, which can be nil, is a function of the package path.
func inPackage(fn *ssa.Function, path string) bool {
	return fn != nil && fn.Object() != nil && fn.Object().Pkg() != nil && fn.Object().Pkg().Path() == path
}

// add adds an object of type t, and the objects that are a part of it.
func (s *instances) add(t types.Type, fn *ssa.Function, many bool) {
	switch x := t.Underlying().(type) {
	case *types.Array:
		s.add(x.Elem(), fn, true)
	case *types.Struct:
		if _, ok := types.Unalias(t).(*types.Named); ok {
			name := types.TypeString(t, nil)
			_, again := s.made[name]
			if again && s.made[name].Many {
				return // this is also true for its parts
			}
			s.made[name] = making{claim.FuncID(fn), many || again}
			many = many || again
		}
		for field := range x.Fields() {
			s.add(field.Type(), fn, many)
		}
	}
}

// oneObject reports whether the program makes only one object of a type during a run of
// the program. The packages must show all the code that makes such objects.
func (p *Program) oneObject(typ string) bool {
	m, ok := p.makes[typ]
	return ok && p.complete && p.pkgs[packageOf(typ)] && !m.Many && p.runsOnce(m.Func)
}

// runsOnce reports whether the program calls the function fn at most one time. It is
// false if the program uses fn as a value, or can call it through an interface.
func (p *Program) runsOnce(fn string) bool {
	if known, ok := p.once[fn]; ok {
		return known
	}
	p.once[fn] = false // a recursive call can repeat
	p.once[fn] = p.calledOnce(fn)
	return p.once[fn]
}

func (p *Program) calledOnce(fn string) bool {
	if p.privacy == nil {
		p.privacy = p.newPrivacy()
	}
	calls := p.privacy.calledBy[fn]
	known := len(calls) + p.initial[fn]
	switch {
	case isInit(fn):
		return true // no code can call it
	case p.passed[fn] || p.privacy.hidden[fn]:
		return false
	case p.commands[fn]:
		return known == 0 // the start of the program is the only call
	case known != 1:
		return false
	}
	return len(calls) == 0 || !calls[0].Again && !calls[0].Kept && p.runsOnce(calls[0].Caller)
}

// isInit reports whether fn is an init function of a package, and not a function literal in one.
func isInit(fn string) bool {
	name, _, _ := strings.Cut(fn[strings.LastIndexByte(fn, '.')+1:], "#")
	return name == "init" && !strings.HasPrefix(fn, "(") && !strings.Contains(fn, "$")
}

// sameInstance reports whether two arrivals at one path start with one object. Two
// requests for one handler do, although its object can have no name.
func (p *Program) sameInstance(a, b arrival) bool {
	root := p.syms.str(a.root)
	return sameValue(p.syms.str(a.of), p.syms.str(b.of)) || a.of == b.of && a.from.handler == b.from.handler || strings.HasPrefix(root, "var ") || p.oneObject(root)
}

// joinMakes adds the places of one package to those of the program.
func (p *Program) joinMakes(made map[string]making) {
	for name, m := range made {
		if _, again := p.makes[name]; again {
			m.Many = true
		}
		p.makes[name] = m
	}
}
