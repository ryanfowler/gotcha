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

// valueName names the value v in the whole program. The name stands for one value for each
// call of the function that has v.
func valueName(v ssa.Value) string {
	v = engine.Origin(v)
	if fn := v.Parent(); fn != nil {
		if object, ok := objectOf(v, fn); ok && object.Global == "" {
			return fmt.Sprintf("%s#%d.%s", claim.FuncID(engine.Frame(fn)), object.Param, object.Path)
		}
		return claim.FuncID(fn) + "#" + v.Name()
	}
	return ""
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
	prog *engine.Program
	made map[string]making // by the name of the type
}

func newInstances(prog *engine.Program, pkg *ssa.Package) *instances {
	s := &instances{prog, make(map[string]making)}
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
			}
		}
	}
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
	return ok && p.complete && !m.Many && p.runsOnce(m.Func)
}

// runsOnce reports whether the program calls the function fn at most one time. It is
// false if the program uses fn as a value, or can call it through an interface.
func (p *Program) runsOnce(fn string) bool {
	if known, ok := p.once[fn]; ok {
		return known
	}
	p.once[fn] = false // a recursive call can repeat
	p.once[fn] = startsProgram(fn) || p.calledOnce(fn)
	return p.once[fn]
}

func (p *Program) calledOnce(fn string) bool {
	if p.privacy == nil {
		p.privacy = p.newPrivacy()
	}
	calls := p.privacy.calledBy[fn]
	if len(calls)+p.initial[fn] != 1 || p.passed[fn] || p.privacy.hidden[fn] {
		return false
	}
	return len(calls) == 0 || !calls[0].Again && !calls[0].Kept && p.runsOnce(calls[0].Caller)
}

// startsProgram reports whether fn is the function main or an init function.
func startsProgram(fn string) bool {
	name := fn[strings.LastIndexByte(fn, '.')+1:]
	name, _, _ = strings.Cut(name, "#")
	return (name == "main" || name == "init") && !strings.HasPrefix(fn, "(") && !strings.HasSuffix(fn, ")."+name)
}

// sameInstance reports whether two arrivals at one path start with one object. Two
// requests for one handler do, although its object can have no name.
func (p *Program) sameInstance(a, b arrival) bool {
	root := p.syms.str(a.root)
	return a.of == b.of && (a.of != 0 || a.from.handler == b.from.handler) || strings.HasPrefix(root, "var ") || p.oneObject(root)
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
