package reach

import (
	"fmt"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file answers one question: do two runs that start with objects of one type start
// with the same object? They do if one value of the code goes to both runs, or if the
// program makes only one object of the type.

// valueName names the value v, which a run gets if the code starts it at l, in the whole
// program. The name stands for one value for each call of the function that has v; see
// sameValue. It is "" if the code does not show when the run gets the value.
func valueName(v ssa.Value, l launch) string {
	v = engine.Origin(v)
	fn := v.Parent()
	if fn == nil {
		return ""
	}
	name := claim.FuncID(fn) + "#" + v.Name()
	var made *ssa.BasicBlock
	if object, ok := objectOf(v, fn); ok {
		if object.Global != "" {
			return "var " + join(object.Global, object.Path)
		}
		name = fmt.Sprintf("%s#%d.%s", claim.FuncID(engine.Frame(fn)), object.Param, object.Path)
	} else if instr, ok := v.(ssa.Instruction); ok {
		made = instr.Block()
	}
	if !l.runs {
		return ""
	}
	name += l.name(made)
	// The code of a function literal needs a call of each function around it.
	for literal := makerOf(l.at.Parent()); literal != nil; literal = makerOf(literal.Parent()) {
		name += launchOfLiteral(literal).name(made)
	}
	return name
}

// launch is the place in the code that starts a run.
type launch struct {
	at ssa.Instruction
	// runs is true if the run starts, or gets its requests, each time that the instruction at
	// runs. If it is false, the code does not show when this occurs: the function is in a
	// list, for example, or a function of the package can have a condition for it.
	runs bool
}

// launchOfUse returns the launch of a handler that instr uses. The handler gets its requests
// if instr gives it to a function of another package, such as http.HandleFunc. If the code
// uses the result of this function, the result can be a handler that is not registered yet,
// as that of http.StripPrefix. Then the use of the result counts.
func launchOfUse(instr ssa.Instruction) launch {
	for use := instr; ; {
		switch x := use.(type) {
		case ssa.CallInstruction:
			if !callsOtherPackage(x) {
				return launch{instr, false}
			}
			if x.Value() == nil || len(*x.Value().Referrers()) == 0 {
				return launch{x, true}
			}
		case *ssa.MakeInterface, *ssa.ChangeInterface, *ssa.ChangeType:
		default:
			return launch{instr, false}
		}
		uses := *use.(ssa.Value).Referrers()
		if len(uses) != 1 {
			return launch{instr, false}
		}
		use = uses[0]
	}
}

// callsOtherPackage reports whether site calls a function, or a method of an interface, that
// another package declares.
func callsOtherPackage(site ssa.CallInstruction) bool {
	own, path := packagePath(site.Parent()), packagePath(site.Common().StaticCallee())
	if method := site.Common().Method; method != nil && method.Pkg() != nil {
		path = method.Pkg().Path()
	}
	return path != "" && path != own
}

// launchOfLiteral returns the launch of a call of literal. The code must call it itself:
// another function can omit the call, as sync.Once.Do does.
func launchOfLiteral(literal *ssa.MakeClosure) launch {
	if uses := *literal.Referrers(); len(uses) == 1 {
		if call, ok := uses[0].(ssa.CallInstruction); ok && call.Common().Value == literal {
			return launch{call, true}
		}
	}
	return launch{literal, false}
}

// makerOf returns the instruction that makes the function literal fn. It is nil if fn is no
// literal, or captures no variables.
func makerOf(fn *ssa.Function) *ssa.MakeClosure {
	if fn.Parent() != nil && fn.Referrers() != nil {
		for _, ref := range *fn.Referrers() {
			if literal, ok := ref.(*ssa.MakeClosure); ok {
				return literal
			}
		}
	}
	return nil
}

// inPlace comes before each place in the name of a value, and notWith before the blocks
// that cannot run together with this place. allOthers stands for all the places that are not
// in the same function literal.
const (
	inPlace   = " at "
	notWith   = "!"
	allOthers = "*"
)

// name names the place, with the blocks of the function that cannot run together with it for
// one value: no path goes from one block to the other, unless it goes again to the block
// made, which makes another value. made can be nil.
func (l launch) name(made *ssa.BasicBlock) string {
	block, fn := l.at.Block(), l.at.Parent()
	if !l.runs {
		return fmt.Sprintf("%s%s:%d.%d%s%s", inPlace, fn.Name(), block.Index, slices.Index(block.Instrs, l.at), notWith, allOthers)
	}
	after, before := reachable(block.Succs, made), make(map[*ssa.BasicBlock]bool)
	if block != made {
		before = walk(block.Preds, made, func(b *ssa.BasicBlock) []*ssa.BasicBlock { return b.Preds })
		before[made] = true
	}
	name := fmt.Sprintf("%s%s:%d%s", inPlace, fn.Name(), block.Index, notWith)
	for _, other := range fn.Blocks {
		if other != block && (!after[other] && !before[other] || engine.MutuallyExclusive(l.at, other.Instrs[0])) {
			name += fmt.Sprintf("%d,", other.Index)
		}
	}
	return name
}

// sameValue reports whether two names of valueName stand for one value. The code must be
// able to give it to both runs during one call of the function: two branches of one if
// statement belong to two calls, which can have different values.
func sameValue(a, b string) bool {
	aPlaces, bPlaces := strings.Split(a, inPlace), strings.Split(b, inPlace)
	return a != "" && aPlaces[0] == bPlaces[0] && !excludes(aPlaces[1:], bPlaces[1:]) && !excludes(bPlaces[1:], aPlaces[1:])
}

// excludes reports whether one of the places cannot run together with the others.
func excludes(places, others []string) bool {
	for _, place := range places {
		at, not, _ := strings.Cut(place, notWith)
		if not == allOthers && !slices.Contains(others, place) {
			return true
		}
		fn, _, _ := strings.Cut(at, ":")
		for _, other := range others {
			otherAt, _, _ := strings.Cut(other, notWith)
			otherFn, block, _ := strings.Cut(otherAt, ":")
			if fn == otherFn && slices.Contains(strings.Split(not, ","), block) {
				return true
			}
		}
	}
	return false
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
	// reflects is true if the package makes objects of types that only a run shows.
	reflects bool
}

func newInstances(prog *engine.Program, pkg *ssa.Package) *instances {
	s := &instances{prog: prog, made: make(map[string]making), filled: make(map[types.Type]bool)}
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
				s.call(x.Common().StaticCallee(), fn)
			}
		}
	}
}

// call adds the objects that a call of callee in fn can make, although its code does not
// tell their types here. callee can be nil.
func (s *instances) call(callee, fn *ssa.Function) {
	if callee == nil {
		return
	}
	path := packagePath(callee)
	s.reflects = s.reflects || path == "reflect" && slices.Contains(makers, callee.Name())
	if path == "sync/atomic" {
		return // makes no object
	}
	for _, t := range callee.TypeArgs() {
		s.add(t, fn, true)
		if !slices.Contains(plain, path) {
			s.fill(t, fn, 0)
		}
	}
}

// plain holds the packages with generic functions that use no reflection for their types.
var plain = []string{"cmp", "iter", "maps", "slices", "sync"}

// makers are the functions and methods of reflect that make objects.
var makers = []string{"New", "MakeSlice", "MakeMap", "MakeMapWithSize", "Append", "AppendSlice", "Grow", "Zero"}

// maxFill limits the steps from a value to the objects that other code can make for it.
const maxFill = 4

// reflected adds the objects that other code can make if it gets the value of box, as
// json.Unmarshal(data, &servers) does. The value itself is no new object. But a package that
// is not in the standard library can also copy it, and reflect can make one from its type.
// The packages of the program have the field reflects for this.
func (s *instances) reflected(box *ssa.MakeInterface, fn *ssa.Function) {
	elem := engine.Deref(box.X.Type())
	for _, callee := range receivers(box) {
		if path := packagePath(callee); path == "reflect" || path != packagePath(fn) && !engine.IsStdlibPkg(path) {
			s.add(elem, fn, true)
		}
	}
	s.fill(elem, fn, 0)
}

// receivers returns the functions that get the value v as an argument, also as one of
// a variable number of arguments.
func receivers(v ssa.Value) []*ssa.Function {
	var out []*ssa.Function
	for _, ref := range *v.Referrers() {
		switch x := ref.(type) {
		case ssa.CallInstruction:
			if callee := x.Common().StaticCallee(); callee != nil {
				out = append(out, callee)
			}
		case *ssa.Store:
			if element, ok := x.Addr.(*ssa.IndexAddr); ok {
				for _, use := range *element.X.Referrers() {
					if list, ok := use.(*ssa.Slice); ok {
						out = append(out, receivers(list)...)
					}
				}
			}
		}
	}
	return out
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

// packagePath returns the path of the package that declares fn, or "". fn can be nil.
func packagePath(fn *ssa.Function) string {
	if fn == nil {
		return ""
	}
	if object := engine.Frame(fn).Object(); object != nil && object.Pkg() != nil {
		return object.Pkg().Path()
	}
	return ""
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
	return ok && p.whole && !p.reflects && p.pkgs[packageOf(typ)] && !m.Many && p.runsOnce(m.Func)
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
	return len(calls) == 0 || !calls[0].Again && !calls[0].Often && !calls[0].Kept && p.runsOnce(calls[0].Caller)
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
