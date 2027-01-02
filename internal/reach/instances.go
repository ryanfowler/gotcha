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

// names makes the names of values. It keeps the parts that several names have.
type names struct {
	places     map[namedPlace]string
	exclusions map[*ssa.Function]*engine.Exclusions
}

func newNames() names {
	return names{places: make(map[namedPlace]string), exclusions: make(map[*ssa.Function]*engine.Exclusions)}
}

// value names the value v, which a run gets if the code starts it at l, in the whole
// program. The name stands for one value for each call of the function that has v; see
// sameValue. It is "" if the code does not show when the run gets the value.
func (n names) value(v ssa.Value, l launch) string {
	v = engine.Origin(v)
	fn := v.Parent()
	if fn == nil {
		return ""
	}
	name := claim.FuncID(fn) + "#" + v.Name()
	var made *ssa.BasicBlock
	if object, ok := claim.ObjectOf(v, fn); ok {
		if object.Global != "" {
			return "var " + claim.Join(object.Global, object.Path)
		}
		name = fmt.Sprintf("%s#%d.%s", claim.FuncID(engine.Frame(fn)), object.Param, object.Path)
	} else if instr, ok := v.(ssa.Instruction); ok {
		made = instr.Block()
	}
	if !l.runs {
		return ""
	}
	name += n.place(l, made)
	// The code of a function literal needs a call of each function around it.
	for literal := makerOf(l.at.Parent()); literal != nil; literal = makerOf(literal.Parent()) {
		name += n.place(launchOfLiteral(literal), made)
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

// namedPlace is a block of the code that starts a run, with the block made of names.place.
type namedPlace struct{ block, made *ssa.BasicBlock }

// place names the place l, with the blocks of the function that cannot run together with it for
// one value: no path goes from one block to the other, unless it goes again to the block
// made, which makes another value. made can be nil.
func (n names) place(l launch, made *ssa.BasicBlock) string {
	block, fn := l.at.Block(), l.at.Parent()
	if !l.runs {
		return fmt.Sprintf("%s%s:%d.%d%s%s", inPlace, fn.Name(), block.Index, slices.Index(block.Instrs, l.at), notWith, allOthers)
	}
	if name, ok := n.places[namedPlace{block, made}]; ok {
		return name
	}
	after, before := reachable(block.Succs, made), make(map[*ssa.BasicBlock]bool)
	if block != made {
		before = walk(block.Preds, made, func(b *ssa.BasicBlock) []*ssa.BasicBlock { return b.Preds })
		before[made] = true
	}
	exclusions := n.exclusions[fn]
	if exclusions == nil {
		exclusions = engine.NewExclusions(fn)
		n.exclusions[fn] = exclusions
	}
	excluded := exclusions.Of(block)
	var name strings.Builder
	fmt.Fprintf(&name, "%s%s:%d%s", inPlace, fn.Name(), block.Index, notWith)
	for _, other := range fn.Blocks {
		if other != block && (!after[other] && !before[other] || excluded.Has(other)) {
			fmt.Fprintf(&name, "%d,", other.Index)
		}
	}
	n.places[namedPlace{block, made}] = name.String()
	return name.String()
}

// sameValue reports whether two names of names.value stand for one value. The code must be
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

// making is a function that makes objects of a type.
type making struct {
	Func string `json:"f,omitempty"` // "" stands for all the functions after the first maxMakings
	// Many is true if Func makes more than one object each time that it runs.
	Many bool `json:"m,omitempty"`
}

// instances finds where a package makes objects of the struct types.
type instances struct {
	prog   *engine.Program
	made   map[string][]making // by the name of the type
	filled map[string]bool     // the names of the arguments of fill
	// exposed holds, for the name of a type, the interfaces to which the package converts its values; see Summary.Exposed.
	exposed map[string][]string
	// reflects is true if the package makes objects of types that only a run shows.
	reflects bool
	// fields holds the types of the fields of the struct types; see Summary.Fields.
	fields map[string]map[string]string
}

func newInstances(prog *engine.Program, pkg *ssa.Package) *instances {
	s := &instances{prog: prog, made: make(map[string][]making), filled: make(map[string]bool), exposed: make(map[string][]string), fields: make(map[string]map[string]string)}
	init := pkg.Func("init")
	for _, member := range pkg.Members {
		if t, ok := member.(*ssa.Type); ok {
			s.addFields(t.Type())
		}
		if g, ok := member.(*ssa.Global); ok {
			s.add(engine.Deref(g.Type()), claim.FuncID(init), false)
			if in := content(engine.Deref(g.Type())); in != "" {
				s.fields["var "+pkg.Pkg.Path()+"."+g.Name()] = map[string]string{"": in}
			}
		}
	}
	s.function(init)
	return s
}

// behind comes before the name of an interface in Summary.Fields.
const behind = "behind "

// addFields records the fields of a struct type; see content.
func (s *instances) addFields(t types.Type) {
	x, ok := t.Underlying().(*types.Struct)
	if !ok {
		return
	}
	fields := make(map[string]string)
	for field := range x.Fields() {
		if in := content(field.Type()); in != "" {
			fields[field.Name()] = in
		}
	}
	if len(fields) > 0 {
		s.fields[engine.TypeText(t)] = fields
	}
}

// content tells what is in a field or a variable of type t: a named struct type or interface, or a pointer to one, of a package that is not
// in the standard library. For another type, it returns "".
func content(t types.Type) string {
	pointer := ""
	if p, ok := t.Underlying().(*types.Pointer); ok {
		t, pointer = p.Elem(), "*"
	}
	named, ok := types.Unalias(t).(*types.Named)
	if !ok || named.Obj().Pkg() == nil || engine.IsStdlibPkg(named.Obj().Pkg().Path()) {
		return ""
	}
	switch named.Underlying().(type) {
	case *types.Struct:
		return pointer + engine.TypeText(named)
	case *types.Interface:
		return behind + engine.TypeText(named)
	}
	return ""
}

// function adds the objects that fn makes. An object that cannot leave fn does not count.
func (s *instances) function(fn *ssa.Function) {
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Alloc:
				if x.Heap {
					s.add(engine.Deref(x.Type()), claim.FuncID(fn), s.prog.InLoop(x))
				}
			case *ssa.MakeSlice:
				if slice, ok := x.Type().Underlying().(*types.Slice); ok {
					s.add(slice.Elem(), claim.FuncID(fn), true)
				}
			case *ssa.MakeMap:
				if m, ok := x.Type().Underlying().(*types.Map); ok {
					s.add(m.Elem(), claim.FuncID(fn), true)
				}
			case *ssa.MakeInterface:
				if iface, ok := x.Type().Underlying().(*types.Interface); ok && iface.Empty() {
					s.reflected(x, fn)
				}
				s.expose(x, x.X.Type())
			case *ssa.ChangeInterface:
				s.expose(x, x.X.Type())
			case *ssa.TypeAssert:
				from, ok := x.X.Type().Underlying().(*types.Interface)
				if ok && !from.Empty() && types.IsInterface(x.AssertedType) {
					s.exposeAll(x.X.Type(), engine.TypeText(x.AssertedType))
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
		s.add(t, claim.FuncID(fn), true)
		if !slices.Contains(plain, path) {
			s.fill(t, fn)
			s.exposeAll(t, "any") // the function can use reflect.TypeFor
		}
	}
}

// plain holds the packages with generic functions that use no reflection for their types.
var plain = []string{"cmp", "iter", "maps", "slices", "sync"}

// makers are the functions and methods of reflect that make objects.
var makers = []string{"New", "MakeSlice", "MakeMap", "MakeMapWithSize", "Append", "AppendSlice", "Grow", "Zero"}

// expose records that code can get the type of a value from an interface: the code converts a value of type from to iface.
func (s *instances) expose(iface ssa.Value, from types.Type) {
	if !onlyRead(iface) {
		s.exposeAll(from, engine.TypeText(iface.Type()))
	}
}

// inPrivate comes before the name of an interface in Summary.Exposed if a field that is not exported has the value. Reflection can find the
// type of such a value, but cannot call its methods.
const inPrivate = "private "

// exposeAll records that the interface with the name to leads to the type t, and to all the types that code can find in t with
// reflection. This includes the types of fields that are not exported, and those of the parameters and the results of a function.
func (s *instances) exposeAll(t types.Type, to string) {
	switch x := types.Unalias(t).(type) {
	case *types.Pointer:
		s.exposeAll(x.Elem(), to)
	case *types.Slice:
		s.exposeAll(x.Elem(), to)
	case *types.Array:
		s.exposeAll(x.Elem(), to)
	case *types.Chan:
		s.exposeAll(x.Elem(), to)
	case *types.Map:
		s.exposeAll(x.Key(), to)
		s.exposeAll(x.Elem(), to)
	case *types.Struct:
		for field := range x.Fields() {
			if field.Exported() || field.Embedded() {
				s.exposeAll(field.Type(), to)
			} else {
				s.exposeAll(field.Type(), inPrivate+strings.TrimPrefix(to, inPrivate))
			}
		}
	case *types.Signature:
		for _, tuple := range []*types.Tuple{x.Params(), x.Results()} {
			for v := range tuple.Variables() {
				s.exposeAll(v.Type(), to)
			}
		}
	case *types.Named:
		for arg := range x.TypeArgs().Types() {
			s.exposeAll(arg, to)
		}
		if !types.IsInterface(x) && engine.IsStdlibPkg(x.Obj().Pkg().Path()) {
			return
		}
		name := engine.TypeText(x)
		if !slices.Contains(s.exposed[name], to) {
			s.exposed[name] = append(s.exposed[name], to)
			s.exposeAll(x.Underlying(), to)
		}
	case *types.Interface:
		if name := engine.TypeText(x); name != to && !slices.Contains(s.exposed[name], to) {
			s.exposed[name] = append(s.exposed[name], to)
		}
	}
}

// readers holds the packages whose functions do not keep their arguments of type any, and do not give them to other functions.
// The function fmt.Errorf is an exception: the error that it makes keeps an argument.
// An error of encoding/json or encoding/xml can have the type of an argument. The analysis does not follow this type: programs only
// put it into messages.
var readers = []string{"encoding/json", "encoding/xml", "fmt", "log"}

// onlyRead reports whether the code uses v only as an argument of functions of the readers, also as one of a variable number of
// arguments.
func onlyRead(v ssa.Value) bool {
	return !slices.ContainsFunc(*v.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.DebugRef:
			return false
		case ssa.CallInstruction:
			callee := x.Common().StaticCallee()
			return !slices.Contains(readers, packagePath(callee)) || callee.Name() == "Errorf"
		case *ssa.Store:
			element, ok := x.Addr.(*ssa.IndexAddr)
			if !ok {
				return true
			}
			list, ok := element.X.(*ssa.Alloc)
			return !ok || slices.ContainsFunc(*list.Referrers(), func(use ssa.Instruction) bool {
				if _, ok := use.(*ssa.IndexAddr); ok {
					return false
				}
				arguments, ok := use.(*ssa.Slice)
				return !ok || !onlyRead(arguments)
			})
		}
		return true
	})
}

// reflected adds the objects that other code can make if it gets the value of box, as
// json.Unmarshal(data, &servers) does. The value itself is no new object. But a package that
// is not in the standard library can also copy it, and reflect can make one from its type.
// The packages of the program have the fields exposed and reflects for this.
func (s *instances) reflected(box *ssa.MakeInterface, fn *ssa.Function) {
	elem := engine.Deref(box.X.Type())
	for _, callee := range receivers(box) {
		if path := packagePath(callee); path == "reflect" || path != packagePath(fn) && !engine.IsStdlibPkg(path) {
			s.add(elem, claim.FuncID(fn), true)
		}
	}
	s.fill(elem, fn)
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
func (s *instances) fill(t types.Type, fn *ssa.Function) {
	name := engine.TypeText(t)
	if s.filled[name] {
		return
	}
	s.filled[name] = true
	var part types.Type
	switch x := t.Underlying().(type) {
	case *types.Struct:
		for field := range x.Fields() {
			if field.Exported() || field.Embedded() {
				s.fill(field.Type(), fn)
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
	s.add(part, claim.FuncID(fn), true)
	s.fill(part, fn)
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

// maxMakings limits the number of functions for one type.
const maxMakings = 8

// make records that fn makes objects of the type with the name. It returns the function and the property Many for the parts of the objects, and
// whether the parts are known.
func (s *instances) make(name, fn string, many bool) (in string, isMany, isKnown bool) {
	places := s.made[name]
	i := slices.IndexFunc(places, func(m making) bool { return m.Func == fn || m.Func == "" })
	switch {
	case i >= 0:
		isKnown = places[i].Many
		places[i].Many = true
		return fn, true, isKnown
	case len(places) == maxMakings:
		fn, many = "", true
	}
	s.made[name] = append(places, making{fn, many})
	return fn, many, false
}

// add adds an object of type t, and the objects that are a part of it.
func (s *instances) add(t types.Type, fn string, many bool) {
	switch x := t.Underlying().(type) {
	case *types.Array:
		s.add(x.Elem(), fn, true)
	case *types.Struct:
		if _, ok := types.Unalias(t).(*types.Named); ok {
			name := engine.TypeText(t)
			many = many || isController(t)
			var again bool // this is also true for its parts
			if fn, many, again = s.make(name, fn, many); again {
				return
			}
		}
		for field := range x.Fields() {
			s.add(field.Type(), fn, many)
		}
	}
}

// oneObject reports whether the program makes only one object of a type during a run of
// the program. The packages must show all the code that makes such objects.
func (p *Program) oneObject(typ string) bool {
	if !p.whole || !p.pkgs[packageOf(typ)] {
		return false
	}
	one, ok := p.single[typ]
	if !ok {
		places := here(p, p.makes[typ], func(m making) string { return m.Func })
		one = len(places) == 1 && !places[0].Many && !p.copies(typ) && p.runsOnce(places[0].Func)
		p.single[typ] = one
	}
	return one
}

// copies reports whether the program can possibly make objects of a type with package reflect. The code for this needs a value of
// the type in an empty interface. The value can come there through other interfaces.
func (p *Program) copies(typ string) bool {
	return p.reflects && p.exposedTo(typ, true, func(iface string) bool { return iface == "any" || iface == "interface{}" })
}

// exposedTo reports whether a value of the type typ can come to an interface for which wanted is true, also through other interfaces.
// The values of fields that are not exported count only if private is true.
func (p *Program) exposedTo(typ string, private bool, wanted func(iface string) bool) bool {
	seen, work := map[string]bool{typ: true}, []string{typ}
	for i := 0; i < len(work); i++ {
		if wanted(work[i]) {
			return true
		}
		for _, iface := range p.exposed[work[i]] {
			iface, inField := strings.CutPrefix(iface, inPrivate)
			if !seen[iface] && (private || !inField) {
				seen[iface] = true
				work = append(work, iface)
			}
		}
	}
	return false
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
	calls := p.callsOf(fn)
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

// callsOf returns the calls of fn that count for runsOnce.
func (p *Program) callsOf(fn string) []call {
	if p.privacy == nil {
		p.privacy = p.newPrivacy()
	}
	return here(p, p.privacy.calledBy[fn], func(c call) string { return c.Caller })
}

// here returns the places in the functions that a command of the program can run. The others are for tests, or for other programs. If a command
// runs none of them, all of them count.
func here[T any](p *Program, places []T, in func(T) string) []T {
	var out []T
	for _, place := range places {
		if in(place) == "" || p.runsHere(in(place)) {
			out = append(out, place)
		}
	}
	if len(out) == 0 {
		return places
	}
	return out
}

// isInit reports whether fn is an init function of a package, and not a function literal in one.
func isInit(fn string) bool {
	name, _, _ := strings.Cut(fn[strings.LastIndexByte(fn, '.')+1:], "#")
	return name == "init" && !strings.HasPrefix(fn, "(") && !strings.Contains(fn, "$")
}

// sameInstance reports whether the objects of two arrivals at one path are one object, if the paths start at root. They are if
// the runs start with one object: two requests for one handler do, although its object can have no name.
func (p *Program) sameInstance(a, b arrival, root string) bool {
	return p.oneInstance(root) ||
		sameValue(p.syms.str(a.of), p.syms.str(b.of)) || a.of == b.of && a.from.handler == b.from.handler
}

// oneInstance reports whether all runs that start with an object at root have the same one.
func (p *Program) oneInstance(root string) bool {
	return strings.HasPrefix(root, "var ") || p.oneObject(root)
}

// nearest returns the shortest name of the object at a path from root. The root, which can be a package variable, and each step of the path
// can come to a type of which the program makes only one object. All the paths to this object then have the same name.
func (p *Program) nearest(root, path string) (string, string) {
	typ, rest := root, path
	if in := p.fields[root][""]; in != "" {
		if typ, _ = p.leadsTo(in); p.oneObject(typ) {
			root = typ
		}
	}
	for rest != "" {
		step, more, _ := strings.Cut(rest, ".")
		next := p.fields[typ][step]
		if next == "" {
			break
		}
		name, pointer := p.leadsTo(next)
		typ, rest = name, more
		if pointer && p.oneObject(typ) {
			root, path = typ, rest
		}
	}
	return root, path
}

// leadsTo returns the struct type to which the content of a field or a variable leads; see content. It is "" if this is not known. pointer
// is false if the object is a part of the field.
func (p *Program) leadsTo(content string) (typ string, pointer bool) {
	if iface, ok := strings.CutPrefix(content, behind); ok {
		return p.soleBehind(iface), true
	}
	return strings.CutPrefix(content, "*")
}

// soleBehind returns the type T if only pointers to T can be behind an interface, or "".
func (p *Program) soleBehind(iface string) string {
	if len(p.ifaces[iface]) == 0 || p.open(iface, 0) {
		return ""
	}
	types := p.behindInterface(iface)
	if len(types) != 1 {
		return ""
	}
	for _, name := range p.ifaces[iface] {
		m := types[0][name]
		if receiver, ok := strings.CutPrefix(m.Func, "(*"); ok && m.Path == "" { // T itself has the method
			typ, _, _ := strings.Cut(receiver, ")")
			return typ
		}
	}
	return ""
}

// joinMakes adds the places of one package to those of the program.
func (p *Program) joinMakes(made map[string][]making) {
	for name, m := range made {
		p.makes[name] = append(p.makes[name], m...)
	}
}
