package reach

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/report"
)

// datum is a field or a package variable that some code of its package changes
// without a lock. That is correct if one goroutine at a time uses the object.
type datum struct {
	Name string `json:"n"`
	// Consequence is what two accesses at the same time can do.
	Consequence string `json:"q"`
	Uses        []use  `json:"u"`
	// SetIn holds the functions that give the field a value that is not nil, also if the
	// object is still private there. They do this on each path that continues.
	SetIn []string `json:"t,omitempty"`
}

// use is one read or write of a datum.
type use struct {
	Func   string        `json:"f"`
	Symbol string        `json:"s"` // the declared function, without the path of the package
	Object report.Object `json:"o"`
	Write  bool          `json:"w,omitempty"`
	// Free is true if the function holds no lock. A caller can hold one.
	Free bool `json:"r,omitempty"`
	// Guarded is true for a Free use that other runs of the same function
	// possibly cannot make at the same time; see guards.
	Guarded bool `json:"b,omitempty"`
	// Map is true for a change of the elements of a map.
	Map bool `json:"m,omitempty"`
	// Append is true for a call of append that does not assign its result to the
	// same slice. It writes behind the last element of the slice.
	Append bool `json:"a,omitempty"`
	// Again is true for a write in a loop.
	Again bool `json:"g,omitempty"`
	// Lazy is true for a write that occurs only if a variable has no value yet.
	Lazy bool `json:"z,omitempty"`
	// Filled is a field that is nil when the use runs, but the package makes no object
	// without a value in this field. The use does not run if this is true for all packages, and
	// one of them makes objects; see births.
	Filled string `json:"v,omitempty"`
	File   string `json:"file"`
	Line   int    `json:"l"`
	Column int    `json:"c"`

	// completes is the channel field that the function of a write closes; see
	// completedBy.
	completes string
	// unset holds the variables that are nil when a lazy write runs.
	unset []string
}

// rule returns the rule that reports the write u. A lazy write has its own rule,
// because code that sets the value before the first request makes it correct.
func (u use) rule() string {
	if u.Lazy {
		return report.RuleLazyInitRace
	}
	return report.RuleRequestRace
}

// Ignore removes the writes that an ignore directive covers.
func (s *Summary) Ignore(covered func(file string, line int, rule string) bool) {
	for i := range s.Data {
		for j := range s.Data[i].Uses {
			if u := &s.Data[i].Uses[j]; u.Write && u.Free && covered(u.File, u.Line, u.rule()) {
				u.Free = false
			}
		}
	}
}

// data collects the data that the package changes without a lock.
type data struct {
	pkg       *ssa.Package
	byName    map[string]*datum
	generated map[string]bool // file names
	// roomy holds the slices that get a value with spare capacity.
	roomy map[string]bool
	// extended holds the slice that each datum with Append extends.
	extended map[string]string
	// remade holds the channel fields that get a new channel in an object that other
	// code can already use.
	remade map[string]bool
	// completed holds the results of completedBy.
	completed map[*ssa.Function]map[ssa.Value]string
	births    *births
	setIn     map[string][]string // see datum.SetIn
}

func newData(pkg *ssa.Package, files []*ast.File) *data {
	d := &data{pkg: pkg, byName: make(map[string]*datum), generated: make(map[string]bool),
		roomy: make(map[string]bool), extended: make(map[string]string), remade: make(map[string]bool),
		completed: make(map[*ssa.Function]map[ssa.Value]string), births: newBirths(pkg), setIn: make(map[string][]string)}
	for _, f := range files {
		if ast.IsGenerated(f) {
			d.generated[pkg.Prog.Fset.Position(f.FileStart).Filename] = true
		}
	}
	// The function that sets the package variables is not in the source.
	if init := pkg.Func("init"); init != nil {
		for _, b := range init.Blocks {
			for _, instr := range b.Instrs {
				if store, ok := instr.(*ssa.Store); ok {
					d.noteCapacity(store)
				}
			}
		}
	}
	return d
}

// noteCapacity records a variable that gets a slice with spare capacity.
func (d *data) noteCapacity(store *ssa.Store) {
	if !engine.GivesSpareCapacity(store) {
		return
	}
	if name := variableName(store.Addr); name != "" {
		d.roomy[name] = true
	}
}

// result returns the data with a write that can be a defect.
func (d *data) result() []datum {
	var out []datum
	for _, name := range sorted(d.byName) {
		if slice, ok := d.extended[name]; ok && !d.roomy[slice] {
			continue
		}
		d.byName[name].Uses = slices.DeleteFunc(d.byName[name].Uses, func(u use) bool {
			return u.completes != "" && !d.remade[u.completes]
		})
		for i := range d.byName[name].Uses {
			u := &d.byName[name].Uses[i]
			if j := slices.IndexFunc(u.unset, d.births.canFill); j >= 0 {
				u.Filled = u.unset[j]
			}
		}
		if slices.ContainsFunc(d.byName[name].Uses, func(u use) bool { return u.Write && u.Free }) {
			d.byName[name].SetIn = d.setIn[name]
			out = append(out, *d.byName[name])
		}
	}
	return out
}

func (d *data) add(name, consequence string, fn *ssa.Function, pos token.Pos, u use) {
	at := d.pkg.Prog.Fset.Position(pos)
	if !pos.IsValid() || d.generated[at.Filename] {
		return
	}
	u.Func, u.Symbol = funcID(fn), engine.Frame(fn).RelString(d.pkg.Pkg)
	u.File, u.Line, u.Column = at.Filename, at.Line, at.Column
	if d.byName[name] == nil {
		d.byName[name] = &datum{Name: name, Consequence: consequence}
	}
	d.byName[name].Uses = append(d.byName[name].Uses, u)
}

// free reports whether the function itself holds no lock at a point, and not all
// its callers hold one. The calls tell which callers do; see call.
func free(point lockset.Point) bool {
	return len(point.Locks) == 0 && !point.Held.MayHold() && !point.LocalUnknown
}

// extend adds a call of append that extends a shared slice in place, as in
//
//	key := append(account.hash, password...)
//
// If the slice has spare capacity, the call writes to the memory of the slice,
// and the code does not change the slice itself.
func (d *data) extend(fi *lockset.FuncInfo, call *ssa.Call, locks guards) {
	b, ok := call.Call.Value.(*ssa.Builtin)
	if !ok || b.Name() != "append" || len(call.Call.Args) != 2 {
		return
	}
	// The expression s[:n:n] removes the spare capacity.
	if s, ok := call.Call.Args[0].(*ssa.Slice); ok && s.Max != nil {
		return
	}
	object, ok := objectOf(call.Call.Args[0], fi.Fn)
	slice := variableName(call.Call.Args[0])
	point, known := fi.PointAt(call)
	if !ok || slice == "" || !known || object.Path == "" && object.Global == "" || assignsBack(call, object, map[ssa.Value]bool{}) {
		return
	}
	u := use{Object: object, Write: true, Append: true}
	u.Free = free(point)
	u.Guarded = locks.protect(call)
	name := object.Global + "." + object.Path
	if object.Global == "" {
		name = engine.Frame(fi.Fn).Params[object.Param].Name() + "." + object.Path
	}
	name = strings.Trim(strings.ReplaceAll(name[strings.LastIndex(name, "/")+1:], "."+element, element), ".")
	name += " in " + funcID(fi.Fn)
	d.extended[name] = slice
	d.add(name, report.ConsequenceCorruption, fi.Fn, call.Pos(), u)
}

// variableName names the field or the package variable that holds v, or returns
// "".
func variableName(v ssa.Value) string {
	owner, last := variableParts(v)
	switch owner := owner.(type) {
	case *ssa.Global:
		return owner.RelString(nil)
	case types.Type:
		return types.TypeString(owner, nil) + "." + last
	}
	return ""
}

// isNamed reports whether variableName gives name for v. It builds the name of v only if the
// last part is the same.
func isNamed(v ssa.Value, name string) bool {
	owner, last := variableParts(v)
	if owner == nil {
		return name == ""
	}
	return strings.HasSuffix(name, last) && variableName(v) == name
}

// variableParts returns the two parts of the name of the variable that holds v: its owner, and
// the last part of the name. The owner is the package variable itself, or the type that has the
// field. It is nil if v has no name.
func variableParts(v ssa.Value) (owner any, last string) {
	if s, ok := v.(*ssa.Slice); ok {
		v = s.X
	}
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		v = load.X
	}
	switch x := v.(type) {
	case *ssa.Global:
		return x, x.Name()
	case *ssa.FieldAddr:
		if name, ok := fieldName(deref(x.X.Type()), x.Field); ok {
			return deref(x.X.Type()), name
		}
	case *ssa.Field:
		if name, ok := fieldName(x.X.Type(), x.Field); ok {
			return x.X.Type(), name
		}
	}
	return nil, ""
}

// assignsBack reports whether the code stores the slice v in object.
func assignsBack(v ssa.Value, object report.Object, seen map[ssa.Value]bool) bool {
	if seen[v] {
		return false
	}
	seen[v] = true
	for _, ref := range *v.Referrers() {
		switch x := ref.(type) {
		case *ssa.Store:
			if o, ok := objectOf(x.Addr, x.Parent()); ok && o == object {
				return true
			}
		case *ssa.MapUpdate:
			if o, ok := objectOf(x.Map, x.Parent()); ok && join(o.Path, element) == object.Path {
				return true
			}
		case *ssa.Call: // another append
			if _, ok := x.Call.Value.(*ssa.Builtin); ok && assignsBack(x, object, seen) {
				return true
			}
		case *ssa.Phi:
			if assignsBack(x, object, seen) {
				return true
			}
		}
	}
	return false
}

// function adds the data that one function uses. Package runtime has its own
// locks, and can stop all the other goroutines. Package internal/sync contains
// the locks of package sync. Thus they have no shared data here.
func (d *data) function(fi *lockset.FuncInfo) {
	if path := d.pkg.Pkg.Path(); path == "runtime" || path == "internal/sync" || strings.HasPrefix(path, "internal/runtime/") {
		return
	}
	locks := guardsOf(fi)
	for _, t := range fi.Touches {
		if t.Field.PkgPath == d.pkg.Pkg.Path() && givesValue(t) {
			name := d.pkg.Pkg.Name() + "." + t.Field.String()
			d.setIn[name] = append(d.setIn[name], funcID(fi.Fn))
		}
		// Two workers can change different elements of one slice. A method
		// call can be safe for concurrent use.
		if t.Field.PkgPath != d.pkg.Pkg.Path() || t.Atomic || t.Once || t.Private || t.MaybePrivate || t.Element || t.Pointee ||
			engine.IsSyncPrimitive(t.Var.Type()) || engine.IsSelfLocking(t.Var.Type()) {
			continue
		}
		object, ok := objectOf(t.Addr.X, fi.Fn)
		if !ok || isCopy(t.Addr.X) {
			continue
		}
		u := use{Object: object, Write: t.Kind == facts.AccessWrite}
		if u.Write {
			u.completes = d.completedBy(fi.Fn)[t.Addr.X]
		}
		if point, ok := fi.PointAt(t.At()); ok {
			u.Free = free(point)
		}
		u.Guarded = locks.protect(t.At())
		u.Map = u.Write && changesMap(t.At())
		u.Lazy = u.Write && ifNotSet(t.At())
		if u.Lazy {
			for _, v := range unsetVariables(t.At()) {
				u.unset = append(u.unset, variableName(v))
			}
		}
		u.Again = u.Write && repeats(t.At())
		d.add(d.pkg.Pkg.Name()+"."+t.Field.String(), report.RaceConsequence(t.Var.Type()), fi.Fn, t.Pos, u)
	}
	for _, b := range fi.Fn.Blocks {
		for _, instr := range b.Instrs {
			d.variable(fi, instr, locks)
			switch x := instr.(type) {
			case *ssa.Call:
				d.extend(fi, x, locks)
			case *ssa.Store:
				d.noteCapacity(x)
				d.noteRemade(x)
			}
		}
	}
}

// givesValue reports whether t is a store of a value that is not nil, and the function has no
// path that goes around the store and then does the same as the path with the store.
func givesValue(t *lockset.Touch) bool {
	store, ok := t.At().(*ssa.Store)
	if !ok || t.Kind != facts.AccessWrite || ifNotSet(store) {
		return false
	}
	switch value := store.Val.(type) {
	case *ssa.Const:
		if value.IsNil() {
			return false
		}
	case *ssa.Parameter:
		return false // possibly nil
	case *ssa.Call:
		if returnsNil(value.Call.StaticCallee()) {
			return false
		}
	}
	if _, fresh := t.Addr.X.(*ssa.Alloc); fresh {
		return false // births knows the values of new objects
	}
	after := reachable(store.Block().Succs, nil)
	for b := store.Block(); b.Idom() != nil; b = b.Idom() {
		for _, other := range b.Idom().Succs {
			if other != b && !other.Dominates(store.Block()) {
				for around := range reachable([]*ssa.BasicBlock{other}, store.Block()) {
					if after[around] {
						return false
					}
				}
			}
		}
	}
	return true
}

// returnsNil reports whether fn has a return statement with only the value nil.
func returnsNil(fn *ssa.Function) bool {
	return fn != nil && slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || len(ret.Results) != 1 {
			return false
		}
		value, ok := engine.ReturnedValue(ret, 0).(*ssa.Const)
		return ok && value.IsNil()
	})
}

// reachable returns the blocks from start, and those that can run after them on a path without
// the block except.
func reachable(start []*ssa.BasicBlock, except *ssa.BasicBlock) map[*ssa.BasicBlock]bool {
	seen := make(map[*ssa.BasicBlock]bool)
	for work := slices.Clone(start); len(work) > 0; {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		if !seen[b] && b != except {
			seen[b] = true
			work = append(work, b.Succs...)
		}
	}
	return seen
}

// noteRemade records a channel field that gets a new channel in an object that the
// function did not make. The store can also replace all the fields of the object.
func (d *data) noteRemade(store *ssa.Store) {
	if field, ok := store.Addr.(*ssa.FieldAddr); ok {
		if _, fresh := field.X.(*ssa.Alloc); !fresh && isChan(store.Val.Type()) {
			d.remade[variableName(field)] = true
		}
	}
	st, ok := store.Val.Type().Underlying().(*types.Struct)
	if _, fresh := store.Addr.(*ssa.Alloc); !ok || fresh {
		return
	}
	for field := range st.Fields() {
		if isChan(field.Type()) {
			d.remade[types.TypeString(store.Val.Type(), nil)+"."+field.Name()] = true
		}
	}
}

func isChan(t types.Type) bool {
	_, ok := t.Underlying().(*types.Chan)
	return ok
}

// completedBy returns the parameters, and the other objects, for which each call of fn
// closes a channel. It gives the field of the channel for each:
//
//	func (g *group) lead(f *flight) {
//		defer close(f.done)
//		f.val, f.err = g.load()
//	}
//
// A second close of the channel panics. Thus only one goroutine makes the call for one
// object. That is not correct if the object gets a new channel; see noteRemade.
func (d *data) completedBy(fn *ssa.Function) map[ssa.Value]string {
	if known, ok := d.completed[fn]; ok {
		return known
	}
	closed := make(map[ssa.Value]string)
	d.completed[fn] = closed // for a recursive call
	always := func(b *ssa.BasicBlock) bool {
		return !slices.ContainsFunc(fn.Blocks, func(end *ssa.BasicBlock) bool {
			_, returns := end.Instrs[len(end.Instrs)-1].(*ssa.Return)
			return returns && end != fn.Recover && !b.Dominates(end)
		})
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(ssa.CallInstruction)
			if _, async := instr.(*ssa.Go); !ok || async {
				continue
			}
			common := call.Common()
			if builtin, ok := common.Value.(*ssa.Builtin); ok && builtin.Name() == "close" {
				if load, ok := common.Args[0].(*ssa.UnOp); ok {
					if field, ok := load.X.(*ssa.FieldAddr); ok && always(b) {
						closed[field.X] = variableName(field)
					}
				}
			}
			callee := common.StaticCallee()
			if callee == nil || len(callee.Params) != len(common.Args) {
				continue
			}
			inner := d.completedBy(callee)
			for i, param := range callee.Params {
				if name := inner[param]; name != "" && always(b) {
					closed[common.Args[i]] = name
				}
			}
		}
	}
	return closed
}

// variable adds an access to a package variable.
func (d *data) variable(fi *lockset.FuncInfo, instr ssa.Instruction, locks guards) {
	global := func(v ssa.Value) *ssa.Global {
		if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
			v = load.X
		}
		g, _ := v.(*ssa.Global)
		return g
	}
	var g *ssa.Global
	u := use{}
	pos := instr.Pos()
	switch x := instr.(type) {
	case *ssa.Store:
		g, _ = x.Addr.(*ssa.Global)
		u.Write = true
	case *ssa.UnOp:
		g = global(x)
	case *ssa.MapUpdate:
		g = global(x.Map)
		u.Write, u.Map = true, true
	case *ssa.Call:
		if changesMap(x) {
			g = global(x.Call.Args[0])
			u.Write, u.Map = true, true
		}
	}
	if g == nil || g.Pkg != d.pkg || strings.HasPrefix(g.Name(), "init$") {
		return
	}
	t := deref(g.Type())
	if engine.IsSyncPrimitive(t) || engine.IsSelfLocking(t) {
		return
	}
	point, ok := fi.PointAt(instr)
	if !ok {
		return
	}
	u.Free = free(point)
	u.Guarded = locks.protect(instr)
	u.Lazy = u.Write && ifNotSet(instr)
	u.Again = u.Write && repeats(instr)
	u.Object = report.Object{Global: g.Pkg.Pkg.Path() + "." + g.Name()}
	d.add(g.Pkg.Pkg.Name()+"."+g.Name(), report.RaceConsequence(t), fi.Fn, pos, u)
}

// changesMap reports whether instr changes the elements of a map.
func changesMap(instr ssa.Instruction) bool {
	switch x := instr.(type) {
	case *ssa.MapUpdate:
		return true
	case *ssa.Call:
		b, ok := x.Call.Value.(*ssa.Builtin)
		return ok && (b.Name() == "delete" || b.Name() == "clear" && isMap(x.Call.Args[0].Type()))
	}
	return false
}

// Races returns the data that requests change without a lock. All the data that
// one function changes is one finding. The rules are the rules to report.
func (p *Program) Races(rules map[string]bool) []report.Finding {
	var out []report.Finding
	var names []string
	var extra [][]report.EvidenceStep
	byFunc := make(map[string]int) // the index in out
	for _, d := range p.data {
		f, ok := p.race(d, report.RuleRequestRace)
		if !ok {
			f, ok = p.raceWithGoroutine(d)
		}
		ok = ok && rules[f.Rule]
		if !ok && rules[report.RuleLazyInitRace] {
			f, ok = p.race(d, report.RuleLazyInitRace)
		}
		if !ok {
			continue
		}
		key := f.Rule + " " + f.File + " " + f.Symbol
		i, seen := byFunc[key]
		if !seen {
			byFunc[key] = len(out)
			out = append(out, f)
			names = append(names, d.Name)
			extra = append(extra, nil)
			continue
		}
		first, name := &out[i], d.Name
		if proven := f.Confidence == report.ConfidenceProven; proven != (first.Confidence == report.ConfidenceProven) && proven ||
			proven == (first.Confidence == report.ConfidenceProven) && f.Line < first.Line {
			*first, f = f, *first
			names[i], name = name, names[i]
		}
		first.Consequence = report.Worse(first.Consequence, f.Consequence)
		extra[i] = append(extra[i], report.EvidenceStep{File: f.File, Line: f.Line, Column: f.Column,
			Label: "the same function changes " + name, Kind: report.StepConflict})
	}
	for i := range out {
		if len(extra[i]) > 0 {
			out[i].Evidence = append(out[i].Evidence, extra[i]...)
		}
	}
	return out
}

// race returns a finding of the rule for the first write to d that two requests
// make at the same time. Such a write competes with itself.
func (p *Program) race(d packageDatum, rule string) (report.Finding, bool) {
	for _, w := range d.Uses {
		if !w.Write || !w.Free || w.Guarded || w.rule() != rule || w.Lazy && (p.early[w.Func] || p.setUp(d)) && !p.resets(d) {
			continue
		}
		objects := p.objects(w.access())
		for _, o := range sortedObjects(objects) {
			if o.locked || o.guarded || o.single || o.loop != (loop{}) {
				continue
			}
			request := p.path(objects[o])
			f := d.finding(w, trigger(request, request),
				fmt.Sprintf("requests share it: each request for the handler %s can do this at the same time", shortName(request.fn)))
			if hasElement(o.path) {
				f.Assume("The two requests use the same element of a map or a slice.")
			}
			if other, ok := p.otherUse(d, w, o); ok {
				f.Evidence = append(f.Evidence, other)
			}
			return f, true
		}
	}
	return report.Finding{}, false
}

// raceWithGoroutine returns a finding for a write to d that a goroutine makes
// again and again, while requests use d. Neither of the two holds a lock. The
// guards of the goroutine do not count: there is one such goroutine. A goroutine
// that a request starts runs while other requests run, and one write is sufficient.
func (p *Program) raceWithGoroutine(d packageDatum) (report.Finding, bool) {
	for _, w := range d.Uses {
		if !w.Write || !w.Free || w.Lazy || w.Append {
			continue
		}
		writes := p.objects(w.access())
		for _, o := range sortedObjects(writes) {
			if o.locked || !o.single && (o.loop == (loop{}) || !w.Again && !o.again) || hasElement(o.path) {
				continue
			}
			for _, u := range d.Uses {
				if !u.Free || u.Guarded || u.Symbol == w.Symbol {
					continue
				}
				request := object{root: o.root, path: o.path}
				from, ok := p.objects(u.access())[request]
				if !ok {
					continue
				}
				use, change := p.path(from), p.path(writes[o])
				change.started = o.single
				f := d.finding(w, trigger(use, change),
					fmt.Sprintf("requests use it at the same time: %s runs in %s, and the handler %s leads to %s", w.Symbol, change, shortName(use.fn), u.Symbol))
				f.Evidence[0].Label = "the goroutine changes it here, again and again"
				if o.single {
					f.Evidence[0].Label = "the goroutine changes it here"
				}
				f.Evidence = append(f.Evidence, report.EvidenceStep{File: u.File, Line: u.Line, Column: u.Column,
					Label: u.Symbol + " uses it without a lock", Kind: report.StepConflict})
				return f, true
			}
		}
	}
	return report.Finding{}, false
}

// setUp reports whether the setup code gives d its value. A lazy write in a request is
// then for a program that does not call the setup code. The setup code can register the handler
// before it sets d: usually, the server starts only after both.
func (p *Program) setUp(d packageDatum) bool {
	return slices.ContainsFunc(d.Uses, func(u use) bool { return u.Lazy && (p.setup[u.Func] || p.registers(u.Func)) }) ||
		slices.ContainsFunc(d.SetIn, func(fn string) bool {
			return p.setup[fn] || p.registers(fn) || strings.HasSuffix(fn, ".main") && !strings.HasSuffix(fn, ").main")
		})
}

// registers reports whether fn gives a handler to a server, and does not run in a request itself.
func (p *Program) registers(fn string) bool {
	if _, inRequest := p.requests[fn]; inRequest {
		return false
	}
	return p.registrars[fn]
}

// resets reports whether a request can assign d at any time. A lazy write can
// then occur more than one time.
func (p *Program) resets(d packageDatum) bool {
	return slices.ContainsFunc(d.Uses, func(u use) bool {
		_, inRequest := p.requests[u.Func]
		return u.Write && !u.Lazy && inRequest
	})
}

// otherUse returns a use of the object o in another function than that of w.
func (p *Program) otherUse(d packageDatum, w use, o object) (report.EvidenceStep, bool) {
	for _, u := range d.Uses {
		if u.Symbol == w.Symbol {
			continue
		}
		for x := range p.objects(u.access()) {
			if x.root == o.root && x.path == o.path {
				verb := "reads"
				if u.Write {
					verb = "writes"
				}
				return report.EvidenceStep{File: u.File, Line: u.Line, Column: u.Column,
					Label: fmt.Sprintf("%s also %s it", u.Symbol, verb), Kind: report.StepConflict}, true
			}
		}
	}
	return report.EvidenceStep{}, false
}

func (u use) access() report.Access { return report.Access{Func: u.Func, Object: u.Object} }

// finding returns the finding for the write w. The text why tells which other
// code runs at the same time.
func (d packageDatum) finding(w use, trigger, why string) report.Finding {
	rule := w.rule()
	severity := report.SeverityError
	if w.Lazy {
		severity = report.SeverityWarning
	}
	impact := report.RuleImpact(rule)
	impact.Consequence, impact.Exposure = d.Consequence, report.ExposureRequest
	impact.Trigger = trigger
	what := d.Name
	if w.Append {
		what = "the memory of the slice " + strings.Split(what, " in ")[0]
		impact.Assume("The slice has spare capacity.")
	}
	if w.Map {
		impact.Consequence, what = report.ConsequenceCrash, "the map "+d.Name
	}
	return report.Finding{
		Rule: rule, Severity: severity,
		Message: fmt.Sprintf("%s changes %s without a lock, but %s", w.Symbol, what, why),
		Title:   fmt.Sprintf("%s changes without a lock while requests use it", what),
		File:    w.File, Line: w.Line, Column: w.Column,
		Package: d.pkg, Symbol: w.Symbol,
		Impact: impact,
		Evidence: []report.EvidenceStep{{File: w.File, Line: w.Line, Column: w.Column,
			Label: "each request changes it here", Kind: report.StepConflict}},
	}
}
