package reach

import (
	"go/ast"
	"go/token"
	"go/types"
	"path"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/outcome"
	"github.com/ryanfowler/gotcha/internal/report"
)

// data collects the data that the package changes without a lock.
type data struct {
	prog     *engine.Program
	outcomes *outcome.Results
	pkg      *ssa.Package
	sizes    types.Sizes
	byName   map[string]*datum
	instrs   []ssa.Instruction // see use.at
	setters  *setters
	// roomy holds the slices that get a value with spare capacity.
	roomy map[string]bool
	// extended holds the slice that each datum with Append extends.
	extended map[string]string
	// remade holds the channel fields that get a new channel in an object that other
	// code can already use.
	remade map[string]bool
	// completed holds the results of completedBy.
	completed map[*ssa.Function]map[ssa.Value][]string
	births    *births
	setIn     map[string][]string               // see datum.SetIn
	born      map[string]bool                   // see datum.Born
	exported  map[string]bool                   // keys visible outside the declaring package
	filledBy  map[string]map[*ssa.Function]bool // the functions that possibly give each map entries; nil before the first use
	around    map[*ssa.BasicBlock]bool          // the results of hasPathAround
}

func newData(prog *engine.Program, outcomes *outcome.Results, sizes types.Sizes, setters *setters) *data {
	pkg := prog.SSA.Pkg
	d := &data{prog: prog, outcomes: outcomes, pkg: pkg, sizes: sizes, byName: make(map[string]*datum), setters: setters,
		roomy: make(map[string]bool), extended: make(map[string]string), remade: make(map[string]bool),
		completed: make(map[*ssa.Function]map[ssa.Value][]string), births: newBirths(pkg), setIn: make(map[string][]string), born: make(map[string]bool),
		exported: make(map[string]bool), around: make(map[*ssa.BasicBlock]bool)}
	// The function that sets the package variables is not in the source.
	if init := pkg.Func("init"); init != nil {
		for _, b := range init.Blocks {
			for _, instr := range b.Instrs {
				if store, ok := instr.(*ssa.Store); ok {
					d.noteCapacity(store)
					if !engine.IsNilConst(store.Val) {
						d.noteInitial(store.Addr)
					}
				}
				engine.TakenAddresses(instr, d.noteInitial)
			}
		}
	}
	return d
}

// noteInitial records a package variable or a field, by its address, that possibly has a value before a request uses it.
func (d *data) noteInitial(addr ssa.Value) {
	switch x := addr.(type) {
	case *ssa.Global:
		if x.Pkg != nil {
			key, name, consequence := describe(x)
			d.noteBorn(key, name, consequence, ast.IsExported(x.Name()))
		}
	case *ssa.FieldAddr:
		field, ok := engine.ResolveFieldKey(x)
		if v, _ := engine.FieldVar(x); ok && v != nil && v.Pkg() != nil {
			d.noteBorn(field.PkgPath+"."+field.String(), v.Pkg().Name()+"."+field.String(), report.RaceConsequence(v.Type()), v.Exported())
		}
	}
}

func (d *data) noteBorn(key, name, consequence string, exported bool) {
	d.born[key] = true
	if exported && d.byName[key] == nil {
		d.exported[key] = true
		d.byName[key] = &datum{Key: key, Name: name, Consequence: consequence}
	}
}

// describe returns the key, the name, and the consequence of a race for the datum of a package variable.
func describe(g *ssa.Global) (key, name, consequence string) {
	return "var:" + g.Pkg.Pkg.Path() + "." + g.Name(), g.Pkg.Pkg.Name() + "." + g.Name(), report.RaceConsequence(engine.Deref(g.Type()))
}

// noteCapacity records a variable that gets a slice with spare capacity.
func (d *data) noteCapacity(store *ssa.Store) {
	if !engine.GivesSpareCapacity(store, d.sizes) {
		return
	}
	if name := variableName(store.Addr); name != "" {
		d.roomy[name] = true
	}
}

// result returns the data with a write that can be a defect, plus compact
// read/setup summaries for exported fields/variables so whole-program analysis
// can pair a write in one package with reads or setup in another.
func (d *data) result() []datum {
	var out []datum
	for _, key := range sorted(d.byName) {
		if slice, ok := d.extended[key]; ok && !d.roomy[slice] {
			continue
		}
		dat := d.byName[key]
		dat.Uses = slices.DeleteFunc(dat.Uses, func(u use) bool {
			return slices.ContainsFunc(u.completes, func(channel string) bool { return !d.remade[channel] })
		})
		for i := range dat.Uses {
			u := &dat.Uses[i]
			if j := slices.IndexFunc(u.unset, d.births.canFill); j >= 0 {
				u.Filled = u.unset[j]
			}
		}
		hasWrite := slices.ContainsFunc(dat.Uses, func(u use) bool { return u.Write && !u.Locked })
		if hasWrite {
			dat.SetIn, dat.Born = d.setIn[key], d.born[key]
			out = append(out, *dat)
			continue
		}
		if !d.exported[key] {
			continue
		}
		// Keep at most one free read per function for exported read-only datums
		// so cross-package goroutine writes can pair with them without bloating
		// summaries.
		seenFn := make(map[string]bool)
		var reads []use
		for _, u := range dat.Uses {
			if !u.Write && u.free() && !seenFn[u.Func] {
				seenFn[u.Func] = true
				reads = append(reads, u)
			}
		}
		if len(reads) > 0 || len(d.setIn[key]) > 0 || d.born[key] {
			copyDat := *dat
			copyDat.Uses = reads
			copyDat.SetIn, copyDat.Born = d.setIn[key], d.born[key]
			out = append(out, copyDat)
		}
	}
	return out
}

// add records the use u, which the instruction instr of fn makes.
func (d *data) add(key, name, consequence string, fn *ssa.Function, pos token.Pos, instr ssa.Instruction, u use) {
	if !pos.IsValid() {
		return
	}
	at := d.prog.Position(pos)
	// A line directive to a file that is not Go code, such as the grammar of goyacc, tells
	// that a person wrote this part of a generated file.
	if d.prog.GeneratedFiles[d.prog.FileOf(pos)] && strings.HasSuffix(at.Filename, ".go") {
		return
	}
	u.at = len(d.instrs)
	d.instrs = append(d.instrs, instr)
	u.Func, u.Symbol = claim.FuncID(fn), engine.Frame(fn).RelString(d.pkg.Pkg)
	u.File, u.Line, u.Column = at.Filename, at.Line, at.Column
	if d.byName[key] == nil {
		d.byName[key] = &datum{Key: key, Name: name, Consequence: consequence}
	}
	d.byName[key].Uses = append(d.byName[key].Uses, u)
}

// doubtOf returns the doubt about the runs that make the use u. found is false if no run does.
func (d *data) doubtOf(u use) (doubt string, found bool) {
	instr := d.instrs[u.at]
	if doubt, found = d.outcomes.ShortDoubtAt(instr); !found || doubt == "" || !u.Write {
		return doubt, found
	}
	// The doubt can also be about a condition before the ones that exclude the use.
	var open *outcome.Open
	if open, _, found = d.outcomes.WayInto(nil, instr, nil, d.firstWrite(instr)); open == nil {
		return "", found
	}
	return doubt, true
}

// firstWrite returns a function that reports whether a condition has the given result when instr changes a variable for the first time. The
// variable then has its zero value, or a map that the program just made. If the variable can have a value earlier, race tells this.
func (d *data) firstWrite(instr ssa.Instruction) func(branch *ssa.If, holds bool) bool {
	var name string
	switch x := instr.(type) {
	case *ssa.Store:
		name = variableName(x.Addr)
	case *ssa.MapUpdate:
		name = variableName(x.Map)
	}
	return func(branch *ssa.If, holds bool) bool {
		if name == "" {
			return false
		}
		if key, has, ok := entryTest(branch.Cond, name); ok {
			return has != holds && d.canBeNew(key, name, instr.Parent())
		}
		if _, ok := instr.(*ssa.MapUpdate); ok && !d.onlyFills(name, instr.Parent()) {
			return false
		}
		result, known := ofZero(branch.Cond, name)
		return known && result == holds
	}
}

// entryTest returns the key for which cond examines if the map with the name has an entry. has is the result of cond for a map with
// the entry.
func entryTest(cond ssa.Value, name string) (key ssa.Value, has, ok bool) {
	cond, has = engine.PeelNot(cond, true)
	if compared, isBinOp := cond.(*ssa.BinOp); isBinOp && engine.IsNilConst(compared.Y) && (compared.Op == token.EQL || compared.Op == token.NEQ) {
		// A key without an entry gives nil.
		has = has == (compared.Op == token.NEQ)
		cond = compared.X
	} else if found, isExtract := cond.(*ssa.Extract); isExtract && found.Index == 1 {
		cond = found.Tuple
	}
	lookup, ok := cond.(*ssa.Lookup)
	if !ok || variableName(lookup.X) != name {
		return nil, false, false
	}
	return lookup.Index, has, true
}

// canBeNew reports whether the map with the name possibly has no entry for the key when fn runs: only fn gives the map entries, and the
// key is no constant.
func (d *data) canBeNew(key ssa.Value, name string, fn *ssa.Function) bool {
	_, isConst := key.(*ssa.Const)
	return !isConst && d.onlyFills(name, fn)
}

// onlyFills reports whether fn is the only function of the package that gives the map with the name entries.
func (d *data) onlyFills(name string, fn *ssa.Function) bool {
	if d.filledBy == nil {
		d.filledBy = make(map[string]map[*ssa.Function]bool)
		add := func(entries ssa.Value, fn *ssa.Function) {
			if name := variableName(entries); name != "" {
				if d.filledBy[name] == nil {
					d.filledBy[name] = make(map[*ssa.Function]bool)
				}
				d.filledBy[name][fn] = true
			}
		}
		for _, fn := range append(slices.Clone(d.prog.Funcs), d.pkg.Func("init")) {
			for _, b := range fn.Blocks {
				for _, instr := range b.Instrs {
					switch x := instr.(type) {
					case *ssa.MapUpdate:
						add(x.Map, fn)
					case *ssa.Store:
						if engine.IsMap(x.Val.Type()) && !engine.IsNilConst(x.Val) && !isNewMap(x.Val) {
							add(x.Addr, fn)
						}
					}
				}
			}
		}
	}
	filled := d.filledBy[name]
	return len(filled) == 1 && filled[fn]
}

// isNewMap reports whether v is a map without entries, and the function adds none to it through v.
func isNewMap(v ssa.Value) bool {
	made, ok := v.(*ssa.MakeMap)
	return ok && !slices.ContainsFunc(*made.Referrers(), func(ref ssa.Instruction) bool {
		_, isStore := ref.(*ssa.Store)
		return !isStore
	})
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
	object, ok := claim.ObjectOf(call.Call.Args[0], fi.Fn)
	slice := variableName(call.Call.Args[0])
	point, known := fi.PointAt(call)
	if !ok || slice == "" || !known || object.Path == "" && object.Global == "" || assignsBack(call, object, map[ssa.Value]bool{}) {
		return
	}
	u := use{Append: true}
	u.Object, u.Write, u.Tests = object, true, d.prog.TestsBefore(call)
	u.Locked = !free(point)
	u.After = locks.before(call)
	start := object.Global[strings.LastIndex(object.Global, "/")+1:]
	if object.Global == "" {
		start = engine.Frame(fi.Fn).Params[object.Param].Name()
	}
	name := expression(start, object.Path) + " in " + claim.FuncID(fi.Fn)
	key := d.pkg.Pkg.Path() + ":" + name
	d.extended[key] = slice
	d.add(key, name, report.ConsequenceCorruption, fi.Fn, call.Pos(), call, u)
}

// variableName names the field or the package variable that holds v, or returns
// "".
func variableName(v ssa.Value) string {
	owner, last := variableParts(v)
	switch owner := owner.(type) {
	case *ssa.Global:
		return owner.RelString(nil)
	case types.Type:
		return engine.TypeText(owner) + "." + last
	}
	return ""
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
		if name, ok := claim.FieldName(engine.Deref(x.X.Type()), x.Field); ok {
			return engine.Deref(x.X.Type()), name
		}
	case *ssa.Field:
		if name, ok := claim.FieldName(x.X.Type(), x.Field); ok {
			return x.X.Type(), name
		}
	}
	return nil, ""
}

// assignsBack reports whether the code stores the slice v in object.
func assignsBack(v ssa.Value, object claim.Object, seen map[ssa.Value]bool) bool {
	if seen[v] {
		return false
	}
	seen[v] = true
	for _, ref := range *v.Referrers() {
		switch x := ref.(type) {
		case *ssa.Store:
			if o, ok := claim.ObjectOf(x.Addr, x.Parent()); ok && o == object {
				return true
			}
		case *ssa.MapUpdate:
			if o, ok := claim.ObjectOf(x.Map, x.Parent()); ok && claim.Join(o.Path, claim.Element) == object.Path {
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
func (d *data) function(fi *lockset.FuncInfo, locks guards) {
	if path := d.pkg.Pkg.Path(); path == "runtime" || path == "internal/sync" || strings.HasPrefix(path, "internal/runtime/") {
		return
	}
	for _, t := range fi.Touches {
		if t.Field.PkgPath == "" || t.Field.PkgPath == "runtime" || t.Field.PkgPath == "internal/sync" || strings.HasPrefix(t.Field.PkgPath, "internal/runtime/") {
			continue
		}
		key := t.Field.PkgPath + "." + t.Field.String()
		pkgName := d.pkg.Pkg.Name()
		if t.Field.PkgPath != d.pkg.Pkg.Path() {
			if t.Var.Pkg() != nil {
				pkgName = t.Var.Pkg().Name()
			} else {
				pkgName = path.Base(t.Field.PkgPath)
			}
		}
		displayName := pkgName + "." + t.Field.String()
		store, ok := t.At().(*ssa.Store)
		stores := ok && t.Kind == facts.AccessWrite
		born := setsNewObject(t) || stores && setsAtStart(store)
		if born {
			d.born[key] = true
		} else if stores && (d.givesValue(store) || t.Private && onlyIfUnset(store) && setsValue(store)) {
			d.setIn[key] = append(d.setIn[key], claim.FuncID(fi.Fn))
		}
		if t.Var.Exported() && (born || len(d.setIn[key]) > 0) {
			d.exported[key] = true
			if d.byName[key] == nil {
				d.byName[key] = &datum{Key: key, Name: displayName, Consequence: report.RaceConsequence(t.Var.Type())}
			}
		}
		// Two workers can change different elements of one slice. A method
		// call can be safe for concurrent use.
		if t.Atomic || t.Once || t.Private || t.MaybePrivate || t.Element || t.Pointee ||
			engine.IsSyncPrimitive(t.Var.Type()) || engine.IsSelfLocking(t.Var.Type()) {
			continue
		}
		object, ok := claim.ObjectOf(t.Addr.X, fi.Fn)
		if !ok || isCopy(t.Addr.X) {
			continue
		}
		u := use{}
		u.Object, u.Write, u.Tests = object, t.Kind == facts.AccessWrite, d.prog.TestsBefore(t.At())
		u.Locked = true // if the state of the locks is not known
		if u.Write {
			u.completes = d.completedBy(fi.Fn)[t.Addr.X]
		}
		if point, ok := fi.PointAt(t.At()); ok {
			u.Locked = !free(point)
		}
		u.After = locks.before(t.At())
		u.Map = u.Write && changesMap(t.At())
		u.Lazy = u.Write && d.setters.ifNotSet(t.At())
		u.Keeps = u.Map || stores && setsValue(store)
		d.depends(&u, t.At(), t.Addr)
		if u.Lazy {
			for _, v := range unsetVariables(t.At()) {
				u.unset = append(u.unset, variableName(v))
			}
		}
		u.Again = u.Write && d.prog.InLoop(t.At())
		if t.Var.Exported() {
			d.exported[key] = true
		}
		d.add(key, displayName, report.RaceConsequence(t.Var.Type()), fi.Fn, t.Pos, t.At(), u)
	}
	for _, b := range fi.Fn.Blocks {
		for _, instr := range b.Instrs {
			d.variable(fi, instr, locks)
			engine.TakenAddresses(instr, d.noteInitial)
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

// setsNewObject reports whether t is a store in an object that the function makes, and the value is possibly not nil.
func setsNewObject(t *lockset.Touch) bool {
	store, ok := t.At().(*ssa.Store)
	if !ok || t.Kind != facts.AccessWrite || engine.IsNilConst(store.Val) {
		return false
	}
	_, fresh := t.Addr.X.(*ssa.Alloc)
	return fresh
}

// givesValue reports whether store has a value that is not nil, and the function has no
// path that goes around the store and then does the same as the path with the store.
func (d *data) givesValue(store *ssa.Store) bool {
	if d.setters.ifNotSet(store) {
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
	block := store.Block()
	around, known := d.around[block]
	if !known {
		around = hasPathAround(block)
		d.around[block] = around
	}
	return !around
}

// hasPathAround reports whether a path of the function goes around block and then does the same as a path with block.
func hasPathAround(block *ssa.BasicBlock) bool {
	if len(block.Succs) == 0 {
		return false
	}
	var others []*ssa.BasicBlock // the first blocks of the paths around block
	for b := block; b.Idom() != nil; b = b.Idom() {
		for _, other := range b.Idom().Succs {
			if other != b && !other.Dominates(block) {
				// Usually the paths meet again at once, as after an if statement. This needs no search through the function.
				if slices.Contains(block.Succs, other) || slices.ContainsFunc(other.Succs, func(next *ssa.BasicBlock) bool {
					return next != block && slices.Contains(block.Succs, next)
				}) {
					return true
				}
				others = append(others, other)
			}
		}
	}
	if len(others) == 0 {
		return false
	}
	after := reachable(block.Succs, nil)
	for b := range reachable(others, block) {
		if after[b] {
			return true
		}
	}
	return false
}

// setsValue reports whether the variable has a value that is not its zero value after the store.
func setsValue(store *ssa.Store) bool {
	if value, ok := store.Val.(*ssa.Const); ok {
		return value.Value != nil && !slices.Contains([]string{`""`, "0", "false"}, value.Value.ExactString())
	}
	return hasValue(store.Val, store)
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
	return walk(start, except, func(b *ssa.BasicBlock) []*ssa.BasicBlock { return b.Succs })
}

// walk returns the blocks from start, and all those that next gives for them, without except.
func walk(start []*ssa.BasicBlock, except *ssa.BasicBlock, next func(*ssa.BasicBlock) []*ssa.BasicBlock) map[*ssa.BasicBlock]bool {
	seen := make(map[*ssa.BasicBlock]bool)
	for work := slices.Clone(start); len(work) > 0; {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		if !seen[b] && b != except {
			seen[b] = true
			work = append(work, next(b)...)
		}
	}
	return seen
}

// noteRemade records a channel field that gets a new channel in an object that the
// function did not make. The store can also replace all the fields of the object.
func (d *data) noteRemade(store *ssa.Store) {
	if field, ok := store.Addr.(*ssa.FieldAddr); ok {
		if _, fresh := field.X.(*ssa.Alloc); !fresh && engine.IsChan(store.Val.Type()) {
			d.remade[variableName(field)] = true
		}
	}
	st, ok := store.Val.Type().Underlying().(*types.Struct)
	if _, fresh := store.Addr.(*ssa.Alloc); !ok || fresh {
		return
	}
	for field := range st.Fields() {
		if engine.IsChan(field.Type()) {
			d.remade[engine.TypeText(store.Val.Type())+"."+field.Name()] = true
		}
	}
}

// completedBy returns the parameters, and the other objects, for which each call of fn
// closes channels. It gives the fields of these channels for each:
//
//	func (g *group) lead(f *flight) {
//		defer close(f.done)
//		f.val, f.err = g.load()
//	}
//
// A second close of the channel panics. Thus only one goroutine makes the call for one
// object. That is not correct if the object gets a new channel for each of them; see noteRemade.
func (d *data) completedBy(fn *ssa.Function) map[ssa.Value][]string {
	if known, ok := d.completed[fn]; ok {
		return known
	}
	closed := make(map[ssa.Value][]string)
	d.completed[fn] = closed // for a recursive call
	var returns []*ssa.BasicBlock
	for _, b := range fn.Blocks {
		if _, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok && b != fn.Recover {
			returns = append(returns, b)
		}
	}
	var always []*ssa.BasicBlock // the blocks of each complete call
	if len(returns) == 0 {       // as in a loop that ends only with the process
		always = unavoidable(fn)
	} else {
		always = slices.DeleteFunc(slices.Clone(fn.Blocks), func(b *ssa.BasicBlock) bool {
			return slices.ContainsFunc(returns, func(end *ssa.BasicBlock) bool { return !b.Dominates(end) })
		})
	}
	for _, b := range always {
		for _, instr := range b.Instrs {
			call, ok := instr.(ssa.CallInstruction)
			_, async := instr.(*ssa.Go)
			_, deferred := instr.(*ssa.Defer)
			if !ok || async || deferred && len(returns) == 0 {
				continue
			}
			common := call.Common()
			if builtin, ok := common.Value.(*ssa.Builtin); ok && builtin.Name() == "close" {
				if load, ok := common.Args[0].(*ssa.UnOp); ok {
					if field, ok := load.X.(*ssa.FieldAddr); ok {
						if name := variableName(field); name != "" {
							closed[field.X] = append(closed[field.X], name)
						}
					}
				}
			}
			callee := common.StaticCallee()
			if callee == nil || len(callee.Params) != len(common.Args) {
				continue
			}
			inner := d.completedBy(callee)
			for i, param := range callee.Params {
				closed[common.Args[i]] = append(closed[common.Args[i]], inner[param]...)
			}
		}
	}
	return closed
}

// unavoidable returns the blocks of fn without which no run gets to an end of the function, or to a loop that possibly never ends. fn has
// no return, so such a loop is a normal way to run it.
func unavoidable(fn *ssa.Function) []*ssa.BasicBlock {
	loops := make(map[*ssa.BasicBlock][]*ssa.BasicBlock) // the jumps back to the start of each loop that possibly never ends
	for _, b := range fn.Blocks {
		if body, back := engine.NaturalLoop(b); len(back) > 0 && !endsAlone(b, body, back) {
			loops[b] = back
		}
	}
	return slices.DeleteFunc(slices.Clone(fn.Blocks), func(b *ssa.BasicBlock) bool {
		for other := range reachable(fn.Blocks[:1], b) {
			if len(other.Succs) == 0 {
				return true
			}
			if back := loops[other]; back != nil {
				round := reachable([]*ssa.BasicBlock{other}, b)
				if slices.ContainsFunc(back, func(end *ssa.BasicBlock) bool { return round[end] }) {
					return true
				}
			}
		}
		return false
	})
}

// endsAlone reports whether the loop of NaturalLoop counts, or reads the entries of a map. Each round then examines if there is a next one.
func endsAlone(start *ssa.BasicBlock, body map[*ssa.BasicBlock]bool, back []*ssa.BasicBlock) bool {
	for b := range body {
		branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
		if !ok || body[b.Succs[0]] == body[b.Succs[1]] || slices.ContainsFunc(back, func(end *ssa.BasicBlock) bool { return !b.Dominates(end) }) {
			continue
		}
		switch cond := branch.Cond.(type) {
		case *ssa.Extract:
			if _, ok := cond.Tuple.(*ssa.Next); ok {
				return true
			}
		case *ssa.BinOp:
			if _, _, ok := engine.Counter(cond.X, start, body); ok {
				return true
			}
		}
	}
	return false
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
	if g == nil || g.Pkg == nil || g.Pkg.Pkg == nil || strings.HasPrefix(g.Name(), "init$") {
		return
	}
	if gp := g.Pkg.Pkg.Path(); gp == "runtime" || gp == "internal/sync" || strings.HasPrefix(gp, "internal/runtime/") {
		return
	}
	t := engine.Deref(g.Type())
	if engine.IsSyncPrimitive(t) || engine.IsSelfLocking(t) {
		return
	}
	point, ok := fi.PointAt(instr)
	if !ok {
		return
	}
	u.Tests = d.prog.TestsBefore(instr)
	u.Locked = !free(point)
	u.After = locks.before(instr)
	u.Lazy = u.Write && d.setters.ifNotSet(instr)
	d.depends(&u, instr, g)
	u.Again = u.Write && d.prog.InLoop(instr)
	store, ok := instr.(*ssa.Store)
	u.Keeps = u.Map || ok && setsValue(store)
	u.Object = claim.Object{Global: g.Pkg.Pkg.Path() + "." + g.Name()}
	key, name, consequence := describe(g)
	if ok && setsAtStart(store) {
		d.noteInitial(g)
	} else if ok && d.givesValue(store) {
		d.setIn[key] = append(d.setIn[key], claim.FuncID(fi.Fn))
	}
	if obj := g.Object(); obj != nil && obj.Exported() {
		d.exported[key] = true
	}
	d.add(key, name, consequence, fi.Fn, pos, instr, u)
}

// depends records in u how instr, a use of variable, depends on the old value.
func (d *data) depends(u *use, instr ssa.Instruction, variable ssa.Value) {
	if u.Write && !u.Lazy && !u.Map {
		dep := d.setters.replaces(instr, variableName(variable))
		u.Renews, u.NotZero = dep.old, dep.old && !dep.zero
	}
}

// setsAtStart reports whether a function init of the source makes the store, and the value is possibly not nil.
func setsAtStart(store *ssa.Store) bool {
	fn := store.Parent()
	return fn.Parent() == nil && fn.Signature.Recv() == nil && strings.HasPrefix(fn.Name(), "init#") && !engine.IsNilConst(store.Val)
}

// changesMap reports whether instr changes the elements of a map.
func changesMap(instr ssa.Instruction) bool {
	switch x := instr.(type) {
	case *ssa.MapUpdate:
		return true
	case *ssa.Call:
		b, ok := x.Call.Value.(*ssa.Builtin)
		return ok && (b.Name() == "delete" || b.Name() == "clear" && engine.IsMap(x.Call.Args[0].Type()))
	}
	return false
}

// isCopy reports whether addr is a part of a local copy of a struct. Other
// goroutines do not see a change of the copy.
func isCopy(addr ssa.Value) bool {
	for {
		switch x := addr.(type) {
		case *ssa.FieldAddr:
			addr = x.X
		case *ssa.Alloc:
			return true
		default:
			return false
		}
	}
}
