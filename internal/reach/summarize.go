package reach

import (
	"cmp"
	"fmt"
	"go/ast"
	"go/types"
	"iter"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/callbacks"
	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/outcome"
	"github.com/ryanfowler/gotcha/internal/report"
)

// Analyzer computes the Summary of a package.
var Analyzer = &analysis.Analyzer{
	Name:       "gotchareach",
	Doc:        "summarizes the calls, the request handlers, and the shared data of a package for the analysis of the whole program",
	Requires:   []*analysis.Analyzer{engine.Analyzer, lockset.Analyzer, callbacks.Analyzer, outcome.Analyzer, report.MetaAnalyzer},
	ResultType: reflect.TypeFor[*Summary](),
	Run: func(pass *analysis.Pass) (any, error) {
		s := summarize(pass.ResultOf[engine.Analyzer].(*engine.Program), pass.ResultOf[lockset.Analyzer].(*lockset.Result), pass.ResultOf[callbacks.Analyzer].(*callbacks.Runs), pass.ResultOf[outcome.Analyzer].(*outcome.Results), pass.TypesSizes)
		s.Command = pass.Pkg.Name() == "main"
		s.TestFiles = pass.ResultOf[report.MetaAnalyzer].(*report.PackageMeta).TestFiles
		s.UnusedTests = pass.ResultOf[engine.Analyzer].(*engine.Program).UnusedTests
		return s, nil
	},
}

// summarize returns the summary of a package. It ignores test code.
func summarize(prog *engine.Program, res *lockset.Result, runs *callbacks.Runs, outcomes *outcome.Results, sizes types.Sizes) *Summary {
	setters := newSetters(prog.Funcs)
	s := &summarizer{
		Summary:  &Summary{Ifaces: make(map[string][]string), Widened: make(map[string][]string), Boxed: make(map[string]map[string]method), Shares: make(map[string][]int), Package: res.Package.Pkg.Path()},
		prog:     prog,
		runs:     runs,
		outcomes: outcomes,
		pkg:      res.Package,
		data:     newData(prog, outcomes, sizes, setters),
		values:   make(map[string]bool),
		tested:   make(map[string]bool),
		wrappers: newWrappers(res),
		known:    make(map[ssa.CallInstruction]bool),
		firsts:   firstsOf(res, flagsOf(res)),
		setters:  setters,
		handlers: make(map[string]string),
		inTurn:   res.Package.Pkg.Name() == "main" && prog.Serving().InTurn,
		entered:  make(map[string][]entry), starting: make(map[*ssa.Function]bool), leaves: make(map[*ssa.Function]bool),
		branches: make(map[*ssa.Function]map[*ssa.If]bool),
		signals:  engine.NewSignals(prog),
		names:    newNames(),
	}
	skipPackage := testPackage(res.Package.Pkg.Path())
	s.data.births.function(res.Package.Func("init"))
	makes := newInstances(prog, res.Package)
	settings := newSettings(res.Package.Pkg)
	if !skipPackage {
		settings.examine(res.Package.Func("init")) // a package variable can have the configuration
		s.initialization(res.Package.Func("init"))
	}
	refs := references{refs: make(map[string][]string), name: s.methodID, prog: prog}
	refs.function(res.Package.Func("init"))
	for _, fn := range prog.Linked { // other code can call them at any time
		refs.add(claim.FuncID(res.Package.Func("init")), fn)
	}
	for _, fi := range res.Funcs {
		file := filepath.Base(prog.Position(fi.Fn.Pos()).Filename)
		if !strings.HasSuffix(file, "_test.go") {
			refs.function(fi.Fn)
		}
		if skipPackage || strings.HasSuffix(file, "_test.go") || strings.Contains(file, "testing") {
			s.hide(fi)
			continue
		}
		if prog.TakesTurn(fi.Fn) && fi.Fn.Signature.Recv() != nil {
			s.Waits = append(s.Waits, claim.FuncID(fi.Fn))
		}
		locks := guardsOf(fi, prog)
		s.function(fi, locks)
		s.data.function(fi, locks)
		s.data.births.function(fi.Fn)
		makes.function(fi.Fn)
		s.lockOrders(fi)
		settings.examine(fi.Fn)
	}
	s.Settings = settings.found
	for _, fn := range prog.Linked {
		s.values[fn] = true
	}
	refs.exports(res.Package.Pkg)
	s.Values, s.Refs = sorted(s.values), refs.refs
	s.Tested = slices.DeleteFunc(sorted(s.tested), func(fn string) bool { return s.values[fn] })
	if skipPackage {
		s.Data = nil
		return s.Summary
	}
	s.Data = s.data.result()
	births := s.data.births
	s.Bare, s.Made = births.foreign(births.bare), births.foreign(births.made)
	for _, d := range s.Data {
		for _, u := range d.Uses {
			if owner := ownerOf(u.Filled); births.made[owner] && !slices.Contains(s.Made, owner) {
				s.Made = append(s.Made, owner)
			}
		}
	}
	s.Sets = s.setsBefore()
	s.Routed, s.Opposed = s.routed(), s.opposed()
	s.Gates, s.Holders, s.Gated = s.gates()
	s.Summary.doubts = s
	s.Makes, s.Reflects, s.Exposed, s.Fields = makes.made, makes.reflects, makes.exposed, makes.fields
	return s.Summary
}

// testPackage reports whether a package is for tests only. A type of such a
// package is not what the program uses behind an interface.
func testPackage(path string) bool {
	return slices.ContainsFunc(strings.Split(path, "/"), func(dir string) bool {
		if strings.Contains(dir, "mock") || strings.Contains(dir, "fake") || strings.HasPrefix(dir, "test") {
			return true
		}
		name := strings.TrimSuffix(dir, "s")
		return strings.HasSuffix(name, "test") && !endsInTest[name[strings.LastIndexAny(name, "-_.")+1:]]
	})
}

// endsInTest holds the words that end in "test" but do not name a test. A name such
// as formattest ends in one of them and is for tests, so only a full word counts.
var endsInTest = map[string]bool{
	"attest": true, "backtest": true, "contest": true, "fastest": true, "greatest": true, "latest": true, "protest": true,
}

type summarizer struct {
	*Summary
	prog     *engine.Program
	runs     *callbacks.Runs
	outcomes *outcome.Results
	pkg      *ssa.Package
	data     *data
	values   map[string]bool
	tested   map[string]bool
	wrappers wrappers
	sites    []*lockset.CallSite
	known    map[ssa.CallInstruction]bool // the sites that get a handler which calls no other one
	firsts   firsts
	setters  *setters
	handlers map[string]string                  // the results of record
	entered  map[string][]entry                 // Entries by function; see enter
	starting map[*ssa.Function]bool             // the results of starts
	leaves   map[*ssa.Function]bool             // the functions with a call for which call.Leaves is true
	noted    []noted                            // see note
	branches map[*ssa.Function]map[*ssa.If]bool // the if statements that sidesOf names
	signals  *engine.Signals
	waits    *funcWaits // see waitsOf
	names    names
	inTurn   bool // see engine.Serving
}

// note returns the number of instr for call.at and entry.at.
func (s *summarizer) note(instr ssa.Instruction) int { return s.notePlace(noted{instr: instr}) }

// doubtOf returns the doubt about a run that makes one of the calls with the numbers at. found is false if no run does.
func (s *summarizer) doubtOf(at []int, ask func(ssa.Instruction) (string, bool)) (doubt string, found bool) {
	for _, number := range at {
		text, runs := s.placeOf(number, ask)
		if found = found || runs; runs && text == "" {
			return "", true
		}
		doubt = cmp.Or(doubt, text)
	}
	return doubt, found
}

// possibleDoubt returns a doubt about each run that makes instr, without a question to package outcome. It is "" for the first block of a
// function, because each run gets to it.
func (s *summarizer) possibleDoubt(instr ssa.Instruction) (doubt string, found bool) {
	if instr.Block().Index == 0 {
		return "", true
	}
	at := s.prog.Position(engine.PosOf(instr))
	return fmt.Sprintf("%s%s:%d.", openDoubt, filepath.Base(at.Filename), at.Line), true
}

// openDoubt starts each doubt of possibleDoubt, and no other one.
const openDoubt = "A run gets to "

// IsOpen reports whether no code decided the assumption of a finding. A report must not have such a finding: each doubt is a reason.
func IsOpen(assumption string) bool { return strings.HasPrefix(assumption, openDoubt) }

// markDoubts gives each call of a function in relevant, each entry, and each use of data its possible doubt.
func (s *summarizer) markDoubts(relevant map[string]bool) {
	for i := range s.Calls {
		if c := &s.Calls[i]; c.at != 0 && (c.Callee == "" || relevant[c.Callee]) {
			c.Doubt, _ = s.placeOf(c.at, s.possibleDoubt)
			c.Open = c.Doubt != ""
		}
	}
	for i := range s.Entries {
		if e := &s.Entries[i]; len(e.at) > 0 {
			e.Doubt, _ = s.doubtOf(e.at, s.possibleDoubt)
			e.Open = e.Doubt != ""
		}
	}
	for _, dat := range s.Data {
		for i := range dat.Uses {
			u := &dat.Uses[i]
			u.Doubt, _ = s.possibleDoubt(s.data.instrs[u.at])
			u.Open = u.Doubt != ""
		}
	}
}

// decideDoubts asks package outcome about the possible doubts in asked, and removes the runs that never occur. It reports whether it asked
// about one: the program then possibly has a different run, about which no code asked yet.
func (s *summarizer) decideDoubts(asked map[string]bool) bool {
	isNew := false
	isAsked := func(doubt string, isOpen *bool) bool {
		if !*isOpen || !asked[doubt] {
			return false
		}
		isNew, *isOpen = true, false
		return true
	}
	for i := range s.Calls {
		if c := &s.Calls[i]; isAsked(c.Doubt, &c.Open) {
			doubt, found := s.placeOf(c.at, s.outcomes.ShortDoubtAt)
			c.Doubt, c.Dead = doubt, !found
		}
	}
	s.Entries = slices.DeleteFunc(s.Entries, func(e entry) bool {
		if !e.Open || !asked[e.Doubt] {
			return false
		}
		_, found := s.doubtOf(e.at, s.outcomes.ShortDoubtAt)
		isNew = isNew || !found
		return !found
	})
	for i := range s.Entries {
		if e := &s.Entries[i]; isAsked(e.Doubt, &e.Open) {
			e.Doubt, _ = s.doubtOf(e.at, s.outcomes.ShortDoubtAt)
		}
	}
	for i := range s.Data {
		dat := &s.Data[i]
		dat.Uses = slices.DeleteFunc(dat.Uses, func(u use) bool {
			if !u.Open || !asked[u.Doubt] {
				return false
			}
			_, found := s.data.doubtOf(u)
			isNew = isNew || !found
			return !found
		})
		for i := range dat.Uses {
			if u := &dat.Uses[i]; isAsked(u.Doubt, &u.Open) {
				u.Doubt, _ = s.data.doubtOf(*u)
			}
		}
	}
	return isNew
}

// enter adds an entry that the summary does not have yet.
func (s *summarizer) enter(e entry) {
	e.OneByOne = s.inTurn && !e.Loop && !e.Event
	if i := slices.IndexFunc(s.entered[e.Func], func(o entry) bool {
		return o.In == e.In && o.Sides == e.Sides && o.Loop == e.Loop && o.Event == e.Event && o.Again == e.Again && o.InTurn == e.InTurn && o.Locked == e.Locked && o.Tests.Equal(e.Tests) && slices.Equal(o.Through, e.Through) && slices.Equal(o.Within, e.Within) && slices.Equal(o.Frame, e.Frame)
	}); i >= 0 {
		known := &s.Entries[s.entered[e.Func][i].index]
		if len(known.at) > 0 {
			known.at = append(known.at, e.at...)
		}
		if len(e.at) == 0 {
			known.at = nil // no known call has a condition
		}
		return
	}
	e.index = len(s.Entries)
	s.entered[e.Func] = append(s.entered[e.Func], e)
	s.Entries = append(s.Entries, e)
}

// callAt returns a call that the function in makes because of instr, with the conditions around instr.
func (s *summarizer) callAt(in string, instr ssa.Instruction) call {
	return call{Caller: in, Sides: s.sidesOf(instr), Tests: s.prog.TestsBefore(instr)}
}

func (s *summarizer) function(fi *lockset.FuncInfo, locks guards) {
	id := claim.FuncID(fi.Fn)
	called := make(map[*ssa.Function]bool)
	passes := passesLock(fi.Fn)
	if slices.ContainsFunc(fi.Fn.Params, func(p *ssa.Parameter) bool { return requestTypes[types.TypeString(p.Type(), nil)] }) {
		s.Serving = append(s.Serving, id)
	}
	if s.prog.WaitsInLoop(fi.Fn) {
		s.Loops = append(s.Loops, id)
	}
	for _, site := range fi.Calls {
		c := s.callAt(id, site.Instr)
		c.Async, c.Again, c.Many, c.Locked = site.Async, s.prog.InLoop(site.Instr), engine.RunsMany(site.Instr), passes || site.Held.MayHold()
		c.at = s.note(site.Instr)
		s.sites = append(s.sites, site)
		if site.Async {
			c.Joined, c.After = engine.Joins(site.Instr), s.startsAfter(fi.Fn, site)
			c.Single = s.firsts.flags.single(fi, site.Instr, site.Instr.Common().StaticCallee())
		} else {
			c.Last = ifLastUser(site.Instr)
			c.After, c.First = locks.before(site.Instr), s.firsts.call(fi, site.Instr)
			if s.setters.ifNotSet(site.Instr) {
				c.Locked = true
			} else if c.Locked && !passes {
				c.Holds = site.Held.Names(fi.Fn)
			}
			if !fi.Opaque && (site.Held.MayHold() || len(fi.Entry.Locks) > 0) {
				c.Held = heldCanonicalLocks(fi.Fn, fi.AtCall(site).Locks)
			}
		}
		if (site.Async || s.starts(site.Instr.Common().StaticCallee())) && !ifLastUser(site.Instr) {
			s.handOver(&c, site.Instr)
		}
		c.Fails = !site.Async && failsAfter(site.Instr)
		s.arguments(c, fi, site, called)
		s.call(c, fi, site, called)
	}
	var ops []*ssa.Value
	for _, b := range fi.Fn.Blocks {
		for _, instr := range b.Instrs {
			if box, ok := instr.(*ssa.MakeInterface); ok {
				s.box(id, box)
			}
			if x, ok := instr.(*ssa.ChangeInterface); ok {
				from, to := engine.TypeText(x.X.Type()), engine.TypeText(x.Type())
				if !slices.Contains(s.Widened[to], from) {
					s.Widened[to] = append(s.Widened[to], from)
				}
			}
			if site, ok := instr.(ssa.CallInstruction); ok {
				s.service(id, site)
			}
			if store, ok := instr.(*ssa.Store); ok {
				s.connection(store)
			}
			ops = instr.Operands(ops[:0])
			for i, op := range ops {
				// The first operand of a call is the function to call.
				if _, isCall := instr.(ssa.CallInstruction); !isCall || i > 0 {
					s.value(id, *op, instr)
					s.stored(id, *op, instr)
					if !s.launches(instr, *op) {
						s.noteValue(*op)
					}
				}
			}
		}
	}
	s.shares(fi)
	s.dynamic(fi.Fn)
	for _, lit := range fi.Fn.AnonFuncs {
		if !called[lit] {
			s.Calls = append(s.Calls, call{Caller: id, Callee: claim.FuncID(lit), Same: true, Kept: true})
		}
	}
}

// startsAfter is guards.before for a call at a site of fn that starts a goroutine. Only a turn that the call needs counts: the goroutine
// runs after the other guards of its starter.
func (s *summarizer) startsAfter(fn *ssa.Function, site *lockset.CallSite) engine.Wait {
	after := s.prog.Claimed(site.Instr).Wait
	if after == engine.NoWait && s.ordered(fn, site.Instr, site.Held) {
		return engine.MayWait
	}
	return after
}

// starts reports whether fn, a function of the package, or a function of the package that it calls has a go statement.
func (s *summarizer) starts(fn *ssa.Function) bool {
	if fn == nil || fn.Pkg != s.pkg {
		return false
	}
	known, ok := s.starting[fn]
	if ok {
		return known
	}
	s.starting[fn] = false // for a recursive call
	s.starting[fn] = engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.Go:
			return true
		case *ssa.Call:
			return s.starts(x.Call.StaticCallee())
		}
		return false
	})
	return s.starting[fn]
}

// failsAfter reports whether the function of call returns pointers, but only nil in each return after call.
func failsAfter(call ssa.CallInstruction) bool {
	if _, ok := call.(*ssa.Call); !ok {
		return false // a deferred call runs at each return
	}
	givesPointer := false
	for result := range call.Parent().Signature.Results().Variables() {
		_, isPointer := result.Type().Underlying().(*types.Pointer)
		givesPointer = givesPointer || isPointer
	}
	if !givesPointer {
		return false
	}
	var fails, gives []*ssa.Return // the returns with only nil, and with a different pointer
	for _, b := range call.Parent().Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok {
			continue
		}
		pointers, nils := 0, 0
		for i, result := range ret.Results {
			if _, ok := result.Type().Underlying().(*types.Pointer); ok {
				pointers++
				if engine.IsNilConst(engine.ReturnedValue(ret, i)) {
					nils++
				}
			}
		}
		switch {
		case pointers > nils:
			gives = append(gives, ret)
		case pointers > 0:
			fails = append(fails, ret)
		}
	}
	// Most functions have no return that fails. The search for a path costs more than the look at the results.
	follows := func(ret *ssa.Return) bool { return engine.MayPrecede(call, ret, nil) }
	return len(fails) > 0 && !slices.ContainsFunc(gives, follows) && slices.ContainsFunc(fails, follows)
}

// handOver sets Leaves, Results, and Returned of the call c at site.
func (s *summarizer) handOver(c *call, site ssa.CallInstruction) {
	add := func(list *[]handedBack, h handedBack) {
		if !slices.Contains(*list, h) {
			*list = append(*list, h)
		}
	}
	for _, b := range site.Parent().Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || !engine.MayPrecede(site, ret, nil) || s.prog.WaitsAfter(site, ret) {
			continue
		}
		c.Leaves, s.leaves[site.Parent()] = true, true
		for i := range ret.Results {
			for from, back := range returnedIn(engine.ReturnedValue(ret, i)) {
				back.Out = i
				if call, ok := from.value.(*ssa.Call); ok && ssa.CallInstruction(call) == site {
					back.In = from.result
					add(&c.Results, back)
				}
				for j, arg := range site.Common().Args {
					if claim.Refers(arg.Type()) && sourceOf(arg) == from && bornAt(arg, site) {
						back.In = j
						if back.Path == "" {
							back.Type = typeName(arg.Type())
						}
						add(&c.Returned, back)
					}
				}
			}
		}
	}
}

// setsBefore returns Summary.Sets: the functions that start a goroutine and then return, and those that they call. The values that a
// function literal sets belong to the function that makes it, apart from a literal that a go statement starts.
func (s *summarizer) setsBefore() map[string][]string {
	sets := make(map[string][]string)
	seen := make(map[*ssa.Function]bool)
	var add func(fn *ssa.Function)
	add = func(fn *ssa.Function) {
		if fn == nil || fn.Pkg != s.pkg || seen[fn] {
			return
		}
		seen[fn] = true
		if places := placesIn(fn); len(places) > 0 {
			slices.Sort(places)
			sets[claim.FuncID(fn)] = slices.Compact(places)
		}
		for _, literal := range unstartedLiterals(fn) {
			add(literal)
		}
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			if call, ok := instr.(ssa.CallInstruction); ok {
				if _, starts := call.(*ssa.Go); !starts {
					add(call.Common().StaticCallee())
				}
			}
			return false
		})
	}
	for fn := range s.leaves {
		add(fn)
	}
	return sets
}

// placesIn returns the places that fn sets, and those of its literals.
func placesIn(fn *ssa.Function) []string {
	places := engine.PlacesSet(fn)
	for _, literal := range unstartedLiterals(fn) {
		places = append(places, placesIn(literal)...)
	}
	return places
}

// unstartedLiterals returns the function literals of fn that no go statement of fn starts.
func unstartedLiterals(fn *ssa.Function) []*ssa.Function {
	started := make(map[*ssa.Function]bool)
	engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		if start, ok := instr.(*ssa.Go); ok {
			started[start.Call.StaticCallee()] = true
		}
		return false
	})
	return slices.DeleteFunc(slices.Clone(fn.AnonFuncs), func(literal *ssa.Function) bool { return started[literal] })
}

// source names an object of a function: the value that makes it, and the index of the result if the value is a call.
type source struct {
	value  ssa.Value
	result int
}

// sourceOf returns the source of v, also if v is an interface with the object.
func sourceOf(v ssa.Value) source {
	for {
		switch x := engine.Origin(v).(type) {
		case *ssa.MakeInterface:
			v = x.X
		case *ssa.Extract:
			return source{x.Tuple, x.Index}
		default:
			return source{value: x}
		}
	}
}

// returnedIn yields the objects that a function gives to its caller with the result v: v itself, and the objects in the fields of a
// new struct. A field that gets two values possibly has a different object.
func returnedIn(v ssa.Value) iter.Seq2[source, handedBack] {
	return func(yield func(source, handedBack) bool) {
		object := sourceOf(v)
		if !yield(object, handedBack{}) {
			return
		}
		cell, ok := object.value.(*ssa.Alloc)
		if !ok {
			return
		}
		values := make(map[string][]ssa.Value) // by field
		var names []string
		for _, ref := range *cell.Referrers() {
			field, ok := ref.(*ssa.FieldAddr)
			if !ok {
				continue
			}
			name, ok := claim.FieldName(engine.Deref(cell.Type()), field.Field)
			if !ok {
				continue
			}
			for _, use := range *field.Referrers() {
				if store, ok := use.(*ssa.Store); ok && store.Addr == field {
					values[name] = append(values[name], store.Val)
					names = append(names, name)
				}
			}
		}
		for _, name := range names {
			if set := values[name]; len(set) == 1 && !yield(sourceOf(set[0]), handedBack{Type: typeName(cell.Type()), Path: name}) {
				return
			}
		}
	}
}

// dynamic records whether fn calls a function value, or gives one to a function of another package.
func (s *summarizer) dynamic(fn *ssa.Function) {
	isFunction := func(v ssa.Value) bool {
		_, builtin := v.(*ssa.Builtin)
		_, ok := v.Type().Underlying().(*types.Signature)
		return ok && !builtin
	}
	if slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			site, ok := instr.(ssa.CallInstruction)
			return ok && (site.Common().StaticCallee() == nil && isFunction(site.Common().Value) ||
				callsOtherPackage(site) && slices.ContainsFunc(site.Common().Args, isFunction))
		})
	}) {
		s.Dynamic = append(s.Dynamic, claim.FuncID(fn))
	}
}

// shares records the parameters that the function of fi gives to other goroutines before it ends. A function that does not end can
// give all of them.
func (s *summarizer) shares(fi *lockset.FuncInfo) {
	id := claim.FuncID(fi.Fn)
	var ends []ssa.Instruction
	for _, b := range fi.Fn.Blocks {
		if len(b.Succs) == 0 {
			ends = append(ends, b.Instrs[len(b.Instrs)-1])
		}
	}
	for i, param := range fi.Fn.Params {
		if claim.Refers(param.Type()) && (len(ends) == 0 || slices.ContainsFunc(ends, func(end ssa.Instruction) bool { return !fi.NewIfParamAt(i, param, end) })) {
			s.Shares[id] = append(s.Shares[id], i)
		}
	}
}

// bornAt reports whether each run of the go statement start gets a different object v that the function makes.
func bornAt(v ssa.Value, start ssa.Instruction) bool {
	v = engine.Origin(v)
	if part, ok := v.(*ssa.Extract); ok {
		v = part.Tuple
	}
	switch v.(type) {
	case *ssa.Alloc, *ssa.Call:
		return !engine.Reaches(start, start, func(instr ssa.Instruction) bool { return instr == v.(ssa.Instruction) }, nil)
	}
	return false
}

// call records the targets of one call. c has the properties of the call that do
// not depend on the target.
func (s *summarizer) call(c call, fi *lockset.FuncInfo, site *lockset.CallSite, called map[*ssa.Function]bool) {
	common := site.Instr.Common()
	args := common.Args
	if common.IsInvoke() {
		args = append([]ssa.Value{common.Value}, args...)
	}
	last := 0
	for i, arg := range args {
		var a callArg
		if o, ok := claim.ObjectOf(arg, site.Caller); ok && claim.Refers(arg.Type()) {
			a, last = callArg{Object: o, Set: true}, i+1
		}
		c.Args = append(c.Args, a)
		if _, deferred := site.Instr.(*ssa.Defer); deferred || !claim.Refers(arg.Type()) {
			continue
		}
		if site.Async {
			if bornAt(arg, site.Instr) && fi.NewAt(arg, site.Instr) {
				c.Born = append(c.Born, i)
			}
			continue
		}
		if fi.NewAt(arg, site.Instr) {
			c.New = append(c.New, i)
		} else if a.Set && a.Global == "" && a.Path == "" && site.Caller.Parent() == nil && fi.NewIfParamAt(a.Param, arg, site.Instr) {
			c.Fwd = append(c.Fwd, i)
		}
	}
	c.Args = c.Args[:last]
	switch {
	case common.IsInvoke():
		iface, ok := common.Value.Type().Underlying().(*types.Interface)
		if !ok {
			return // a type parameter
		}
		c.Iface = engine.TypeText(common.Value.Type())
		c.Method = methodKey(common.Method)
		c.Unknown = !site.Async && s.prog.UnknownCallee(site.Instr)
		if s.Ifaces[c.Iface] == nil {
			for i := range iface.NumMethods() {
				s.Ifaces[c.Iface] = append(s.Ifaces[c.Iface], methodKey(iface.Method(i)))
			}
		}
		s.Calls = append(s.Calls, c)
	case common.StaticCallee() != nil:
		callee := common.StaticCallee()
		s.hideHidden(callee)
		if site.Async && s.prog.WaitsInLoop(callee) {
			s.goroutine(c, site.Caller, callee, common.Args, site.Instr)
		}
		if site.Async {
			c.Frame = s.names.frame(site.Caller, callee, common.Args, site.Instr)
			if !c.Joined && !c.Single && c.After != engine.Waits && s.prog.StartsForEvent(site.Instr) {
				e := c.entry(claim.FuncID(callee), s.sharedFrame(site.Instr, callee, c.Frame))
				e.Event, e.at = true, []int{c.at}
				s.enter(e)
			}
		}
		c.Callee = claim.FuncID(callee)
		if c.Same = callee.Parent() != nil; c.Same {
			called[callee] = true
			if len(c.Fwd) == 0 {
				c.Args = nil
			}
		}
		s.Calls = append(s.Calls, c)
	}
}

// goroutine records a goroutine that runs for a long time. c is the call that starts it.
func (s *summarizer) goroutine(c call, starter, fn *ssa.Function, args []ssa.Value, at ssa.Instruction) {
	e := c.entry(claim.FuncID(fn), s.names.frame(starter, fn, args, at))
	e.Loop, e.at = true, []int{c.at}
	s.enter(e)
}

// frame names the objects behind the parameters of a goroutine fn that gets
// args from starter. The instruction at starts it.
func (n names) frame(starter, fn *ssa.Function, args []ssa.Value, at ssa.Instruction) []root {
	if fn.Parent() == nil {
		return n.roots(starter, args, at)
	}
	var frame []root // a function literal has the frame of the starter
	for _, p := range engine.Frame(starter).Params {
		frame = append(frame, root{Type: typeName(p.Type()), Of: n.value(p, launch{at, true})})
	}
	return frame
}

// roots names the objects args of starter for a run that starts at the instruction at.
func (n names) roots(starter *ssa.Function, args []ssa.Value, at ssa.Instruction) []root {
	var frame []root
	params := engine.Frame(starter).Params
	for _, arg := range args {
		r := root{Type: typeName(arg.Type()), Of: n.value(arg, launch{at, true})}
		if o, ok := claim.ObjectOf(arg, starter); ok && r.Type != "" {
			if o.Global != "" {
				r = root{Type: "var " + o.Global, Path: o.Path}
			} else {
				r = root{typeName(params[o.Param].Type()), o.Path, n.value(params[o.Param], launch{at, true})}
			}
		}
		frame = append(frame, r)
	}
	return frame
}

// sharedFrame returns frame, the frame of the goroutine fn that start starts, without the objects that the server makes for
// each event.
func (s *summarizer) sharedFrame(start ssa.CallInstruction, fn *ssa.Function, frame []root) []root {
	if fn.Parent() != nil {
		return frame // it has the parameters of the function around the literal, which runs before the loop
	}
	shared := slices.Clone(frame)
	for i, arg := range start.Common().Args {
		if i < len(shared) && engine.MadeIn(engine.LoopAround(start), arg) {
			shared[i] = root{}
		}
	}
	return shared
}

// methodKey names a method by the things that decide whether a type has it.
func methodKey(m *types.Func) string { return m.Name() + engine.TypeText(m.Signature()) }

// box records a conversion to an interface. A value that has the method ServeHTTP is
// then a request handler, unless the code uses it only as an io.Writer or as another
// interface of package io, or only prints it. An interface of the project can lead to ServeHTTP with a
// type assertion.
func (s *summarizer) box(in string, box *ssa.MakeInterface) {
	t := box.X.Type()
	s.boxed(in, box)
	if handler := s.record(t); handler != "" && !fromIO(box.Type()) && !onlyPrinted(box) {
		e := s.callAt(in, box).entry(handler, []root{{Type: typeName(t), Of: s.names.value(box.X, launchOfUse(box))}})
		s.follow(&e, box.X, box)
		e.at = s.noteGift(box.X, box)
		s.enter(e)
	}
}

// onlyPrinted reports whether box is an argument of type any, and only of functions of the
// standard library, such as fmt.Println. These functions do not use the value as a handler.
func onlyPrinted(box *ssa.MakeInterface) bool {
	iface, ok := box.Type().Underlying().(*types.Interface)
	callees := receivers(box)
	return ok && iface.Empty() && len(callees) > 0 && !slices.ContainsFunc(callees, func(fn *ssa.Function) bool { return !engine.IsStdlibPkg(packagePath(fn)) })
}

// record adds the methods of t to Boxed. It returns the method ServeHTTP of t if t
// itself has one that handles a request, or "".
func (s *summarizer) record(t types.Type) (handler string) {
	name := engine.TypeText(t)
	if known, ok := s.handlers[name]; ok {
		return known
	}
	methods := make(map[string]method)
	mset := s.pkg.Prog.MethodSets.MethodSet(t)
	for i := range mset.Len() {
		sel := mset.At(i)
		fn := sel.Obj().(*types.Func)
		id := s.methodID(fn)
		methods[methodKey(fn)] = method{Func: id, Path: embeddedPath(sel)}
		if fn.Name() == "ServeHTTP" && len(sel.Index()) == 1 && isRequest(fn.Signature()) {
			handler = id
		}
	}
	if len(methods) > 0 {
		s.Boxed[name] = methods
	}
	s.handlers[name] = handler
	return handler
}

// embeddedPath returns the embedded fields that a method selection goes
// through.
func embeddedPath(sel *types.Selection) string {
	var path []string
	t := sel.Recv()
	for _, i := range sel.Index()[:len(sel.Index())-1] {
		if ptr, ok := t.Underlying().(*types.Pointer); ok {
			t = ptr.Elem()
		}
		st, ok := t.Underlying().(*types.Struct)
		if !ok || i < 0 || i >= st.NumFields() {
			return ""
		}
		field := st.Field(i)
		path = append(path, field.Name())
		t = field.Type()
	}
	return strings.Join(path, ".")
}

// fromIO reports whether t is an interface of package io.
func fromIO(t types.Type) bool {
	named, ok := types.Unalias(t).(*types.Named)
	return ok && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == "io"
}

// value records v, which instr uses, as an entry if it is a function that takes a
// request.
func (s *summarizer) value(in string, v ssa.Value, instr ssa.Instruction) {
	var target *ssa.Function
	switch x := v.(type) {
	case *ssa.Function:
		target = x
	case *ssa.MakeClosure:
		target = x.Fn.(*ssa.Function)
	default:
		return
	}
	if !isRequest(target.Signature) {
		return
	}
	if bound, ok := instr.(*ssa.MakeClosure); ok && bound.Fn == v {
		return // the instruction that uses the literal or the method value shows where it goes, and the receiver
	}
	e := s.callAt(in, instr).entry(claim.FuncID(target), nil)
	s.follow(&e, v, instr)
	e.at = s.noteGift(v, instr)
	if target.Parent() != nil {
		for _, p := range engine.Frame(target).Params {
			e.Frame = append(e.Frame, root{Type: typeName(p.Type()), Of: s.names.value(p, launchOfUse(instr))})
		}
	} else if method, ok := target.Object().(*types.Func); ok {
		if recv := method.Signature().Recv(); recv != nil {
			if types.IsInterface(recv.Type()) {
				return
			}
			receiver := root{Type: typeName(recv.Type())}
			if bound, ok := v.(*ssa.MakeClosure); ok && len(bound.Bindings) == 1 {
				receiver.Of = s.names.value(bound.Bindings[0], launchOfUse(instr))
			}
			e.Func, e.Frame = s.methodID(method), []root{receiver}
		}
	}
	s.enter(e)
}

// noteValue records a function that the package uses as a value. A method
// value or a method expression stands for its method.
func (s *summarizer) noteValue(v ssa.Value) {
	switch x := v.(type) {
	case *ssa.Function:
		s.values[s.declared(x)] = true
	case *ssa.MakeClosure:
		s.values[s.declared(x.Fn.(*ssa.Function))] = true
	}
}

// declared returns the name of the function that fn stands for: the method of
// a wrapper, such as a method value, or fn itself.
func (s *summarizer) declared(fn *ssa.Function) string {
	if m, ok := fn.Object().(*types.Func); ok && isWrapper(fn) {
		return s.methodID(m)
	}
	return claim.FuncID(fn)
}

// isWrapper reports whether fn is a function that SSA makes to call a method:
// a method value, a method expression, or a promoted method.
func isWrapper(fn *ssa.Function) bool {
	for _, prefix := range []string{"thunk for ", "wrapper for ", "bound method wrapper for "} {
		if strings.HasPrefix(fn.Synthetic, prefix) {
			return true
		}
	}
	return false
}

// methodID names a method in the same way as claim.FuncID, also for a method of an
// instance of a generic type.
func (s *summarizer) methodID(m *types.Func) string {
	if fn := s.pkg.Prog.FuncValue(m.Origin()); fn != nil {
		return claim.FuncID(fn)
	}
	return m.Origin().FullName()
}

// hideHidden records the functions that a call of callee can run without a
// call that the summary shows: the method of a synthetic wrapper, and the
// methods of the type arguments of generic code.
func (s *summarizer) hideHidden(callee *ssa.Function) {
	if isWrapper(callee) {
		s.values[s.declared(callee)] = true
	}
	for _, t := range callee.TypeArgs() {
		s.hideMethods(t)
	}
}

// hideMethods records the methods of t and *t.
func (s *summarizer) hideMethods(t types.Type) {
	if types.IsInterface(t) {
		return
	}
	if _, isParam := t.(*types.TypeParam); isParam {
		return
	}
	all := []types.Type{t}
	if _, isPtr := t.Underlying().(*types.Pointer); !isPtr {
		all = append(all, types.NewPointer(t))
	}
	for _, x := range all {
		ms := s.pkg.Prog.MethodSets.MethodSet(x)
		for i := range ms.Len() {
			if m, ok := ms.At(i).Obj().(*types.Func); ok {
				s.values[s.methodID(m)] = true
			}
		}
	}
}

// initialization records the functions that the initial values of the package variables
// call or use as values. No FuncInfo shows the code of these values.
func (s *summarizer) initialization(init *ssa.Function) {
	s.dynamic(init)
	var ops []*ssa.Value
	for _, b := range init.Blocks {
		for _, instr := range b.Instrs {
			if box, ok := instr.(*ssa.MakeInterface); ok {
				s.record(box.X.Type())
			}
			call, isCall := instr.(ssa.CallInstruction)
			if isCall && call.Common().StaticCallee() != nil {
				// The init functions of this package and of its imports are no such call.
				if fn := s.declared(call.Common().StaticCallee()); !isInit(fn) {
					s.Initial = append(s.Initial, fn)
				}
			}
			ops = instr.Operands(ops[:0])
			for i, op := range ops {
				if !isCall || i > 0 {
					s.noteValue(*op)
				}
			}
		}
	}
}

// hide records what code that the summary skips can call: its callees and
// the functions that it uses as values.
func (s *summarizer) hide(fi *lockset.FuncInfo) {
	values := s.values
	s.values = s.tested
	defer func() { s.values = values }()
	for _, site := range fi.Calls {
		for _, callee := range site.Callees {
			s.values[s.declared(callee)] = true
			s.hideHidden(callee)
		}
	}
	var ops []*ssa.Value
	for _, b := range fi.Fn.Blocks {
		for _, instr := range b.Instrs {
			ops = instr.Operands(ops[:0])
			for _, op := range ops {
				s.noteValue(*op)
			}
		}
	}
}

// service records the methods of a gRPC service: RegisterStoreServer(s, impl)
// registers each method that the interface StoreServer has.
func (s *summarizer) service(in string, call ssa.CallInstruction) {
	c := call.Common()
	callee := c.StaticCallee()
	if callee == nil || callee.Signature.Recv() != nil || callee.Signature.Params().Len() != 2 || len(c.Args) != 2 ||
		!strings.HasPrefix(callee.Name(), "Register") || !strings.HasSuffix(callee.Name(), "Server") ||
		!strings.HasPrefix(types.TypeString(callee.Signature.Params().At(0).Type(), nil), "google.golang.org/grpc.") &&
			!strings.HasPrefix(types.TypeString(callee.Signature.Params().At(0).Type(), nil), "*google.golang.org/grpc.") {
		return
	}
	box, ok := c.Args[1].(*ssa.MakeInterface)
	if !ok {
		return
	}
	iface, ok := box.Type().Underlying().(*types.Interface)
	if !ok {
		return
	}
	for i := range iface.NumMethods() {
		sel := s.pkg.Prog.MethodSets.MethodSet(box.X.Type()).Lookup(iface.Method(i).Pkg(), iface.Method(i).Name())
		if sel != nil && len(sel.Index()) == 1 && ast.IsExported(sel.Obj().Name()) {
			e := s.callAt(in, call).entry(s.methodID(sel.Obj().(*types.Func)), []root{{Type: typeName(box.X.Type()), Of: s.names.value(box.X, launchOfUse(box))}})
			e.at = []int{s.note(call)}
			s.enter(e)
		}
	}
}

// connection records a handler that the code gives to http2.Server.ServeConn.
func (s *summarizer) connection(store *ssa.Store) {
	field, ok := store.Addr.(*ssa.FieldAddr)
	box, isBox := store.Val.(*ssa.MakeInterface)
	if ok && isBox && typeName(field.X.Type()) == "golang.org/x/net/http2.ServeConnOpts" {
		s.OneClient = append(s.OneClient, typeName(box.X.Type()))
	}
}

// typeName names the type of a shared object, or returns "" for a value that
// each run has for itself.
func typeName(t types.Type) string {
	if !claim.Refers(t) || isController(engine.Deref(t)) {
		return ""
	}
	return engine.TypeText(engine.Deref(t))
}

// isController reports whether t embeds the controller type of Beego, which
// makes a new controller for each request.
func isController(t types.Type) bool {
	st, ok := t.Underlying().(*types.Struct)
	if !ok {
		return false
	}
	for i := range st.NumFields() {
		f := st.Field(i)
		if !f.Embedded() {
			continue
		}
		if f.Name() == "Controller" && f.Pkg() != nil && strings.Contains(types.TypeString(f.Type(), nil), "/beego") || isController(f.Type()) {
			return true
		}
	}
	return false
}

// requestTypes are the types that a server makes for each request. A function
// that takes one, and that the code keeps as a value, is a request handler.
var requestTypes = map[string]bool{
	"*net/http.Request":                                           true,
	"*github.com/gin-gonic/gin.Context":                           true,
	"*github.com/hashicorp/vault/sdk/framework.FieldData":         true,
	"*github.com/valyala/fasthttp.RequestCtx":                     true,
	"github.com/labstack/echo.Context":                            true,
	"github.com/labstack/echo/v4.Context":                         true,
	"*github.com/labstack/echo/v5.Context":                        true,
	"*github.com/gofiber/fiber.Ctx":                               true,
	"*github.com/gofiber/fiber/v2.Ctx":                            true,
	"github.com/gofiber/fiber/v3.Ctx":                             true,
	"*github.com/modelcontextprotocol/go-sdk/mcp.CallToolRequest": true,
}

// isRequest reports whether a function has the parameters of a request
// handler. A function with only an *http.Request can be a client, such as
// the method RoundTrip.
func isRequest(sig *types.Signature) bool {
	request, writer := false, false
	for i := range sig.Params().Len() {
		name := types.TypeString(sig.Params().At(i).Type(), nil)
		if name == "net/http.ResponseWriter" {
			writer = true
		}
		if requestTypes[name] {
			request = true
			writer = writer || name != "*net/http.Request"
		}
	}
	return request && writer
}

// sorted returns the keys of a map in order.
func sorted[V any](m map[string]V) []string { return slices.Sorted(maps.Keys(m)) }
