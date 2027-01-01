package security

import (
	"cmp"
	"go/token"
	"go/types"
	"go/version"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
)

var (
	// randomFuncs and randomMethods have the owners of the functions that give random numbers which follow from a seed.
	randomFuncs   = inspect.Words("math/rand math/rand/v2")
	randomMethods = inspect.Words("(*math/rand.Rand) (*math/rand/v2.Rand)")
	// writesToArgument matches the names of functions that write to the bytes or the buffer that they get.
	writesToArgument = inspect.NameWords{MatchCase: true, Starts: inspect.Words("Read Write Fprint Put")}
	// makesText has the packages whose functions calculate their result only from their arguments.
	makesText = inspect.Words("fmt strings strconv bytes encoding/hex encoding/base64 encoding/base32 encoding/binary crypto/md5 crypto/sha1 crypto/sha256 crypto/sha512 math")
	// addsSafeData matches the names of packages and functions that give data which nobody can guess.
	addsSafeData = inspect.NameWords{Contains: inspect.Words("crypto/rand crypto/hmac uuid nanoid ulid")}
)

// RandomAnalyzer finds the functions that make their result from random numbers with a seed that an attacker can guess:
//
//	func init() { rand.Seed(time.Now().UnixNano()) }
//	func RandomString(n int) string { ... b[i] = letters[rand.Intn(len(letters))] ... }
//
// It exports them as a fact, so that the rule also knows the functions of other packages.
var RandomAnalyzer = &analysis.Analyzer{
	Name:       "gotcharandomtexts",
	Doc:        "finds the functions with a random result that an attacker can guess",
	Requires:   []*analysis.Analyzer{engine.Analyzer},
	FactTypes:  []analysis.Fact{new(facts.GuessableTexts)},
	ResultType: reflect.TypeFor[*randomTexts](),
	Run: func(pass *analysis.Pass) (any, error) {
		prog := pass.ResultOf[engine.Analyzer].(*engine.Program)
		r := &randomTexts{pass: pass, imported: make(map[string]facts.GuessableText), results: make(map[*ssa.Function]textOrigin)}
		if slices.ContainsFunc(pass.Pkg.Imports(), func(pkg *types.Package) bool { return slices.Contains(randomFuncs, pkg.Path()) }) {
			r.findSeeds(prog)
		}
		for _, pkg := range pass.Pkg.Imports() {
			fact := new(facts.GuessableTexts)
			if pass.ImportPackageFact(pkg, fact) {
				for _, text := range fact.Funcs {
					r.imported[text.Func] = text
				}
			}
		}
		if r.none() {
			return r, nil
		}
		fact := new(facts.GuessableTexts)
		for _, fn := range prog.Funcs {
			obj, ok := fn.Object().(*types.Func)
			if !ok || !obj.Exported() {
				continue
			}
			if g := r.result(fn).guess; g != nil {
				fact.Funcs = append(fact.Funcs, facts.GuessableText{Func: obj.FullName(), At: r.at(g), Global: g.global, Named: g.named})
			}
		}
		if len(fact.Funcs) > 0 {
			slices.SortFunc(fact.Funcs, func(a, b facts.GuessableText) int { return cmp.Compare(a.Func, b.Func) })
			pass.ExportPackageFact(fact)
		}
		return r, nil
	},
}

// RandomMayExportFacts reports whether pkg could possibly export a
// GuessableTexts package fact.
func RandomMayExportFacts(pkg *types.Package, pkgFacts func() []analysis.PackageFact) bool {
	if slices.ContainsFunc(pkg.Imports(), func(imp *types.Package) bool { return slices.Contains(randomFuncs, imp.Path()) }) {
		return true
	}
	if pkgFacts == nil {
		return false
	}
	for _, f := range pkgFacts() {
		if gt, ok := f.Fact.(*facts.GuessableTexts); ok && len(gt.Funcs) > 0 && slices.Contains(pkg.Imports(), f.Package) {
			return true
		}
	}
	return false
}

// randomTexts tells which values an attacker can guess, because they contain a random number with a known seed.
type randomTexts struct {
	pass *analysis.Pass
	// seed is a call that selects the seed for the functions of the package math/rand, and source is a call that makes the
	// source of a rand.Rand. They are nil if an attacker cannot guess the seed.
	seed, source *ssa.Call
	imported     map[string]facts.GuessableText // the functions of the packages that this package imports
	// results has the results of the method result. The entry is empty while the method runs, so the result for functions
	// that call each other can be incomplete.
	results map[*ssa.Function]textOrigin
}

// textOrigin tells what random data a value contains.
type textOrigin struct {
	guess *guess // the data that an attacker can guess, or nil
	safe  bool   // the value also contains data that nobody can guess; guess is then nil
}

// A guess is a reason why an attacker can guess a value.
type guess struct {
	random *ssa.Call // gives the random number; it can be a call of a function of a different package
	seed   *ssa.Call // selects the seed; nil if a different package does this
	at     string    // the place of the random number in a different package, or ""
	global bool      // see facts.GuessableText
	named  bool      // see facts.GuessableText
}

// none reports whether there are no such values in the package.
func (r *randomTexts) none() bool { return r.seed == nil && r.source == nil && len(r.imported) == 0 }

func (r *randomTexts) at(g *guess) string {
	if g.at != "" {
		return g.at
	}
	return path.Base(r.pass.Pkg.Path()) + "/" + inspect.ShortPosition(r.pass.Fset.Position(g.random.Pos()))
}

func (r *randomTexts) findSeeds(prog *engine.Program) {
	funcs := prog.Funcs
	if init := prog.SSA.Pkg.Func("init"); init != nil {
		funcs = append(slices.Clip(funcs), init)
	}
	safeSource := false
	for _, fn := range funcs {
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			call, ok := instr.(*ssa.Call)
			if !ok || r.isForTests(call.Pos()) {
				return false
			}
			switch {
			case engine.FuncIs(engine.CalleeOf(&call.Call), "math/rand.Seed"):
				if r.seed == nil && r.usesSeed() && canGuess(call.Call.Args) {
					r.seed = call
				}
			case makesSource(call):
				if !canGuess(call.Call.Args) {
					safeSource = true
				} else if r.source == nil {
					r.source = call
				}
			}
			return false
		})
	}
	if safeSource {
		r.source = nil // it is not known which of the sources a rand.Rand uses
	}
}

// makesSource reports whether call makes a source for a rand.Rand from a seed.
func makesSource(call *ssa.Call) bool {
	return engine.FuncIs(engine.CalleeOf(&call.Call), "math/rand.NewSource", "math/rand/v2.NewPCG")
}

func (r *randomTexts) isForTests(pos token.Pos) bool {
	file := strings.TrimSuffix(filepath.Base(r.pass.Fset.Position(pos).Filename), ".go")
	return isTestTool.Matches(file) || inspect.IsTestPackage(file)
}

// sourceOf returns the call that makes the source of random, a rand.Rand, if an attacker can guess the seed.
func (r *randomTexts) sourceOf(random ssa.Value) *ssa.Call {
	made, ok := engine.Origin(random).(*ssa.Call)
	if ok && engine.FuncIs(engine.CalleeOf(&made.Call), "math/rand.New", "math/rand/v2.New") {
		if source, ok := engine.Origin(inspect.Unconverted(made.Call.Args[0])).(*ssa.Call); ok && makesSource(source) {
			if canGuess(source.Call.Args) {
				return source
			}
			return nil
		}
	}
	return r.source
}

// usesSeed reports whether rand.Seed has an effect. A program of Go 1.24 or later ignores it.
func (r *randomTexts) usesSeed() bool {
	language := r.pass.Pkg.GoVersion()
	return language == "" || version.Compare(language, "go1.24") < 0
}

// canGuess reports whether an attacker can guess all the values, because they are constants, or come from the time or from
// the ID of the process.
func canGuess(values []ssa.Value) bool { return canGuessSeen(values, make(map[ssa.Value]bool)) }

// canGuessSeen is canGuess. seen has the values that the search already examined. The first value that is not known ends the search.
func canGuessSeen(values []ssa.Value, seen map[ssa.Value]bool) bool {
	for _, v := range values {
		if seen[v] {
			continue
		}
		seen[v] = true
		switch x := engine.Origin(v).(type) {
		case *ssa.Const:
		case *ssa.Convert:
			if !canGuessSeen([]ssa.Value{x.X}, seen) {
				return false
			}
		case *ssa.BinOp:
			if !canGuessSeen([]ssa.Value{x.X, x.Y}, seen) {
				return false
			}
		case *ssa.Call:
			if name := inspect.CalleeName(x); name != "os.Getpid" && !strings.HasPrefix(name, "(time.Time).") {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// result returns the origin of the first result of fn.
func (r *randomTexts) result(fn *ssa.Function) textOrigin {
	if found, ok := r.results[fn]; ok {
		return found
	}
	r.results[fn] = textOrigin{}
	if results := fn.Signature.Results(); results.Len() == 0 || !isTextOrNumber(results.At(0).Type()) {
		return textOrigin{}
	}
	var returned []ssa.Value
	engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		if ret, ok := instr.(*ssa.Return); ok {
			returned = append(returned, engine.ReturnedValue(ret, 0))
		}
		return false
	})
	found := r.originOf(returned...)
	if g := found.guess; g != nil && makesSecretText(fn) && !g.named {
		named := *g
		named.named = true
		found.guess = &named
	}
	r.results[fn] = found
	return found
}

func isTextOrNumber(t types.Type) bool {
	return !inspect.TypeIs(t, "time.Duration") && (inspect.IsBytes(t) || inspect.IsBasic(t, types.IsString|types.IsInteger))
}

// originOf returns the origin of the values together.
func (r *randomTexts) originOf(values ...ssa.Value) textOrigin {
	s := textSearch{texts: r, seen: make(map[ssa.Value]bool), written: make(map[ssa.Value]bool)}
	s.visitAll(values)
	if s.found.safe {
		return textOrigin{safe: true}
	}
	return s.found
}

// A textSearch follows a value back to the random numbers in it.
type textSearch struct {
	texts *randomTexts
	// seen has the values of visit, and written the values of writes.
	seen, written map[ssa.Value]bool
	found         textOrigin
}

func (s *textSearch) visit(v ssa.Value) {
	if v == nil {
		return
	}
	v = engine.Origin(v)
	if s.seen[v] || s.found.safe {
		return
	}
	s.seen[v] = true
	switch x := v.(type) {
	case *ssa.Call:
		s.call(x)
	case *ssa.Extract:
		if x.Index == 0 {
			s.visit(x.Tuple)
		}
	case *ssa.Phi:
		for _, edge := range x.Edges {
			s.visit(edge)
		}
	case *ssa.BinOp:
		s.visit(x.X)
		s.visit(x.Y)
	case *ssa.UnOp:
		if x.Op == token.MUL {
			s.address(x.X)
		} else {
			s.visit(x.X)
		}
	case *ssa.Convert:
		s.visit(x.X)
	case *ssa.ChangeType:
		s.visit(x.X)
	case *ssa.MakeInterface:
		s.visit(x.X)
	case *ssa.Slice:
		s.visit(x.X)
	case *ssa.Index:
		s.visit(x.X)
		s.visit(x.Index)
	case *ssa.Lookup:
		s.visit(x.Index)
	case *ssa.Alloc, *ssa.MakeSlice:
		s.writes(v)
	}
}

// address visits the values at addr.
func (s *textSearch) address(addr ssa.Value) {
	if element, ok := addr.(*ssa.IndexAddr); ok {
		s.visit(element.Index)
		s.visit(element.X)
		return
	}
	s.visit(addr) // a local variable
}

// writes visits the values that the code writes to made, a local variable or the elements of a slice.
func (s *textSearch) writes(made ssa.Value) {
	if s.written[made] {
		return
	}
	s.written[made] = true
	for _, ref := range *made.Referrers() {
		switch x := ref.(type) {
		case *ssa.IndexAddr:
			for _, use := range *x.Referrers() {
				if store, ok := use.(*ssa.Store); ok && store.Addr == ssa.Value(x) {
					s.visit(store.Val)
				}
			}
		case *ssa.Store:
			if x.Addr == made {
				s.visit(x.Val)
			}
		case *ssa.Slice: // rand.Read(id[:])
			s.writes(x)
		case *ssa.MakeInterface: // fmt.Fprintf(&text, "%d", number)
			s.writes(x)
		case *ssa.Call: // rand.Read(id), or text.WriteByte(letter)
			if callee := engine.CalleeOf(&x.Call); callee != nil && writesToArgument.Matches(callee.Name()) {
				s.call(x)
			}
		}
	}
}

func (s *textSearch) call(call *ssa.Call) {
	callee := engine.CalleeOf(&call.Call)
	if callee == nil {
		if inspect.IsBuiltin(&call.Call, "append") {
			s.visitAll(call.Call.Args)
		}
		return
	}
	r := s.texts
	name := callee.FullName()
	owner, _ := engine.SplitName(name)
	random := func(seed *ssa.Call, global bool) {
		if seed != nil {
			s.add(&guess{random: call, seed: seed, global: global})
		}
	}
	text, imported := r.imported[name]
	switch {
	case slices.Contains(randomFuncs, owner):
		random(r.seed, true)
	case slices.Contains(randomMethods, owner):
		random(r.sourceOf(call.Call.Args[0]), false)
	case addsSafeData.Matches(name) || slices.ContainsFunc(call.Call.Args, isRandomReader):
		s.found.safe = true
	case imported:
		if !text.Global || r.usesSeed() {
			s.add(&guess{random: call, at: text.At, global: text.Global, named: text.Named})
		}
	case callee.Pkg() == r.pass.Pkg:
		if fn := call.Call.StaticCallee(); fn != nil {
			called := r.result(fn)
			s.found.safe = s.found.safe || called.safe
			if called.guess != nil {
				s.add(called.guess)
			}
		}
	case callee.Pkg() != nil && slices.Contains(makesText, callee.Pkg().Path()):
		s.visitAll(inspect.ArgsOf(&call.Call))
	}
}

func (s *textSearch) visitAll(values []ssa.Value) {
	for _, v := range values {
		s.visit(v)
	}
}

func (s *textSearch) add(g *guess) {
	if s.found.guess == nil || g.named && !s.found.guess.named {
		s.found.guess = g
	}
}

// isRandomReader reports whether v is the reader of crypto/rand.
func isRandomReader(v ssa.Value) bool {
	load, ok := inspect.Unconverted(v).(*ssa.UnOp)
	if !ok {
		return false
	}
	variable, ok := load.X.(*ssa.Global)
	return ok && variable.Pkg != nil && variable.Pkg.Pkg.Path() == "crypto/rand"
}
