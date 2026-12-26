package security

import (
	"cmp"
	"go/token"
	"go/types"
	"go/version"
	"path"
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
	// makesText matches the packages whose functions only change the form of a text or a number.
	makesText = inspect.Words("fmt strings strconv bytes encoding/hex encoding/base64 encoding/base32 encoding/binary crypto/md5 crypto/sha1 crypto/sha256 crypto/sha512 math")
	// isRandom matches the names of packages and functions that give random numbers without a seed that an attacker can
	// guess, or that add a proof to a text.
	isRandom = inspect.NameWords{Contains: inspect.Words("crypto/rand crypto/hmac uuid nanoid ulid")}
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
		r := &randomTexts{pass: pass, imported: make(map[string]facts.GuessableText), results: make(map[*ssa.Function]*guess)}
		r.findSeeds(prog)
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
			if g := r.result(fn); g != nil {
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

// randomTexts tells which values an attacker can guess, because they contain a random number with a known seed.
type randomTexts struct {
	pass *analysis.Pass
	// seed is a call that selects the seed for the functions of the package math/rand, and source is a call that makes the
	// source of a rand.Rand. They are nil if an attacker cannot guess the seed.
	seed, source *ssa.Call
	imported     map[string]facts.GuessableText // the functions of the packages that this package imports
	results      map[*ssa.Function]*guess       // the results of the method result; nil also while it runs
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
	for _, fn := range funcs {
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			call, ok := instr.(*ssa.Call)
			if !ok {
				return false
			}
			switch inspect.CalleeName(call) {
			case "math/rand.Seed":
				if r.usesSeed() && canGuess(call.Call.Args) {
					r.seed = call
				}
			case "math/rand.NewSource", "math/rand/v2.NewPCG":
				if canGuess(call.Call.Args) {
					r.source = call
				}
			}
			return false
		})
	}
}

// usesSeed reports whether rand.Seed has an effect. A program of Go 1.24 or later ignores it.
func (r *randomTexts) usesSeed() bool {
	language := r.pass.Pkg.GoVersion()
	return language == "" || version.Compare(language, "go1.24") < 0
}

// canGuess reports whether an attacker can guess all the values, because they are constants or come from the time.
func canGuess(values []ssa.Value) bool {
	for _, v := range values {
		switch x := engine.Origin(v).(type) {
		case *ssa.Const:
		case *ssa.Convert:
			if !canGuess([]ssa.Value{x.X}) {
				return false
			}
		case *ssa.BinOp:
			if !canGuess([]ssa.Value{x.X, x.Y}) {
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

// result returns the reason why an attacker can guess the first result of fn, or nil.
func (r *randomTexts) result(fn *ssa.Function) *guess {
	if found, ok := r.results[fn]; ok {
		return found
	}
	r.results[fn] = nil
	if results := fn.Signature.Results(); results.Len() == 0 || !isTextOrNumber(results.At(0).Type()) {
		return nil
	}
	var returned []ssa.Value
	for _, block := range fn.Blocks {
		if ret, ok := block.Instrs[len(block.Instrs)-1].(*ssa.Return); ok {
			returned = append(returned, engine.ReturnedValue(ret, 0))
		}
	}
	found := r.of(returned...)
	if found != nil && makesSecretText(fn) && !found.named {
		named := *found
		named.named = true
		found = &named
	}
	r.results[fn] = found
	return found
}

func isTextOrNumber(t types.Type) bool {
	return inspect.IsBytes(t) || inspect.IsBasic(t, types.IsString|types.IsInteger)
}

// of returns the reason why an attacker can guess one of the values, or nil. The result is also nil if the values contain
// random data that nobody can guess.
func (r *randomTexts) of(values ...ssa.Value) *guess {
	s := textSearch{texts: r, seen: make(map[ssa.Value]bool), written: make(map[ssa.Value]bool)}
	for _, v := range values {
		s.visit(v)
	}
	if s.safe {
		return nil
	}
	return s.found
}

// A textSearch follows a value back to the random numbers in it.
type textSearch struct {
	texts *randomTexts
	// seen has the values of visit, and written the values of writes.
	seen, written map[ssa.Value]bool
	found         *guess
	safe          bool // the value also contains random data that nobody can guess
}

func (s *textSearch) visit(v ssa.Value) {
	if v == nil {
		return
	}
	v = engine.Origin(v)
	if s.seen[v] || s.safe {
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
		random(r.source, false)
	case isRandom.Matches(name) || slices.ContainsFunc(call.Call.Args, isRandomReader):
		s.safe = true
	case imported:
		if !text.Global || r.usesSeed() {
			s.add(&guess{random: call, at: text.At, global: text.Global, named: text.Named})
		}
	case callee.Pkg() == r.pass.Pkg:
		if fn := call.Call.StaticCallee(); fn != nil {
			if g := r.result(fn); g != nil {
				s.add(g)
			}
		}
	case callee.Pkg() != nil && slices.Contains(makesText, callee.Pkg().Path()):
		s.visitAll(call.Call.Args)
		if values, ok := inspect.VariadicArgs(&call.Call); ok {
			s.visitAll(values)
		}
	}
}

func (s *textSearch) visitAll(values []ssa.Value) {
	for _, v := range values {
		s.visit(v)
	}
}

func (s *textSearch) add(g *guess) {
	if s.found == nil || g.named && !s.found.named {
		s.found = g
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
