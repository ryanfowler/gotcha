package security

import (
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// namesSecret matches the names of functions that make a text that nobody must guess.
	namesSecret = inspect.NameWords{Contains: inspect.Words("token secret password passwd apikey api_key sessionid session_id csrf credential")}
	// makesSecret matches the words for such a function, and not for example for a parser of tokens.
	makesSecret = inspect.NameWords{Contains: inspect.Words("gen create make new rand issue build")}
	// makesTestData matches names such as RandomPassword. They are normally next to RandomEmail and RandomOwner, and make data
	// for tests.
	makesTestData = inspect.NameWords{Starts: inspect.Words("random")}
	// writesToArgument matches the names of functions that write to the bytes or the buffer that they get.
	writesToArgument = inspect.NameWords{MatchCase: true, Starts: inspect.Words("Read Write Fprint")}
	randomPaths      = inspect.Words("math/rand (*math/rand.Rand)")
)

// CheckPredictableSecrets reports the functions that make a secret from random numbers with a seed that an attacker can
// guess:
//
//	rand.Seed(time.Now().UnixNano())
//	func newToken() string { ... b[i] = letters[rand.Intn(len(letters))] ... }
//
// The rule is silent if the package does not select a seed, because Go then uses a random seed.
func CheckPredictableSecrets(c *inspect.Checker) {
	var seeds, sources *ssa.Call // for the functions of the package math/rand, and for the methods of a rand.Rand
	record := func(_ *ssa.Function, call *ssa.Call, name string) {
		switch name {
		case "math/rand.Seed":
			seeds = call
		case "math/rand.NewSource":
			sources = call
		}
	}
	if c.Prog.SSA != nil && c.Prog.SSA.Pkg != nil {
		if init := c.Prog.SSA.Pkg.Func("init"); init != nil {
			inspect.AnyInstr(init, func(instr ssa.Instruction) bool {
				if call, ok := instr.(*ssa.Call); ok && inspect.CalleeName(call) != "" && !c.Skip(call.Pos()) {
					record(init, call, inspect.CalleeName(call))
				}
				return false
			})
		}
	}
	c.EachNamedCall(record)
	if seeds == nil && sources == nil {
		return
	}
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) || fn.Object() == nil || !namesSecret.Matches(fn.Name()) || !makesSecret.Matches(fn.Name()) || makesTestData.Matches(fn.Name()) || isForTests(c, fn, fn.Pos()) {
			continue
		}
		random := randomResult(fn, 0)
		if random == nil {
			continue
		}
		seed := seeds
		if strings.HasPrefix(inspect.CalleeName(random), "(") {
			seed = sources
		}
		if seed == nil {
			continue
		}
		c.Emit(fn, report.RulePredictableSecret, random.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"an attacker can guess this secret",
			"the function "+fn.Name()+" makes its result with math/rand, and the package selects the seed, so an attacker who guesses the seed knows each result; use crypto/rand",
			[]report.Evidence{
				{Pos: seed.Pos(), Label: "the code selects the seed here"},
				{Pos: random.Pos(), Label: "the result contains this random number", Kind: report.StepConflict},
			})
	}
}

// randomResult returns a call of math/rand that has an effect on a text or on bytes that fn returns, or nil.
func randomResult(fn *ssa.Function, depth int) (random *ssa.Call) {
	seen := make(map[ssa.Value]bool)
	var visit func(v ssa.Value)
	visit = func(v ssa.Value) {
		if v == nil || seen[v] || random != nil {
			return
		}
		seen[v] = true
		instr, ok := v.(ssa.Instruction)
		if !ok {
			return
		}
		if call, ok := v.(*ssa.Call); ok {
			name := inspect.CalleeName(call)
			if owner, _ := inspect.SplitName(name); slices.Contains(randomPaths, owner) && !strings.HasPrefix(name, "math/rand.New") {
				random = call
				return
			}
			if callee := call.Call.StaticCallee(); callee != nil && callee.Pkg == fn.Pkg && depth < 2 {
				if random = randomResult(callee, depth+1); random != nil {
					return
				}
			}
		}
		for _, operand := range instr.Operands(nil) {
			visit(*operand)
		}
		if refs := v.Referrers(); refs != nil {
			for _, ref := range *refs {
				switch x := ref.(type) {
				case *ssa.IndexAddr: // the code fills the bytes
					visitStores(x, visit)
				case *ssa.Store:
					if x.Addr == v {
						visit(x.Val)
					}
				case *ssa.Call: // strings.Builder.WriteByte, or rand.Read
					if callee := inspect.CalleeOf(&x.Call); callee != nil && writesToArgument.Matches(callee.Name()) {
						visit(x)
					}
				}
			}
		}
	}
	for _, block := range fn.Blocks {
		result, ok := block.Instrs[len(block.Instrs)-1].(*ssa.Return)
		if !ok || len(result.Results) == 0 || !inspect.IsString(result.Results[0].Type()) && !inspect.IsBytes(result.Results[0].Type()) {
			continue
		}
		visit(result.Results[0])
	}
	return random
}

// visitStores calls visit for each value that the code stores at addr.
func visitStores(addr *ssa.IndexAddr, visit func(ssa.Value)) {
	for _, ref := range *addr.Referrers() {
		if store, ok := ref.(*ssa.Store); ok && store.Addr == ssa.Value(addr) {
			visit(store.Val)
		}
	}
}
