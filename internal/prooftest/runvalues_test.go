package prooftest

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// keepsLock returns a case with a function that gets the lock, and that returns without an unlock if the condition is true for the argument.
// shows is "" if the condition is false for each argument of the type. code has more declarations.
func keepsLock(name, shows, typ, argument, condition, code string) pathCase {
	return pathCase{name: name, rule: report.RuleMissingUnlock, shows: shows, code: `
type Store struct {
	mu sync.Mutex
	n  int
}

func demo() {
	s := &Store{}
	for range 2 {
		s.Set(` + argument + `)
	}
}

func (s *Store) Set(v ` + typ + `) {
	s.mu.Lock()
	if ` + condition + ` {
		return
	}
	s.n++
	s.mu.Unlock()
}
` + code}
}

// noFinding returns the case for code that has no finding.
func noFinding(tc pathCase) pathCase {
	tc.rule = ""
	return tc
}

// errorNameCases have a package variable with the error of a different variable. The answer must not depend on the variable that gotcha examines
// first. gotcha trusts a name such as errFirst, thus the names are different.
var errorNameCases = []pathCase{
	keepsLock("errornames", "deadlock", "int", "1", "failure0 != nil", failureNames(20)),
	noFinding(keepsLock("errornamesnone", "", "int", "1", "thirdFailure != nil", `
var (
	thirdFailure  = secondFailure
	secondFailure = firstFailure
	firstFailure  error
)
`)),
	keepsLock("errornamesreset", "", "int", "1", "thirdFailure != nil", `
var (
	thirdFailure  = secondFailure
	secondFailure = firstFailure
	firstFailure  = errors.New("first")
)

func init() { secondFailure, thirdFailure = nil, nil }
`),
}

// aliasCases use one type with two names.
var aliasCases = []pathCase{
	unproven(keepsLock("aliasconstant", "deadlock", "any", "Mode(1)", "v == Mode(1) && v == ModeAlias(1)", modes)),
	noFinding(keepsLock("aliasconstantnot", "", "any", "Mode(1)", "v == Mode(1) && v != ModeAlias(1)", modes)),
	noFinding(keepsLock("aliasother", "", "any", "Mode(1)", "v == ModeAlias(1) && v == 1", modes)),
	unproven(keepsLock("aliasgeneric", "deadlock", "any", "ID[[]Mode](1)", "v == ID[[]Mode](1) && v == IDAlias[[]ModeAlias](1)", modes)),
	noFinding(keepsLock("aliasgenericnot", "", "any", "ID[[]Mode](1)", "v == ID[[]Mode](1) && v != IDAlias[[]ModeAlias](1)", modes)),
	// The package calls the function only with false.
	handler("aliashandler", "func(ModeAlias, bool)", "_ Mode, on bool"),
	handler("aliashandlerlist", "func([]ModeAlias, bool)", "_ []Mode, on bool"),
	handler("aliashandlernames", "func(mode Mode, stop bool)", "_ Mode, on bool"),
}

const modes = `
type Mode int
type ModeAlias = Mode
type ID[T any] int
type IDAlias[T any] = ID[T]
`

// handler returns a case that calls a function with the parameters params through a field of the type typ.
func handler(name, typ, params string) pathCase {
	return pathCase{name: name, rule: report.RuleMissingUnlock, code: modes + `
type server struct {
	mu     sync.Mutex
	n      int
	handle ` + typ + `
}

var all = &server{}

func demo() {
	all.handle = handle
	all.run()
	all.run()
}

func (s *server) run() {
	var mode ` + strings.Split(strings.Fields(params)[1], ",")[0] + `
	s.handle(mode, false)
}

func handle(` + params + `) {
	all.mu.Lock()
	if on {
		return
	}
	all.n++
	all.mu.Unlock()
}
`}
}

// sumCases have a condition about a sum with a constant, which can be too large or too small for its type.
var sumCases = []pathCase{
	noFinding(keepsLock("sumlargestint64", "", "int64", "math.MaxInt64", "v+1 > math.MaxInt64", "")),
	noFinding(keepsLock("sumlargestint", "", "int", "math.MaxInt", "v+1 > math.MaxInt", "")),
	noFinding(keepsLock("sumlargestuint64", "", "uint64", "math.MaxUint64", "v+1 > math.MaxUint64", "")),
	noFinding(keepsLock("sumlargestuint8", "", "uint8", "255", "v+1 > 255", "")),
	noFinding(keepsLock("sumsmallestint64", "", "int64", "math.MinInt64", "v-1 < math.MinInt64", "")),
	noFinding(keepsLock("sumsmallestuint", "", "uint", "0", "v-1 < 0", "")),
	keepsLock("sumusual", "deadlock", "int", "7", "v+1 > 5", ""),
	keepsLock("sumusualuint8", "deadlock", "uint8", "7", "v+1 > 5", ""),
	keepsLock("sumnext", "deadlock", "uint8", "255", "v+1 == 0", ""),
	keepsLock("sumnextint64", "deadlock", "int64", "math.MaxInt64", "v+1 == math.MinInt64", ""),
	keepsLock("sumbefore", "deadlock", "uint64", "0", "v-1 == math.MaxUint64", ""),
	unproven(keepsLock("sumoverflow", "deadlock", "int", "math.MaxInt", "v+1 < v", "")),
}

// lengthSumCases have a condition about the sum of a length and a constant. No list is so long that the sum is too large.
var lengthSumCases = []pathCase{
	noFinding(keepsLock("lengthsumnegative", "", "[]int", "nil", "len(v)+1 < 0", "")),
	noFinding(keepsLock("lengthsumsmallest", "", "[]byte", "nil", "len(v)+1 == math.MinInt", "")),
	noFinding(keepsLock("lengthsumtext", "", "string", `"a"`, "len(v)+100 < 0", "")),
	noFinding(keepsLock("lengthsumconverted", "", "[]int", "nil", "uint64(len(v))+1 == 1<<63", "")),
	noFinding(keepsLock("lengthsumargument", "", "[]int", "nil", "isNegative(len(v))", "func isNegative(n int) bool { return n+1 < 0 }")),
	unproven(keepsLock("lengthsumcap", "", "[]int", "nil", "cap(v)+1 < 0", "")),
	unproven(keepsLock("lengthsumcount", "", "string", `"a"`, `strings.Count(v, "a")+1 < 0`, "")),
	keepsLock("lengthsumusual", "deadlock", "[]int", "make([]int, 9)", "len(v)+1 > 5", ""),
	keepsLock("lengthsumempty", "deadlock", "[]int", "nil", "len(v)-1 < 0", ""),
	keepsLock("lengthsumunsigned", "deadlock", "[]int", "nil", "uint64(len(v))-1 == math.MaxUint64", ""),
	keepsLock("lengthlimit", "deadlock", "[]int", "make([]int, 9)", "len(v) > limit", "var limit = 7"),
}

// limitCases have two conditions about a field with numbers larger than each int64.
var limitCases = []pathCase{
	limitCase("limitboth", "", "math.MaxInt64+1", "s.N > math.MaxInt64 && s.N <= math.MaxInt64"),
	limitCase("limitbothequal", "", "math.MaxInt64", "s.N == math.MaxInt64 && s.N > math.MaxInt64"),
	limitCase("limitlargest", "deadlock", "math.MaxUint64-1", "s.N > math.MaxInt64 && s.N < math.MaxUint64"),
	limitCase("limitexact", "deadlock", "math.MaxInt64", "s.N >= math.MaxInt64 && s.N <= math.MaxInt64"),
}

func limitCase(name, shows, number, condition string) pathCase {
	return pathCase{name: name, rule: report.RuleMissingUnlock, shows: shows, code: `
type Store struct {
	mu sync.Mutex
	N  uint64
}

func demo() {
	s := &Store{N: ` + number + `}
	s.Run()
	s.Run()
}

func (s *Store) Run() {
	s.mu.Lock()
	if ` + condition + ` {
		return
	}
	s.N = 1
	s.mu.Unlock()
}
`}
}

// failureNames declares failure0, which has the error of failure1, and so on. Only the last one has its own error.
func failureNames(n int) string {
	var code strings.Builder
	for i := range n {
		fmt.Fprintf(&code, "var failure%d = failure%d\n", i, i+1)
	}
	fmt.Fprintf(&code, "var failure%d = errors.New(\"last\")\n", n)
	return code.String()
}

// TestRunValues is TestPathsOccur for the values that one run can have.
func TestRunValues(t *testing.T) {
	t.Parallel()
	checkPaths(t, slices.Concat(errorNameCases, aliasCases, sumCases, lengthSumCases, limitCases))
}
