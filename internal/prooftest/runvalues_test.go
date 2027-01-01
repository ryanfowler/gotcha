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
	checkPaths(t, slices.Concat(errorNameCases))
}
