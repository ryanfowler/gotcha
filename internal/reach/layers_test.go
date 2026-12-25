package reach

import (
	"go/build"
	"slices"
	"testing"
)

// TestAnalyzersDoNotUseReach checks the direction of the dependencies. The packages locks
// and races examine one package of a program, and give claims to package reach, which
// examines the whole program. What they have in common is in package engine.
func TestAnalyzersDoNotUseReach(t *testing.T) {
	for _, dir := range []string{"../engine", "../lockset", "../locks", "../races"} {
		pkg, err := build.ImportDir(dir, 0)
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(pkg.Imports, "github.com/ryanfowler/gotcha/internal/reach") {
			t.Errorf("%s imports package reach", dir)
		}
	}
}
