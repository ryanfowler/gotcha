package reach

import (
	"go/build"
	"go/parser"
	"go/token"
	"slices"
	"strconv"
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

// TestProgramUsesOnlySummaries checks the border between the two halves of the package. The
// code for the whole program gets only data, because a cache can supply the summaries. Thus
// it has no use for the packages that describe the code of one package.
func TestProgramUsesOnlySummaries(t *testing.T) {
	banned := []string{
		"go/ast", "go/token", "go/types", "golang.org/x/tools/go/analysis", "golang.org/x/tools/go/ssa",
		"github.com/ryanfowler/gotcha/internal/facts", "github.com/ryanfowler/gotcha/internal/lockset",
	}
	for _, name := range []string{"summary.go", "path.go", "intern.go", "program.go", "overlap.go", "phases.go", "walk.go", "support.go", "client.go", "private.go", "repeat.go", "request_race.go", "lock_order.go"} {
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range file.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			// client.go needs only token.IsExported, which examines a name.
			if slices.Contains(banned, path) && (name != "client.go" || path != "go/token") {
				t.Errorf("%s imports %s", name, path)
			}
		}
	}
}
