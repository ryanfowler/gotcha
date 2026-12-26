package races_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/races"
)

func TestAnalyzerDoesNotNeedSyntax(t *testing.T) {
	if engine.NeedsSyntax(races.Analyzer) {
		t.Fatal("races.Analyzer must not require engine.Syntax")
	}
	dep := races.NewAnalyzer(races.Config{FactsOnly: true})
	if engine.NeedsSyntax(dep) {
		t.Fatal("FactsOnly races analyzer must not require engine.Syntax")
	}
	for _, req := range dep.Requires {
		if req.Name == "gotcharacessyntax" {
			t.Fatal("FactsOnly races analyzer must not require gotcharacessyntax")
		}
	}
}
