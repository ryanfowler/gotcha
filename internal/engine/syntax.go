package engine

import (
	"slices"

	"golang.org/x/tools/go/analysis"
)

// Syntax is a requirement without a result. An analyzer that reads the fields Files
// or TypesInfo of its pass must have Syntax in Requires. The drivers of gotcha
// leave these fields empty for all other analyzers, so that they can free the
// syntax trees of a package before slow analyzers run.
var Syntax = &analysis.Analyzer{
	Name: "gotchasyntax",
	Doc:  "tells the driver that an analyzer needs the syntax trees of a package",
	Run:  func(*analysis.Pass) (any, error) { return nil, nil },
}

// NeedsSyntax reports whether a reads the syntax trees of a package.
func NeedsSyntax(a *analysis.Analyzer) bool { return slices.Contains(a.Requires, Syntax) }
