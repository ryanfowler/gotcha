// Package inspect answers questions about the code of one package for the rules of module leaks: the
// facts that hold on a path, the release of a resource, the origin and the uses of a value, and the names
// of functions. It has no rules.
//
// The SSA form has no path after a call that never returns, such as log.Fatal; see engine.NoReturnAnalyzer. A search
// for a path thus needs no test for such a call.
//
// A Checker holds the package that an analysis examines, and collects the findings. The rules are functions
// that get a Checker.
package inspect
