// Package inspect answers questions about the code of one package for the rules of module leaks: the
// facts that hold on a path, the release of a resource, the origin and the uses of a value, and the names
// of functions. It has no rules.
//
// A Checker holds the package that an analysis examines, and collects the findings. The rules are functions
// that get a Checker.
package inspect
