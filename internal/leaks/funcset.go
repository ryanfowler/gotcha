package leaks

import (
	"go/types"
	"slices"
	"strings"
)

// A funcSet is a set of functions and methods.
type funcSet struct {
	names     map[string][]string // the names by owner, as in newFuncSet
	versioned []versionedOwner
	last      []string // all names of functions, without their owners
}

// A versionedOwner is an owner whose package can have any major version. The version is between
// the two parts of the owner.
type versionedOwner struct {
	before, after string
	names         []string
}

// anyVersion stands in an owner for any major version, such as /v4, and also for no version.
const anyVersion = "/v*"

// newFuncSet returns the set of the given functions. A key has the owners: packages, such as
// "net/http", or receivers, such as "(*net/http.Client)". The value has the names of the functions.
// Spaces separate the owners and the names. An owner can contain anyVersion. A name with the end
// "*" stands for all names with this start.
func newFuncSet(functions map[string]string) funcSet {
	s := funcSet{names: make(map[string][]string)}
	for owners, list := range functions {
		names := strings.Fields(list)
		s.last = append(s.last, names...)
		for owner := range strings.FieldsSeq(owners) {
			if before, after, ok := strings.Cut(owner, anyVersion); ok {
				s.versioned = append(s.versioned, versionedOwner{before, after, names})
			} else {
				s.names[owner] = append(s.names[owner], names...)
			}
		}
	}
	return s
}

// has reports whether the set has the function with the given full name, such as "fmt.Errorf" or
// "(*net/http.Client).Do".
func (s funcSet) has(fullName string) bool {
	owner, name := splitName(fullName)
	if hasName(s.names[owner], name) {
		return true
	}
	return slices.ContainsFunc(s.versioned, func(o versionedOwner) bool {
		rest, ok := strings.CutPrefix(owner, o.before)
		if !ok {
			return false
		}
		version, ok := strings.CutSuffix(rest, o.after)
		return ok && (version == "" || isMajorVersion(version)) && hasName(o.names, name)
	})
}

// hasFunc is like has for the full name of fn, but it usually does not build this name. No set has
// a nil function.
func (s funcSet) hasFunc(fn *types.Func) bool {
	return fn != nil && hasName(s.last, fn.Name()) && s.has(fn.FullName())
}

// splitName splits the full name of a function into its owner and its own name.
func splitName(fullName string) (owner, name string) {
	i := strings.LastIndexByte(fullName, '.')
	if i < 0 {
		return "", fullName
	}
	return fullName[:i], fullName[i+1:]
}

// hasName reports whether names, as in newFuncSet, contain name.
func hasName(names []string, name string) bool {
	return slices.ContainsFunc(names, func(n string) bool {
		if start, ok := strings.CutSuffix(n, "*"); ok {
			return strings.HasPrefix(name, start)
		}
		return n == name
	})
}

// withoutVersion returns the path of a package without the major version at its end.
func withoutVersion(path string) string {
	if i := strings.LastIndexByte(path, '/'); i >= 0 && isMajorVersion(path[i:]) {
		return path[:i]
	}
	return path
}

// isMajorVersion reports whether element is the part of a package path for a major version, such as "/v4".
func isMajorVersion(element string) bool {
	digits, ok := strings.CutPrefix(element, "/v")
	return ok && digits != "" && strings.Trim(digits, "0123456789") == ""
}
