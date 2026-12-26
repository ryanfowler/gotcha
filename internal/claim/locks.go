package claim

import (
	"slices"
	"strings"
)

// maxLocks is the largest number of names in a set. A program seldom holds more locks at the same time.
const maxLocks = 4

// Locks is the set of all the locks that a run possibly holds, by the names of engine.OwnerLockID. A lock has one name for all the
// objects of a type. The zero value is the set of a run that possibly holds a lock without a name.
type Locks string

// NoLocks is the empty set.
const NoLocks Locks = "-"

// NamedLocks returns the set of the locks with the names ids. If there are too many, it returns the zero value.
func NamedLocks(ids ...string) Locks {
	if len(ids) == 0 {
		return NoLocks
	}
	ids = slices.Compact(slices.Sorted(slices.Values(ids)))
	if len(ids) > maxLocks {
		return ""
	}
	return Locks(strings.Join(ids, "\n"))
}

func (l Locks) names() []string {
	if l == NoLocks {
		return nil
	}
	return strings.Split(string(l), "\n")
}

// With returns the union of two sets.
func (l Locks) With(o Locks) Locks {
	if l == "" || o == "" {
		return ""
	}
	return NamedLocks(slices.Concat(l.names(), o.names())...)
}

// Without returns the set without the lock with the name id.
func (l Locks) Without(id string) Locks {
	if l == "" {
		return ""
	}
	return NamedLocks(slices.DeleteFunc(l.names(), func(name string) bool { return name == id })...)
}

// Meets reports whether the two sets possibly have a common lock. Then two runs with these locks possibly cannot be at the same
// time.
func (l Locks) Meets(o Locks) bool {
	switch {
	case l == NoLocks || o == NoLocks:
		return false
	case l == "" || o == "":
		return true
	}
	others := o.names()
	return slices.ContainsFunc(l.names(), func(id string) bool { return slices.Contains(others, id) })
}
