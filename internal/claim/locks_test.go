package claim

import "testing"

func TestLocks(t *testing.T) {
	a, b, unknown := NamedLocks("a"), NamedLocks("b", "b"), Locks("")
	ab := NamedLocks("b", "a")
	for _, tc := range []struct {
		l, o  Locks
		with  Locks
		meets bool
	}{
		{NoLocks, NoLocks, NoLocks, false},
		{NoLocks, a, a, false},
		{a, b, ab, false},
		{ab, b, ab, true},
		{a, unknown, unknown, true},
		{NoLocks, unknown, unknown, false},
		{ab, NamedLocks("c", "d", "e"), unknown, false},
	} {
		for _, pair := range [][2]Locks{{tc.l, tc.o}, {tc.o, tc.l}} {
			if got := pair[0].With(pair[1]); got != tc.with {
				t.Errorf("%q with %q is %q, want %q", pair[0], pair[1], got, tc.with)
			}
			if got := pair[0].Meets(pair[1]); got != tc.meets {
				t.Errorf("%q meets %q is %v, want %v", pair[0], pair[1], got, tc.meets)
			}
		}
	}
}
