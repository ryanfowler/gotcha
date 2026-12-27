package engine

import (
	"maps"
	"slices"
	"testing"
)

func TestFieldTestsWith(t *testing.T) {
	a := FieldTests{
		"p.S.a": {"==1 true"},
		"p.S.b": {"==0 false", "==2 true"},
	}
	b := FieldTests{
		"p.S.b": {"==0 false", "==3 true"},
		"p.S.c": {" true"},
	}

	if got := a.With(nil); !equalFieldTests(got, a) {
		t.Fatalf("a.With(nil) = %v, want %v", got, a)
	}
	if got := FieldTests(nil).With(a); !equalFieldTests(got, a) {
		t.Fatalf("nil.With(a) = %v, want %v", got, a)
	}
	if got := a.With(a); !equalFieldTests(got, a) {
		t.Fatalf("a.With(a) = %v, want %v", got, a)
	}

	sub := FieldTests{"p.S.b": {"==2 true"}}
	if got := a.With(sub); !equalFieldTests(got, a) {
		t.Fatalf("a.With(sub) = %v, want %v", got, a)
	}
	if got := sub.With(a); !equalFieldTests(got, a) {
		t.Fatalf("sub.With(a) = %v, want %v", got, a)
	}

	want := FieldTests{
		"p.S.a": {"==1 true"},
		"p.S.b": {"==0 false", "==2 true", "==3 true"},
		"p.S.c": {" true"},
	}
	if got := a.With(b); !equalFieldTests(got, want) {
		t.Fatalf("a.With(b) = %v, want %v", got, want)
	}
	if got := b.With(a); !equalFieldTests(got, want) {
		t.Fatalf("b.With(a) = %v, want %v", got, want)
	}
}

func equalFieldTests(a, b FieldTests) bool {
	return maps.EqualFunc(a, b, slices.Equal[[]string])
}
