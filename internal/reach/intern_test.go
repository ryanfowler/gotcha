package reach

import "testing"

func TestInterner(t *testing.T) {
	in := newInterner()

	if got := in.id(""); got != 0 {
		t.Fatalf("id(\"\") = %d, want 0", got)
	}
	if got := in.str(0); got != "" {
		t.Fatalf("str(0) = %q, want \"\"", got)
	}
	if id, ok := in.lookup(""); !ok || id != 0 {
		t.Fatalf("lookup(\"\") = (%d, %v), want (0, true)", id, ok)
	}
	if id, ok := in.lookup("missing"); ok || id != 0 {
		t.Fatalf("lookup(\"missing\") = (%d, %v), want (0, false)", id, ok)
	}

	a := in.id("pkg.Foo")
	b := in.id("pkg.Bar")
	a2 := in.id("pkg.Foo")
	if a == 0 || b == 0 || a == b {
		t.Fatalf("unexpected IDs: a=%d b=%d", a, b)
	}
	if a != a2 {
		t.Fatalf("id not stable: %d != %d", a, a2)
	}
	if in.str(a) != "pkg.Foo" || in.str(b) != "pkg.Bar" {
		t.Fatalf("str mismatch: %q, %q", in.str(a), in.str(b))
	}
	if id, ok := in.lookup("pkg.Bar"); !ok || id != b {
		t.Fatalf("lookup(\"pkg.Bar\") = (%d, %v), want (%d, true)", id, ok, b)
	}
	if got := in.str(999); got != "" {
		t.Fatalf("str(999) = %q, want \"\"", got)
	}
}
