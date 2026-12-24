package leaks

import (
	"slices"
	"testing"
)

func TestParseStatement(t *testing.T) {
	for text, want := range map[string][]string{
		"select a.b, 'it''s \\' ok' -- why?\n from \"T\";": {"SELECT", "A", ".", "B", ",", "~", "FROM", "x"},
		"a = $12 AND b = ? /* ? */ + c::int":               {"A", "=", "$12", "AND", "B", "=", "?", "+", "C", ":", ":", "INT"},
		"x = :id AND y = @p AND z = $n AND w = ?1":         {"X", "=", namedPlaceholder, "AND", "Y", "=", namedPlaceholder, "AND", "Z", "=", namedPlaceholder, "AND", "W", "=", namedPlaceholder},
		"[order id] [1, 2]":                                {"x", "[", "1", ",", "2", "]"},
		"name":                                             nil, "a; b": nil, "a 'b": nil, "a \"b": nil, "a /* b": nil, "do $$ x $$": nil, "do $f$ x $f$": nil, "a # b": nil, "a %s": nil, " ;": nil, "": nil,
	} {
		got, ok := parseStatement(text)
		if ok != (want != nil) || ok && !slices.Equal(got, want) {
			t.Errorf("parseStatement(%q) = %q, %v, want %q", text, got, ok, want)
		}
	}
}
