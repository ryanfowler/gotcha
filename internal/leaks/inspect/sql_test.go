package inspect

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
		got, ok := ParseStatement(text)
		if ok != (want != nil) || ok && !slices.Equal(got, want) {
			t.Errorf("ParseStatement(%q) = %q, %v, want %q", text, got, ok, want)
		}
	}
}

func TestColumns(t *testing.T) {
	tests := []struct {
		query string
		want  int
		ok    bool
	}{
		{"SELECT DISTINCT ON (user_id) * FROM events", 1, false},
		{"SELECT DISTINCT ON (user_id, created_at) a, b FROM events", 2, true},
		{"SELECT TOP 10 * FROM users", 1, false},
		{"SELECT TOP (10) PERCENT WITH TIES * FROM users", 1, false},
		{"SELECT TOP 10 a, b FROM users", 2, true},
		{"SELECT DISTINCT TOP 5 a, b, c FROM users", 3, true},
		{"SELECT top, bottom FROM box", 2, true},
		{"SELECT top(x) FROM box", 1, true},
		{"SELECT SQL_CALC_FOUND_ROWS * FROM users", 1, false},
		{"SELECT SQL_CALC_FOUND_ROWS a, b FROM users", 2, true},
	}
	for _, tc := range tests {
		stmt, parsed := ParseStatement(tc.query)
		if !parsed {
			t.Fatalf("ParseStatement(%q) failed", tc.query)
		}
		got, ok := stmt.Columns()
		if ok != tc.ok || (ok && got != tc.want) {
			t.Errorf("Columns(%q) = (%d, %v), want (%d, %v)", tc.query, got, ok, tc.want, tc.ok)
		}
	}
}
