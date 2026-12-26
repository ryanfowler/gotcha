package inspect

import (
	"slices"
	"strings"
	"testing"
)

func TestParseSQL(t *testing.T) {
	for text, want := range map[string][]string{
		"select a.b, 'it''s \\' ok' -- why?\n from \"T\";": {"SELECT", "A", ".", "B", ",", "~", "FROM", "x"},
		"a = $12 AND b = ? /* ? */ + c::int":               {"A", "=", "$12", "AND", "B", "=", "?", "+", "C", ":", ":", "INT"},
		"x = :id AND y = @p AND z = $n AND w = ?1":         {"X", "=", namedPlaceholder, "AND", "Y", "=", namedPlaceholder, "AND", "Z", "=", namedPlaceholder, "AND", "W", "=", namedPlaceholder},
		"[order id] [1, 2]":                                {"x", "[", "1", ",", "2", "]"},
		"name":                                             nil, "a; b": nil, "a 'b": nil, "a \"b": nil, "a /* b": nil, "do $$ x $$": nil, "do $f$ x $f$": nil, "a # b": nil, "a %s": nil, " ;": nil, "": nil,
	} {
		got, ok := ParseSQL(text)
		if ok != (want != nil) || ok && !slices.Equal(got, want) {
			t.Errorf("ParseSQL(%q) = %q, %v, want %q", text, got, ok, want)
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
		stmt, parsed := ParseSQL(tc.query)
		if !parsed {
			t.Fatalf("ParseSQL(%q) failed", tc.query)
		}
		got, ok := stmt.Columns()
		if ok != tc.ok || (ok && got != tc.want) {
			t.Errorf("Columns(%q) = (%d, %v), want (%d, %v)", tc.query, got, ok, tc.want, tc.ok)
		}
	}
}

func TestSelectedColumnsAndAssignments(t *testing.T) {
	statement, _ := ParseSQL("SELECT DISTINCT a.name, COALESCE(a.balance, 0), sum(x), stock::int, id AS number, IFNULL(a, 0) + 1, COALESCE(b, 0) AS b FROM shop.accounts a WHERE id = $1")
	names, from := statement.SelectedColumns()
	if got, want := strings.Join(names, " "), "NAME BALANCE  STOCK ID  B"; got != want {
		t.Errorf("the columns are %q, not %q", got, want)
	}
	if got, want := strings.Join(from, " "), "SHOP . ACCOUNTS A WHERE ID = $1"; got != want {
		t.Errorf("the statement after FROM is %q, not %q", got, want)
	}

	statement, _ = ParseSQL("UPDATE shop.accounts SET name = ?, balance = ?::int, stock = stock - ?, updated = now(), a = ?::int + 1, b = (SELECT x FROM u WHERE y = 1) WHERE id = ? RETURNING id")
	table, values, condition := statement.Assignments()
	if table != "ACCOUNTS" || strings.Join(condition, " ") != "ID = ?" || len(values) != 6 {
		t.Fatalf("got the table %q, the condition %q, and the values %q", table, condition, values)
	}
	for i, want := range []struct {
		column string
		index  int
	}{{"NAME", 0}, {"BALANCE", 1}, {"STOCK", -1}, {"UPDATED", -1}, {"A", -1}, {"B", -1}} {
		if index := statement.ArgumentAt(values[i].Value); values[i].Column != want.column || index != want.index {
			t.Errorf("the value %d is for the column %q and has the argument %d, not %v", i, values[i].Column, index, want)
		}
	}

	for _, text := range []string{"UPDATE", "UPDATE a", "UPDATE SET", "UPDATE a SET", "UPDATE a SET WHERE", "UPDATE a SET b =", "UPDATE a SET (b, c) = (1, 2)", "SELECT FROM", "SELECT , FROM a", "SELECT COALESCE( FROM a"} {
		statement, _ := ParseSQL(text)
		statement.SelectedColumns()
		_, values, _ := statement.Assignments()
		for _, set := range values {
			statement.ArgumentAt(set.Value)
		}
	}
}
