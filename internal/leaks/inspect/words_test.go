package inspect

import (
	"slices"
	"strings"
	"testing"
)

func TestNameWords(t *testing.T) {
	w := NameWords{Is: Words("do"), Starts: Words("read recv"), Contains: Words("lock"), Ends: Words("size")}
	exact := NameWords{MatchCase: true, Starts: Words("Read")}
	for name, want := range map[string]bool{
		"": false, "Do": true, "Done": false, "ReadAll": true, "Re": false, "alreadyRead": false,
		"tryLOCKit": true, "loc": false, "packSize": true, "sizes": false,
	} {
		if got := w.Matches(name); got != want {
			t.Errorf("Matches(%q) = %v, want %v", name, got, want)
		}
	}
	if !exact.Matches("ReadAll") || exact.Matches("readAll") {
		t.Error("MatchCase does not compare the case")
	}
}

// TestNames gives each function names that it accepts and names that it refuses.
func TestNames(t *testing.T) {
	for _, test := range []struct {
		name     string
		accepts  func(string) bool
		yes, not string
	}{
		{"IsTestPackage", IsTestPackage, "test a/internal/testutil a/http_mock/b fakes a/test_helper mock_auth", "a/latest a/latest_test2 a/testimonial_list a/test2 a/contest a/b"},
		{"WritesLog", WritesLog, "Info infof WarnContext RecordError NewLogger", "Informs Login Printer"},
	} {
		for name := range strings.FieldsSeq(test.yes) {
			if !test.accepts(name) {
				t.Errorf("%s(%q) = false, want true", test.name, name)
			}
		}
		for name := range strings.FieldsSeq(test.not) {
			if test.accepts(name) {
				t.Errorf("%s(%q) = true, want false", test.name, name)
			}
		}
	}
}

func TestIsReadSQL(t *testing.T) {
	for text, want := range map[string]bool{
		"SELECT 1": true, " select\n1": true, "with a as (select 1) select * from a": true, "WITH a AS (SELECT 1), b AS (SELECT 2)\nSELECT 1": true,
		"WITH a AS (SELECT data #> '{a}' FROM t) SELECT * FROM a": true,
		"INSERT INTO a": false, "selected": false, "WITH a AS (SELECT 1) INSERT INTO b": false, "WITH a AS (x); (y) SELECT 1": false, "": false,
		"WITH c AS (SELECT x FROM a) INSERT INTO b (x) SELECT x FROM c":          false,
		"WITH d AS (DELETE FROM a RETURNING x) SELECT x FROM d":                  false,
		"WITH i AS (INSERT INTO a (x) VALUES (1) RETURNING id) SELECT id FROM i": false,
		"WITH u AS (UPDATE a SET x = 1 RETURNING id) SELECT id FROM u":           false,
	} {
		if got := IsReadSQL(text); got != want {
			t.Errorf("IsReadSQL(%q) = %v, want %v", text, got, want)
		}
	}
}

func TestFormatVerbs(t *testing.T) {
	got := FormatVerbs("%s/%-5.2f%% %w %")
	want := []formatVerb{{0, 2, 's'}, {3, 9, 'f'}, {12, 14, 'w'}}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
