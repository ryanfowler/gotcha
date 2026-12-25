package errcheck

import (
	"strings"
	"testing"
)

// TestNames gives each function names that it accepts and names that it refuses.
func TestNames(t *testing.T) {
	for _, test := range []struct {
		name     string
		accepts  func(string) bool
		yes, not string
	}{
		{"isErrorName", isErrorName, "e err err2 errRead err_x readErr read_err", "errand x Error"},
		{"isCommandName", isCommandName, "git g++ python3.12", "/bin/git Git"},
		{"isErrorLevel", isErrorLevel, "Error Errorf LogErrorContext SErr Critical", "Errors NewError LogS Log"},
		{"isLogger", isLogger, "log.Print (*go.uber.org/zap.Logger).Info x/klog/v2.Info (a.myLogger).Do", "catalog.Open a/blog.Post"},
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

func TestSaysMissing(t *testing.T) {
	for text, want := range map[string]bool{
		"user not found": true, "does not yet exist": true, "it doesn't exist": true, "No such user": true, "no more no rows": true,
		"unknown id": true, "no recordings": false, "not valid\nan existing key": false, "found": false, "not valid": false, "no": false,
	} {
		if got := saysMissing(text); got != want {
			t.Errorf("saysMissing(%q) = %v, want %v", text, got, want)
		}
	}
}
