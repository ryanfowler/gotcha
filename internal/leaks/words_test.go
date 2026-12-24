package leaks

import (
	"strings"
	"testing"
)

func TestNameWords(t *testing.T) {
	w := nameWords{is: words("do"), starts: words("read recv"), contains: words("lock"), ends: words("size")}
	exact := nameWords{matchCase: true, starts: words("Read")}
	for name, want := range map[string]bool{
		"": false, "Do": true, "Done": false, "ReadAll": true, "Re": false, "alreadyRead": false,
		"tryLOCKit": true, "loc": false, "packSize": true, "sizes": false,
	} {
		if got := w.matches(name); got != want {
			t.Errorf("matches(%q) = %v, want %v", name, got, want)
		}
	}
	if !exact.matches("ReadAll") || exact.matches("readAll") {
		t.Error("matchCase does not compare the case")
	}
}

// TestNames gives each function names that it accepts and names that it refuses.
func TestNames(t *testing.T) {
	for _, test := range []struct {
		name     string
		accepts  func(string) bool
		yes, not string
	}{
		{"isTestPackage", isTestPackage, "test a/internal/testutil a/http_mock/b fakes", "a/latest a/test2 a/contest a/b"},
		{"isErrorName", isErrorName, "e err err2 errRead err_x readErr read_err", "errand x Error"},
		{"isCommandName", isCommandName, "git g++ python3.12", "/bin/git Git"},
		{"takesInput", takesInput, "InContext", "Insert In Into"},
		{"makesKey", makesKey, "newSessionKey GenerateIV createTokenPair", "newKeyboard readKey new"},
		{"isErrorLevel", isErrorLevel, "Error Errorf LogErrorContext SErr Critical", "Errors NewError LogS Log"},
		{"writesLog", writesLog, "Info infof WarnContext RecordError NewLogger", "Informs Login Printer"},
		{"isStopSignal", isStopSignal, "stop done doneCh quit_chan CLOSED stopC workerQuitCh", "stopc stopc2 doner workerDone events WorkCh"},
		{"hasOtherUnit", hasOtherUnit, "Seconds delaySeconds delayMs delay_ms secs", "delay_Seconds delaysecs DelayMin MS forms"},
		{"isLogger", isLogger, "log.Print (*go.uber.org/zap.Logger).Info x/klog/v2.Info (a.myLogger).Do", "catalog.Open a/blog.Post"},
		{"workDone", workDone.matches, "done allDone_ch closedSignal", "stop doneAll"},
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
