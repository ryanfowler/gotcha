package misuse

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
		{"hasOtherUnit", hasOtherUnit, "Seconds delaySeconds delayMs delay_ms secs", "delay_Seconds delaysecs DelayMin MS forms"},
		{"lacksZero", lacksZero, "644 755", "0644 1644 64 688 044"},
		{"looksLikePrefix", looksLikePrefix, "http:// app_ /api /api/v1/", "/ /a a- ab 1ab- ab,-"},
		{"looksLikeSuffix", looksLikeSuffix, ".json _test.go -v2beta .tar.gz", ". .1 .a -ab-c json .j-son"},
		{"startsWithHost", startsWithHost, "localhost localhost:80 10.0.0.1/x api.example.com example.io:443", "http://a.com example 10.0.0 .com a_b.com a.com.x"},
		{"startsWithLocalPort", startsWithLocalPort, "localhost:80 10.0.0.1:80", "localhost example.com:80 10.0.0:80"},
		{"isShellOperator", isShellOperator, "| && 2>&1 >> 2>/dev/null &>>/dev/null", "/dev/null &>> |/dev/null a>b & 3>"},
		{"readsSyntax", readsSyntax, "sh /bin/bash ssh grep powershell.exe [ /usr/bin/env", "ls a-sh git grep/x"},
		{"isCommandWord", isCommandWord, "grep apt-get", "-v 7z Grep a.b"},
		{"isCommandName", isCommandName, "git g++ python3.12", "/bin/git Git"},
		{"repeatsSet", repeatsSet, "[a-z]+ a[0-9]* []a]b[c]+", "[]+ [info] a]+ [a]b+"},
		{"lacksPM", lacksPM, "03:04 3.04 2006-01-02T03:04:05", "03:04PM 15:04 13:04 103:04"},
		{"hasOtherSyntax", hasOtherSyntax, "yyyy-01 %Y HH:mm DD/01 dd.MM", "2006-01-02 ADD 15:04"},
		{"endsWithClock", endsWithClock, "15:04 15:04:05 05.000 05,9", "2006 05.09 05. 04.0 15"},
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
