package leaks

import (
	"slices"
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
		{"isTestPackage", isTestPackage, "test a/internal/testutil a/http_mock/b fakes a/test_helper mock_auth", "a/latest a/latest_test2 a/testimonial_list a/test2 a/contest a/b"},
		{"isErrorName", isErrorName, "e err err2 errRead err_x readErr read_err", "errand x Error"},
		{"isCommandName", isCommandName, "git g++ python3.12", "/bin/git Git"},
		{"takesInput", takesInput, "InContext", "Insert In Into"},
		{"makesKey", makesKey, "newSessionKey GenerateIV createTokenPair", "newKeyboard readKey new"},
		{"isErrorLevel", isErrorLevel, "Error Errorf LogErrorContext SErr Critical", "Errors NewError LogS Log"},
		{"writesLog", writesLog, "Info infof WarnContext RecordError NewLogger", "Informs Login Printer"},
		{"isStopSignal", isStopSignal, "stop done doneCh quit_chan CLOSED stopC workerQuitCh", "stopc stopc2 doner workerDone events WorkCh"},
		{"hasOtherUnit", hasOtherUnit, "Seconds delaySeconds delayMs delay_ms secs", "delay_Seconds delaysecs DelayMin MS forms"},
		{"isLogger", isLogger, "log.Print (*go.uber.org/zap.Logger).Info x/klog/v2.Info (a.myLogger).Do", "catalog.Open a/blog.Post"},
		{"sendsPackets", sendsPackets, "udp udp6 ip ip4:icmp ip:1 unixgram", "tcp ip: ip4:10.0.0.1 udp:1 unix"},
		{"lacksZero", lacksZero, "644 755", "0644 1644 64 688 044"},
		{"looksLikePrefix", looksLikePrefix, "http:// app_ /api /api/v1/", "/ /a a- ab 1ab- ab,-"},
		{"looksLikeSuffix", looksLikeSuffix, ".json _test.go -v2beta .tar.gz", ". .1 .a -ab-c json .j-son"},
		{"startsWithHost", startsWithHost, "localhost localhost:80 10.0.0.1/x api.example.com example.io:443", "http://a.com example 10.0.0 .com a_b.com a.com.x"},
		{"startsWithLocalPort", startsWithLocalPort, "localhost:80 10.0.0.1:80", "localhost example.com:80 10.0.0:80"},
		{"isShellOperator", isShellOperator, "| && 2>&1 >> 2>/dev/null &>>/dev/null", "/dev/null &>> |/dev/null a>b & 3>"},
		{"readsSyntax", readsSyntax, "sh /bin/bash ssh grep powershell.exe [ /usr/bin/env", "ls a-sh git grep/x"},
		{"isCommandWord", isCommandWord, "grep apt-get", "-v 7z Grep a.b"},
		{"repeatsSet", repeatsSet, "[a-z]+ a[0-9]* []a]b[c]+", "[]+ [info] a]+ [a]b+"},
		{"lacksPM", lacksPM, "03:04 3.04 2006-01-02T03:04:05", "03:04PM 15:04 13:04 103:04"},
		{"hasOtherSyntax", hasOtherSyntax, "yyyy-01 %Y HH:mm DD/01 dd.MM", "2006-01-02 ADD 15:04"},
		{"endsWithClock", endsWithClock, "15:04 15:04:05 05.000 05,9", "2006 05.09 05. 04.0 15"},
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

func TestIsEmptyText(t *testing.T) {
	for text, want := range map[string]bool{
		"": true, " \n": true, "{ }": true, "[]\n": true, "null": true, `""`: true, `" "`: false, "{": false, "[}": false, "{}}": false, "0": false,
	} {
		if got := isEmptyText(text); got != want {
			t.Errorf("isEmptyText(%q) = %v, want %v", text, got, want)
		}
	}
}

func TestIsReadStatement(t *testing.T) {
	for text, want := range map[string]bool{
		"SELECT 1": true, " select\n1": true, "with a as (select 1) select * from a": true, "WITH a AS (SELECT 1), b AS (SELECT 2)\nSELECT 1": true,
		"INSERT INTO a": false, "selected": false, "WITH a AS (SELECT 1) INSERT INTO b": false, "WITH a AS (x); (y) SELECT 1": false, "": false,
	} {
		if got := isReadStatement(text); got != want {
			t.Errorf("isReadStatement(%q) = %v, want %v", text, got, want)
		}
	}
}

func TestFormatVerbs(t *testing.T) {
	got := formatVerbs("%s/%-5.2f%% %w %")
	want := []formatVerb{{0, 2, 's'}, {3, 9, 'f'}, {12, 14, 'w'}}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestSelectsProgram(t *testing.T) {
	for script, want := range map[string]bool{
		"\x00": true, "  '\x00'": true, "cd /tmp && \x00": true, "cd /tmp;\x00": true, "a\n\x00": true, "echo $(\x00)": true,
		"sudo \x00": true, "/usr/bin/env \x00": true, "timeout 5s \x00": true, "bash -c \"\x00\"": true, "sh -lc '\x00'": true,
		"ping \x00": false, "sudo\x00": false, "cat '\x00'": false, "tar -c \x00": false, "a && ping -c 1 \x00": false, "echo": false,
		"echo \x00 && sudo \x00": true,
	} {
		if got := selectsProgram(script); got != want {
			t.Errorf("selectsProgram(%q) = %v, want %v", script, got, want)
		}
	}
}

func TestPermitsAnyText(t *testing.T) {
	for option, want := range map[string]bool{
		"": true, "required": true, "required_with=Name": true, "omitempty": true, "min=1": true, "lte=20": true,
		"uuid": false, "oneof=a b": false, "minimum=3": false, "max": false,
	} {
		if got := permitsAnyText(option); got != want {
			t.Errorf("permitsAnyText(%q) = %v, want %v", option, got, want)
		}
	}
}

func TestStartsPage(t *testing.T) {
	for text, want := range map[string]bool{
		"<h1>a": true, "\n <!DOCTYPE HTML>": true, "<A href=x>": true, "<!-- a": true,
		"": false, "<": false, "<abbr>": false, "<b": false, "a <b>": false, "< b>": false,
	} {
		if got := startsPage(text); got != want {
			t.Errorf("startsPage(%q) = %v, want %v", text, got, want)
		}
	}
}

func TestPasswordPlaceholder(t *testing.T) {
	for text, want := range map[string]int{
		"SELECT 1 FROM u WHERE name = ? AND password=?": 1, "SELECT 1 FROM u WHERE u.passwd = $3": 2, "user_pass = ? AND a = ?": 0,
		"password = MD5(?)": -1, "password_id = ?": -1, "password <> ?": -1, "password =": -1, "a = '?' AND password = ?": 0,
	} {
		statement, _ := parseStatement(text)
		if got := passwordPlaceholder(statement); got != want {
			t.Errorf("passwordPlaceholder(%q) = %v, want %v", text, got, want)
		}
	}
}
