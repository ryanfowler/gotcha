package security

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
)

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
		statement, _ := inspect.ParseStatement(text)
		if got := passwordPlaceholder(statement); got != want {
			t.Errorf("passwordPlaceholder(%q) = %v, want %v", text, got, want)
		}
	}
}
