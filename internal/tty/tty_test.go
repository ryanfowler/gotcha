package tty

import (
	"bytes"
	"strings"
	"testing"
)

func TestPainter(t *testing.T) {
	if got := Painter(true).Paint(Red, "x"); got != "\x1b[1;31mx\x1b[0m" {
		t.Errorf("Paint = %q", got)
	}
	if got := Painter(false).Paint(Red, "x"); got != "x" {
		t.Errorf("Paint without colors = %q", got)
	}
	if got := Painter(true).Paint(Red, ""); got != "" {
		t.Errorf("Paint of no text = %q", got)
	}
}

func TestColors(t *testing.T) {
	var buf bytes.Buffer
	if IsTerminal(&buf) || Width(&buf) != 0 {
		t.Error("a buffer is not a terminal")
	}
	for mode, want := range map[string]Painter{ColorAuto: false, ColorNever: false, ColorAlways: true} {
		if got := Colors(mode, &buf); got != want {
			t.Errorf("Colors(%q) = %v, want %v", mode, got, want)
		}
	}
}

func TestWrap(t *testing.T) {
	if got := strings.Join(Wrap("aa bb  cc dddddd e", 5), "|"); got != "aa bb|cc|dddddd|e" {
		t.Errorf("Wrap = %q", got)
	}
}

func TestLinkAndFileURL(t *testing.T) {
	u := FileURL("/tmp/my dir/a.go")
	if u != "file:///tmp/my%20dir/a.go" {
		t.Errorf("FileURL = %q", u)
	}
	if got := FileURL("relative/a.go"); got != "" {
		t.Errorf("FileURL(relative) = %q, want empty", got)
	}
	if got := Painter(true).Link(u, "a.go:1:2"); got != "\x1b]8;;file:///tmp/my%20dir/a.go\x1b\\a.go:1:2\x1b]8;;\x1b\\" {
		t.Errorf("Link = %q", got)
	}
	if got := Painter(false).Link(u, "a.go:1:2"); got != "a.go:1:2" {
		t.Errorf("Link(false) = %q", got)
	}
}
