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
