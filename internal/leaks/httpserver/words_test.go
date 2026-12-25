package httpserver

import (
	"testing"
)

func TestIsEmptyText(t *testing.T) {
	for text, want := range map[string]bool{
		"": true, " \n": true, "{ }": true, "[]\n": true, "null": true, `""`: true, `" "`: false, "{": false, "[}": false, "{}}": false, "0": false,
	} {
		if got := isEmptyText(text); got != want {
			t.Errorf("isEmptyText(%q) = %v, want %v", text, got, want)
		}
	}
}
