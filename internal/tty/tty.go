// Package tty styles text for a terminal. It finds out whether an
// output is a terminal, how wide the terminal is, and whether the user
// wants colors.
package tty

import (
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"golang.org/x/term"
)

// Style is an ANSI text attribute.
type Style string

// Styles. A color is also bold: a plain color is hard to read on some
// terminal themes.
const (
	Bold      Style = "1"
	Dim       Style = "2"
	Underline Style = "4"
	Red       Style = "1;31"
	Green     Style = "1;32"
	Yellow    Style = "1;33"
	Blue      Style = "1;34"
	Cyan      Style = "1;36"
)

// Painter adds styles to text. A false Painter returns the text as it
// is, so the caller does not need to know whether colors are on.
type Painter bool

// Paint returns s in the given style.
func (p Painter) Paint(style Style, s string) string {
	if !p || s == "" {
		return s
	}
	return "\x1b[" + string(style) + "m" + s + "\x1b[0m"
}

// Color modes: the values of a -color flag.
const (
	ColorAuto   = "auto"
	ColorAlways = "always"
	ColorNever  = "never"
)

// Colors returns the Painter for output to w. With the mode ColorAuto,
// colors are on if w is a terminal and the environment variable
// NO_COLOR is not set.
func Colors(mode string, w io.Writer) Painter {
	switch mode {
	case ColorAlways:
		return true
	case ColorNever:
		return false
	}
	return Painter(os.Getenv("NO_COLOR") == "" && IsTerminal(w))
}

// IsTerminal reports whether w is a terminal that a person reads.
func IsTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && os.Getenv("TERM") != "dumb" && term.IsTerminal(int(f.Fd()))
}

// Width returns the number of columns of the terminal w. It returns 0
// if w is not a terminal or the width is not known.
func Width(w io.Writer) int {
	f, ok := w.(*os.File)
	if !ok {
		return 0
	}
	width, _, err := term.GetSize(int(f.Fd()))
	if err != nil {
		return 0
	}
	return width
}

// Wrap splits text into lines of at most width characters. A word that
// is longer than width gets a line of its own.
func Wrap(text string, width int) []string {
	var lines []string
	line := ""
	for _, word := range strings.Fields(text) {
		switch {
		case line == "":
			line = word
		case utf8.RuneCountInString(line)+1+utf8.RuneCountInString(word) <= width:
			line += " " + word
		default:
			lines = append(lines, line)
			line = word
		}
	}
	return append(lines, line)
}
