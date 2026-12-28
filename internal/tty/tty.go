// Package tty styles text for a terminal. It finds out whether an
// output is a terminal, how wide the terminal is, and whether the user
// wants colors.
package tty

import (
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"golang.org/x/term"
	"golang.org/x/text/width"
)

// Style is an ANSI text attribute.
type Style string

// Styles. The colors are bold so they stand out on any terminal theme.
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

// Link wraps text in an OSC 8 terminal hyperlink to target.
// If colors are off or either argument is empty, text is returned unchanged.
func (p Painter) Link(target, text string) string {
	if !p || target == "" || text == "" {
		return text
	}
	return "\x1b]8;;" + target + "\x1b\\" + text + "\x1b]8;;\x1b\\"
}

// FileURL returns a file:// URL for an absolute path, or "" if path is not
// absolute.
func FileURL(path string) string {
	if !filepath.IsAbs(path) {
		return ""
	}
	slashed := filepath.ToSlash(path)
	if !strings.HasPrefix(slashed, "/") {
		slashed = "/" + slashed
	}
	return (&url.URL{Scheme: "file", Path: slashed}).String()
}

// Color modes: the values of a --color flag.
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

// Columns returns the number of terminal columns that plain text uses. A
// character can use no column, as a combining accent, or two, as "語".
func Columns(text string) int {
	n := 0
	for _, r := range text {
		n += RuneColumns(r)
	}
	return n
}

// RuneColumns returns the number of terminal columns of one character.
func RuneColumns(r rune) int {
	if r < 0x300 { // the first combining character
		return 1
	}
	if unicode.In(r, unicode.Mn, unicode.Me, unicode.Cf) {
		return 0
	}
	switch width.LookupRune(r).Kind() {
	case width.EastAsianWide, width.EastAsianFullwidth:
		return 2
	}
	return 1
}

// Printable replaces each character of text that controls the terminal or
// changes the direction of the text. Text from a source file can contain them:
// they could change or hide the output.
func Printable(text string) string { return printable(text, "") }

// PrintableLines is Printable for a text with several lines. It keeps the line ends and the tabs.
func PrintableLines(text string) string { return printable(text, "\n\t") }

func printable(text, kept string) string {
	return strings.Map(func(r rune) rune {
		if (unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r)) && !strings.ContainsRune(kept, r) {
			return unicode.ReplacementChar
		}
		return r
	}, text)
}

// Wrap splits text into lines of at most width columns. A word that
// is longer than width gets a line of its own.
func Wrap(text string, width int) []string {
	var lines []string
	line := ""
	for _, word := range strings.Fields(text) {
		switch {
		case line == "":
			line = word
		case Columns(line)+1+Columns(word) <= width:
			line += " " + word
		default:
			lines = append(lines, line)
			line = word
		}
	}
	return append(lines, line)
}
