package leaks

import (
	"slices"
	"strings"
)

// nameWords describes names by their words. A name matches if it has one word at the given place.
type nameWords struct {
	matchCase bool     // if false, upper and lower case are the same
	is        []string // the full names
	starts    []string
	contains  []string
	ends      []string
}

// words returns the words of list. Spaces separate them.
func words(list string) []string { return strings.Fields(list) }

func (w nameWords) matches(name string) bool {
	equal := strings.EqualFold
	if w.matchCase {
		equal = func(a, b string) bool { return a == b }
	}
	return slices.ContainsFunc(w.is, func(word string) bool { return equal(name, word) }) ||
		slices.ContainsFunc(w.starts, func(word string) bool {
			return len(name) >= len(word) && equal(name[:len(word)], word)
		}) ||
		slices.ContainsFunc(w.ends, func(word string) bool {
			return len(name) >= len(word) && equal(name[len(name)-len(word):], word)
		}) ||
		slices.ContainsFunc(w.contains, func(word string) bool {
			for i := range len(name) - len(word) + 1 {
				// The fast comparison of the first characters ignores the case.
				if name[i]|0x20 == word[0]|0x20 && equal(name[i:i+len(word)], word) {
					return true
				}
			}
			return false
		})
}

// startsWithFold reports whether s starts with one of the words. Upper and lower case are the same.
func startsWithFold(s string, words ...string) bool {
	return nameWords{starts: words}.matches(s)
}

// cutPrefixFold is like strings.CutPrefix, but upper and lower case are the same.
func cutPrefixFold(s, prefix string) (rest string, ok bool) {
	if !startsWithFold(s, prefix) {
		return s, false
	}
	return s[len(prefix):], true
}

const (
	digits       = "0123456789"
	lowerLetters = "abcdefghijklmnopqrstuvwxyz"
	letters      = lowerLetters + "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	wordBytes    = letters + digits + "_"
)

// madeOf reports whether text has at least one character, and only characters of the given ones.
func madeOf(text, characters string) bool {
	return text != "" && strings.Trim(text, characters) == ""
}

// firstWord returns the letters, digits, and underscores at the start of text.
func firstWord(text string) string {
	return text[:len(text)-len(strings.TrimLeft(text, wordBytes))]
}

// isUpper, isLower, isDigit and isWordByte report the kind of an ASCII character.
func isUpper(c byte) bool    { return 'A' <= c && c <= 'Z' }
func isLower(c byte) bool    { return 'a' <= c && c <= 'z' }
func isDigit(c byte) bool    { return '0' <= c && c <= '9' }
func isWordByte(c byte) bool { return isUpper(c) || isLower(c) || isDigit(c) || c == '_' }
