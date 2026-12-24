package leaks

import (
	"slices"
	"strings"
)

// startsWithFold reports whether s starts with one of the words. Upper and lower case are the same.
func startsWithFold(s string, words ...string) bool {
	return slices.ContainsFunc(words, func(word string) bool {
		return len(s) >= len(word) && strings.EqualFold(s[:len(word)], word)
	})
}
