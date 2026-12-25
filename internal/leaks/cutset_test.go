package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestTrimCutset(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleTrimCutset, `package p

import "strings"

func Bad(s string) {
	_ = strings.TrimRight(s, ".json")     // want "TrimRight removes each character of .*, in any order, so it can also remove a part of the other text; use TrimSuffix"
	_ = strings.TrimRight(s, "_test")     // want "use TrimSuffix"
	_ = strings.TrimRight(s, ".tar.gz")   // want "use TrimSuffix"
	_ = strings.TrimLeft(s, "https://")   // want "use TrimPrefix"
	_ = strings.TrimLeft(s, "refs/heads/") // want "use TrimPrefix"
	_ = strings.TrimLeft(s, "/api/")      // want "use TrimPrefix"
}

func Good(s, set string) {
	_ = strings.TrimSuffix(s, ".json")
	_ = strings.TrimRight(s, "/")
	_ = strings.TrimRight(s, " \n\r\t")
	_ = strings.TrimRight(s, "0123456789.")
	_ = strings.TrimRight(s, "KMGTPB")
	_ = strings.TrimRight(s, ".0")
	_ = strings.TrimLeft(s, "abcdefghijklmnopqrstuvwxyz")
	_ = strings.TrimLeft(s, "v")
	_ = strings.TrimRight(s, "._abcdefghijklmnopqrstuvwxyz")
	_ = strings.TrimLeft(s, "abcdefghijklmnopqrstuvwxyz_-")
	_ = strings.TrimLeft(s, "./")
	_ = strings.TrimLeft(s, "-_")
	_ = strings.TrimLeft(s, set)
}
`)
}
