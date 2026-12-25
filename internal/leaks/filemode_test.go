package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestDecimalFileModeMultiReturnOpenFile(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleDecimalFileMode, `package p

import "os"

func openArgs() (string, int, os.FileMode) {
	return "a", os.O_RDONLY, 0644
}

func openArgsDecimal() (string, int, os.FileMode) {
	return "a", os.O_CREATE | os.O_RDWR, 644 // want "the file mode 644 is a decimal number"
}

func GoodForwarded() {
	_, _ = os.OpenFile(openArgs())
	_, _ = os.OpenFile(openArgsDecimal())
}
`)
}
