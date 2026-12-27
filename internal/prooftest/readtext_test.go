package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// readTextCases do not close a file after a standard function reads a value from a text with a constant part. The cases that show nothing
// have a text that the function never accepts.
var readTextCases = []pathCase{
	{name: "readtextnumber", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read("7") }

func read(text string) error {
	if _, err := strconv.Atoi("1" + text); err != nil {
		return err
	}
	os.Open(".")
	return nil
}
`},
	{name: "readtextduration", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read("7") }

func read(text string) error {
	if _, err := time.ParseDuration(text + "s"); err != nil {
		return err
	}
	os.Open(".")
	return nil
}
`},
	{name: "readtextafter", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read("7") }

func read(text string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := strconv.ParseInt("0x"+text, 0, 64); err != nil {
		f.Close()
		return err
	}
	return nil
}
`},
	{name: "readtextaddress", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read("10.0.0.1") }

func read(text string) error {
	if _, _, err := net.ParseCIDR(text + "/24"); err != nil {
		return err
	}
	os.Open(".")
	return nil
}
`},
	// The other programs show nothing.
	{name: "readtextletter", rule: report.RuleResourceLeak, code: `
func demo() { read("7") }

func read(text string) error {
	if _, err := strconv.Atoi("x" + text); err != nil {
		return err
	}
	os.Open(".")
	return nil
}
`},
	{name: "readtextlayout", rule: report.RuleResourceLeak, code: `
func demo() { read() }

func read() error {
	if _, err := time.Parse("2006", "x"); err != nil {
		return err
	}
	os.Open(".")
	return nil
}
`},
	{name: "readtextletterafter", rule: report.RuleResourceLeak, code: `
func demo() { read("7") }

func read(text string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := strconv.ParseInt("0x"+text, 16, 64); err != nil {
		f.Close()
		return err
	}
	return nil
}
`},
}

// TestReadTexts is TestPathsOccur for readTextCases.
func TestReadTexts(t *testing.T) {
	t.Parallel()
	checkPaths(t, readTextCases)
}
