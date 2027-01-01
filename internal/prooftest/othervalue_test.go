package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// kindSwitch has a run that gets to the default branch only with a value that is none of the constants.
const kindSwitch = `
type kind uint8

const (
	small kind = iota
	large
	numKinds
)

func open(k kind, name string) error {
	switch k {
	case small:
		return os.WriteFile(name, []byte("s"), 0o600)
	case large:
		return os.WriteFile(name, []byte("large"), 0o600)
	default:
		fmt.Errorf("no kind %d", k)
	}
	return nil
}
`

var otherValueCases = []pathCase{
	unproven(pathCase{name: "otherkind", rule: report.RuleLostResult, shows: "panic", code: `
func demo() {
	if open(7, "/dev/null") == nil {
		panic("no error for the wrong kind")
	}
}
` + kindSwitch}),
	// The switch does not have the constant medium.
	{name: "otherknownkind", rule: report.RuleLostResult, shows: "panic", code: `
func demo() {
	if open(medium, "/dev/null") == nil {
		panic("no error for the kind medium")
	}
}

type kind uint8

const (
	medium kind = iota
	small
	large
)

func open(k kind, name string) error {
	switch k {
	case small:
		return os.WriteFile(name, []byte("s"), 0o600)
	case large:
		return os.WriteFile(name, []byte("large"), 0o600)
	default:
		fmt.Errorf("no kind %d", k)
	}
	return nil
}
`},
	// The type has no constants, or only one: it does not tell which values are usual.
	{name: "otherplain", rule: report.RuleLostResult, shows: "panic", code: `
func demo() {
	if open(7, "/dev/null") == nil {
		panic("no error for the wrong code")
	}
}

type code int

func open(c code, name string) error {
	switch c {
	case 1:
		return os.WriteFile(name, []byte("first"), 0o600)
	case 2:
		return os.WriteFile(name, []byte("second"), 0o600)
	default:
		fmt.Errorf("no code %d", c)
	}
	return nil
}
`},
	{name: "otherspecial", rule: report.RuleLostResult, shows: "panic", code: `
func demo() {
	if open(7, "/dev/null") == nil {
		panic("no error for the wrong code")
	}
}

type code int

const none code = 0

func open(c code, name string) error {
	switch c {
	case none:
		return os.WriteFile(name, []byte("first"), 0o600)
	case 1:
		return os.WriteFile(name, []byte("second"), 0o600)
	default:
		fmt.Errorf("no code %d", c)
	}
	return nil
}
`},
}

func TestOtherValues(t *testing.T) {
	t.Parallel()
	checkPaths(t, otherValueCases)
}
