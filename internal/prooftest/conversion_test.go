package prooftest

import "github.com/ryanfowler/gotcha/internal/report"

// conversionCases have a condition about the result of a conversion between integer types. A large number becomes negative, and a negative
// number becomes large.
var conversionCases = []pathCase{
	{name: "convertlarge", code: `
func demo() { work(1<<64 - 1) }

func work(u uint64) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if int64(u) < 0 {
		return f.Close()
	}
	return nil
}
`},
	{name: "convertlargereal", shows: "file", rule: report.RuleResourceLeak, code: `
func demo() { work(1<<64 - 1) }

func work(u uint64) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if int64(u) >= 0 {
		return f.Close()
	}
	return nil
}
`},
	{name: "convertsmall", shows: "file", rule: report.RuleResourceLeak, code: `
func demo() { work(7) }

func work(u uint64) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if int64(u) < 0 {
		return f.Close()
	}
	return nil
}
`},
	{name: "convertnegative", shows: "file", rule: report.RuleResourceLeak, code: `
func demo() { work(-1) }

func work(n int) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if uint64(n) < 100 {
		return f.Close()
	}
	return nil
}
`},
	{name: "convertlength", shows: "file", rule: report.RuleResourceLeak, code: `
func demo() { work([]int{1, 2}) }

func work(all []int) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if uint32(len(all)) > 1 {
		return nil
	}
	return f.Close()
}
`},
	{name: "convertoutside", shows: "file", rule: report.RuleResourceLeak, code: `
func demo() { Work(1<<64 - 1) }

func Work(u uint64) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if int64(u) < 0 {
		return nil
	}
	return f.Close()
}
`},
	// No int8 is 200 after the conversion.
	{name: "convertwider", rule: report.RuleResourceLeak, code: `
func demo() { Work(-56) }

func Work(n int8) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if uint16(n) == 200 {
		return nil
	}
	return f.Close()
}
`},
	{name: "convertmask", rule: report.RuleResourceLeak, code: `
func demo() { Work(255) }

func Work(n uint8) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if int(n)&256 != 0 {
		return nil
	}
	return f.Close()
}
`},
	{name: "convertmaskreal", shows: "file", rule: report.RuleResourceLeak, code: `
func demo() { Work(255) }

func Work(n uint8) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if int(n)&128 != 0 {
		return nil
	}
	return f.Close()
}
`},
	{name: "convertmasknamed", rule: report.RuleResourceLeak, code: `
type bits uint16

func demo() { Work(255) }

func Work(n uint8) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if x := bits(uint16(n)); x&0x100 != 0 {
		return nil
	}
	return f.Close()
}
`},
	{name: "convertmaskother", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { Work(0) }

func Work(n uint8) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if uint16(n)&0x101 != 0x100 {
		return nil
	}
	return f.Close()
}
`},
	{name: "convertmasklow", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { Work(1) }

func Work(n uint8) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if uint16(n)&0x101 != 0 {
		return nil
	}
	return f.Close()
}
`},
	{name: "convertgeneric", rule: report.RuleResourceLeak, code: `
func demo() { Work(int8(-1)); Work(uint8(255)) }

func Work[T ~int8 | ~uint8](n T) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if uint16(n) == 256 {
		return nil
	}
	return f.Close()
}
`},
	// A different function examines the converted number.
	{name: "convertmaskparameter", rule: report.RuleResourceLeak, code: `
func demo() { Work(255) }

func Work(n uint8) { open(uint16(n)) }

func open(n uint16) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if n&0x100 != 0 {
		return nil
	}
	return f.Close()
}
`},
}
