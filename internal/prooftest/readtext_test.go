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
	{name: "readtextsign", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read("-") }

func read(sign string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := strconv.ParseInt(sign+"9223372036854775808", 10, 64); err != nil {
		f.Close()
		return err
	}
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
	{name: "readtextyear", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read("2024") }

func read(year string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := time.Parse("2006-01-02", year+"-01-01"); err != nil {
		f.Close()
		return err
	}
	return nil
}
`},
	{name: "readtextleapday", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read("2024") }

func read(year string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := time.Parse(time.RFC3339, year+"-02-29T00:00:00Z"); err != nil {
		f.Close()
		return err
	}
	return nil
}
`},
	{name: "readtexttwofields", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read("2024", "7") }

func read(year, day string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := time.Parse("2006-Jan-2", year+"-Feb-"+day); err != nil {
		f.Close()
		return err
	}
	return nil
}
`},
	{name: "readtextanylayout", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read("2006-01", "02") }

func read(layout, text string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := time.Parse(layout, "2024-"+text); err != nil {
		f.Close()
		return err
	}
	return nil
}
`},
	{name: "readtextanybase", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read("7", 8) }

func read(text string, base int) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := strconv.ParseInt("1"+text, base, 64); err != nil {
		f.Close()
		return err
	}
	return nil
}
`},
	{name: "readtextbaseofletter", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read("7", 36) }

func read(text string, base int) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := strconv.ParseInt("z"+text, base, 64); err != nil {
		f.Close()
		return err
	}
	return nil
}
`},
	{name: "readtexthexstart", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read("x1f") }

func read(text string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := strconv.ParseUint("0"+text+"f", 0, 64); err != nil {
		f.Close()
		return err
	}
	return nil
}
`},
	{name: "readtextsubnet", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read("7.0") }

func read(text string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, _, err := net.ParseCIDR("10.0."+text+"/24"); err != nil {
		f.Close()
		return err
	}
	return nil
}
`},
	{name: "readtextfourparts", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read(10, 0, 0, 1) }

func read(a, b, c, d int) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, _, err := net.ParseCIDR(fmt.Sprintf("%d.%d.%d.%d/24", a, b, c, d)); err != nil {
		f.Close()
		return err
	}
	return nil
}
`},
	{name: "readtextoddhex", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read("a", "") }

func read(a, b string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := hex.DecodeString("abc"+a+b); err != nil {
		f.Close()
		return err
	}
	return nil
}
`},
	{name: "readtextobject", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read("1}") }

func read(text string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if err := json.Unmarshal([]byte(` + "`" + `{"a":` + "`" + `+text), new(any)); err != nil {
		f.Close()
		return err
	}
	return nil
}
`},
	{name: "readtexturlport", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read("::1]:80") }

func read(text string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := url.Parse("http://["+text); err != nil {
		f.Close()
		return err
	}
	return nil
}
`},
	{name: "readtextbool", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read("ue") }

func read(text string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := strconv.ParseBool("tr"+text); err != nil {
		f.Close()
		return err
	}
	return nil
}
`},
	{name: "readtextfloat32", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read("7") }

func read(text string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := strconv.ParseFloat("1e3"+text, 32); err != nil {
		f.Close()
		return err
	}
	return nil
}
`},
	{name: "readtextanyformat", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read("%vs", 7) }

func read(format string, list ...any) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := time.ParseDuration("1"+fmt.Sprintf(format, list...)); err != nil {
		f.Close()
		return err
	}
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
	{name: "readtextwronglayout", rule: report.RuleResourceLeak, code: `
func demo() { read("7") }

func read(text string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := time.Parse("2006-01-02", "x"+text); err != nil {
		f.Close()
		return err
	}
	return nil
}
`},
	{name: "readtextbignumber", rule: report.RuleResourceLeak, code: `
func demo() { read("7") }

func read(text string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := strconv.ParseInt("300"+text, 10, 8); err != nil {
		f.Close()
		return err
	}
	return nil
}
`},
	{name: "readtextbigfloat", rule: report.RuleResourceLeak, code: `
func demo() { read("7") }

func read(text string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := strconv.ParseFloat("1e39"+text, 32); err != nil {
		f.Close()
		return err
	}
	return nil
}
`},
	{name: "readtextwronghex", rule: report.RuleResourceLeak, code: `
func demo() { read("a") }

func read(a string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := hex.DecodeString("abc"+a+a); err != nil {
		f.Close()
		return err
	}
	return nil
}
`},
	{name: "readtextwrongletter", rule: report.RuleResourceLeak, code: `
func demo() { read("7", 10) }

func read(text string, base int) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := strconv.ParseInt("$"+text, base, 64); err != nil {
		f.Close()
		return err
	}
	return nil
}
`},
	{name: "readtextwrongaddress", rule: report.RuleResourceLeak, code: `
func demo() { read("7") }

func read(a string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, _, err := net.ParseCIDR("10.0.0.300"+a); err != nil {
		f.Close()
		return err
	}
	return nil
}
`},
	{name: "readtextwrongobject", rule: report.RuleResourceLeak, code: `
func demo() { read("1") }

func read(text string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if err := json.Unmarshal([]byte("x"+text), new(any)); err != nil {
		f.Close()
		return err
	}
	return nil
}
`},
	{name: "readtextletterofnumber", rule: report.RuleResourceLeak, code: `
func demo() { read(7) }

func read(n int) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := strconv.ParseBool(fmt.Sprintf("t%d", n)); err != nil {
		f.Close()
		return err
	}
	return nil
}
`},
	{name: "readtextemptyformat", rule: report.RuleResourceLeak, code: `
func demo() { read() }

func read() error {
	f, err := os.Open(fmt.Sprintf(""))
	if err != nil {
		return err
	}
	println(f.Name())
	return nil
}
`},
	{name: "readtextemptysum", rule: report.RuleResourceLeak, code: `
func demo() { read() }

func read() error {
	empty := ""
	f, err := os.Open(empty+fmt.Sprintf(""))
	if err != nil {
		return err
	}
	println(f.Name())
	return nil
}
`},
	{name: "readtextemptyargument", rule: report.RuleResourceLeak, code: `
func demo() { read() }

func read() error {
	f, err := os.Open(fmt.Sprintf("%s", ""))
	if err != nil {
		return err
	}
	println(f.Name())
	return nil
}
`},
	{name: "readtextformatonly", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read() }

func read() error {
	f, err := os.Open(fmt.Sprintf("."))
	if err != nil {
		return err
	}
	println(f.Name())
	return nil
}
`},
}

// TestReadTexts is TestPathsOccur for readTextCases.
func TestReadTexts(t *testing.T) {
	t.Parallel()
	checkPaths(t, readTextCases)
}
