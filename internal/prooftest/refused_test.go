package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// refusedCases do not close a file after a call that needs a success. The cases that show nothing give the call an argument that its function
// refuses.
var refusedCases = []pathCase{
	// The name of the file.
	{name: "refusedname", rule: report.RuleResourceLeak, code: `
func demo() { open("") }

func open(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if len(os.Args) > 0 {
		return errors.New("no root")
	}
	return f.Close()
}
`},
	{name: "refusednamethrough", rule: report.RuleResourceLeak, code: `
func demo() { start("") }

func start(name string) error { return open(name) }

func open(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if len(os.Args) > 0 {
		return errors.New("no root")
	}
	return f.Close()
}
`},
	{name: "refusednameonce", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { open(""); open(".") }

func open(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if len(os.Args) > 0 {
		return errors.New("no root")
	}
	return f.Close()
}
`},
	{name: "refusednamedefault", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read("") }

func openOr(name string) (*os.File, error) {
	if name == "" {
		name = "."
	}
	return os.Open(name)
}

func read(name string) error {
	f, err := openOr(name)
	if err != nil {
		return err
	}
	if len(os.Args) > 0 {
		return errors.New("no copy")
	}
	return f.Close()
}
`},
	{name: "refusednameinside", rule: report.RuleResourceLeak, code: `
func demo() { read("") }

func openAt(name string) (*os.File, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, fmt.Errorf("open: %w", err)
	}
	return f, nil
}

func read(name string) error {
	f, err := openAt(name)
	if err != nil {
		return err
	}
	if len(os.Args) > 0 {
		return errors.New("no copy")
	}
	return f.Close()
}
`},
	{name: "refusednamepart", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { open("") }

func open(name string) error {
	f, err := os.Open("./" + name)
	if err != nil {
		return err
	}
	if len(os.Args) > 0 {
		return errors.New("no root")
	}
	return f.Close()
}
`},
	// The text for a number.
	{name: "refusedtext", rule: report.RuleResourceLeak, code: `
func demo() { open("x") }

func open(name string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := strconv.Atoi(name); err == nil {
		return errors.New("no root")
	}
	return f.Close()
}
`},
	{name: "refusedtextnumber", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { open("7") }

func open(name string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := strconv.Atoi(name); err == nil {
		return errors.New("no root")
	}
	return f.Close()
}
`},
	// A file that is nil.
	{name: "refusednil", rule: report.RuleResourceLeak, code: `
func demo() { save(nil) }

func save(in *os.File) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := in.Read(make([]byte, 1)); err == nil {
		return errors.New("a second copy")
	}
	return f.Close()
}
`},
	{name: "refusednilfails", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { save(nil) }

func save(in *os.File) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := in.Read(make([]byte, 1)); err != nil {
		return errors.New("a second copy")
	}
	return f.Close()
}
`},
	{name: "refusednilonce", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() {
	save(nil)
	in, err := os.Open(os.Args[0])
	if err != nil {
		return
	}
	defer in.Close()
	save(in)
}

func save(in *os.File) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := in.Read(make([]byte, 1)); err == nil {
		return errors.New("a second copy")
	}
	return f.Close()
}
`},
	// A file that the caller closes before the call.
	{name: "refusedclosed", rule: report.RuleResourceLeak, code: `
func demo() {
	in, err := os.Open(os.Args[0])
	if err != nil {
		return
	}
	in.Close()
	save(in)
}

func save(in *os.File) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := io.ReadAll(in); err == nil {
		return errors.New("a second copy")
	}
	return f.Close()
}
`},
	{name: "refusedclosedinside", rule: report.RuleResourceLeak, code: `
func demo() {
	in, err := os.Open(os.Args[0])
	if err != nil {
		return
	}
	in.Close()
	save(in)
}

func save(in *os.File) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := parse(in); err == nil {
		return errors.New("a second copy")
	}
	return f.Close()
}

func parse(r io.Reader) (int, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return 0, err
	}
	return len(data), nil
}
`},
	{name: "refusedclosedignored", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() {
	in, err := os.Open(os.Args[0])
	if err != nil {
		return
	}
	in.Close()
	save(in)
}

func save(in *os.File) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := parse(in); err == nil {
		return errors.New("a second copy")
	}
	return f.Close()
}

func parse(r io.Reader) (int, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return 0, nil
	}
	return len(data), nil
}
`},
	{name: "refusedcloselater", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() {
	in, err := os.Open(os.Args[0])
	if err != nil {
		return
	}
	defer in.Close()
	save(in)
}

func save(in *os.File) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := io.ReadAll(in); err == nil {
		return errors.New("a second copy")
	}
	return f.Close()
}
`},
	{name: "refusedcloseafter", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() {
	in, err := os.Open(os.Args[0])
	if err != nil {
		return
	}
	save(in)
	in.Close()
}

func save(in *os.File) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := io.ReadAll(in); err == nil {
		return errors.New("a second copy")
	}
	return f.Close()
}
`},
	{name: "refusedclosesometimes", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() {
	in, err := os.Open(os.Args[0])
	if err != nil {
		return
	}
	if len(os.Args) > 5 {
		in.Close()
	}
	save(in)
	in.Close()
}

func save(in *os.File) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := io.ReadAll(in); err == nil {
		return errors.New("a second copy")
	}
	return f.Close()
}
`},
	{name: "refusedclosenew", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() {
	in, err := os.Open(os.Args[0])
	if err != nil {
		return
	}
	in.Close()
	if in, err = os.Open(os.Args[0]); err != nil {
		return
	}
	save(in)
	in.Close()
}

func save(in *os.File) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := io.ReadAll(in); err == nil {
		return errors.New("a second copy")
	}
	return f.Close()
}
`},
}

// TestCallsCanSucceed is TestPathsOccur for refusedCases.
func TestCallsCanSucceed(t *testing.T) {
	t.Parallel()
	checkPaths(t, refusedCases)
}
