package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// helperListCases have a loop over a list from a function of the package. The loop does not close its file. In the cases that show something,
// the function gives a list with an element. In the others, the list is always empty, or the condition for an element never occurs.
var helperListCases = []pathCase{
	{name: "helperlistall", rule: report.RuleResourceLeak, shows: "file", code: readsAll + `
func list(text string) ([]string, error) {
	if len(os.Args) > 9 {
		return nil, errors.New("too many arguments")
	}
	files := strings.Split(text, "\n")
	var names []string
	for _, file := range files {
		names = append(names, file)
	}
	return names, nil
}
`},
	{name: "helperlistliteral", rule: report.RuleResourceLeak, shows: "file", code: readsAll + `
func list(text string) ([]string, error) {
	if _, err := os.Stat("."); err != nil {
		return nil, err
	}
	return []string{strings.Split(text, "\n")[0]}, nil
}
`},
	{name: "helperlistpart", rule: report.RuleResourceLeak, shows: "file", code: readsAll + parts + `
func isPart(file string) bool { return !strings.HasSuffix(file, "8") }
`},
	{name: "helperlistnonumber", rule: report.RuleResourceLeak, shows: "file", code: readsAll + parts + `
func isPart(file string) bool {
	_, err := strconv.Atoi(file)
	return err != nil
}
`},
	// The other programs show nothing.
	{name: "helperlistnever", rule: report.RuleResourceLeak, code: readsAll + `
func list(text string) ([]string, error) {
	if _, err := os.Stat("."); err != nil {
		return nil, err
	}
	return nil, nil
}
`},
	{name: "helperlistnoarray", rule: report.RuleResourceLeak, code: readsAll + `
func list(text string) ([]string, error) {
	if _, err := os.Stat("."); err != nil {
		return nil, err
	}
	return []string{}, nil
}
`},
	{name: "helperlistwitherror", rule: report.RuleResourceLeak, code: readsAll + `
func list(text string) ([]string, error) {
	if _, err := os.Stat("."); err != nil {
		return nil, err
	}
	return []string{text}, errors.New("more")
}
`},
	{name: "helperlistnopart", rule: report.RuleResourceLeak, code: readsAll + parts + `
func isPart(file string) bool { return false }
`},
	{name: "helperlistnotthis", rule: report.RuleResourceLeak, code: readsAll + parts + `
func isPart(file string) bool {
	_, err := strconv.Atoi("x" + file)
	return err == nil
}
`},
	{name: "helperlistconstant", rule: report.RuleResourceLeak, code: readsAll + parts + `
func isPart(file string) bool {
	_, err := strconv.Atoi("x")
	return err == nil
}
`},
	{name: "helperlistprefix", rule: report.RuleResourceLeak, code: readsAll + parts + `
func isPart(file string) bool {
	if !strings.HasPrefix(file, "x") {
		return false
	}
	_, err := strconv.Atoi(file)
	return err == nil
}
`},
	{name: "helperlistopposite", rule: report.RuleResourceLeak, code: readsAll + `
func list(text string) ([]string, error) {
	if len(os.Args) > 9 {
		return nil, errors.New("too many arguments")
	}
	files := strings.Split(text, "\n")
	var names []string
	for _, file := range files {
		if strings.HasSuffix(file, "8") {
			continue
		}
		if isDir(file) {
			names = append(names, file)
		}
	}
	return names, nil
}

func isDir(file string) bool { return strings.HasSuffix(file, "8") }
`},
	{name: "helperlistnofiles", rule: report.RuleResourceLeak, code: readsAll + `
func list(text string) ([]string, error) {
	if len(os.Args) > 9 {
		return nil, errors.New("too many arguments")
	}
	files := strings.Split(text, "\n")
	var names []string
	for _, file := range files {
		if isEmpty(files) {
			names = append(names, file)
		}
	}
	return names, nil
}

func isEmpty(files []string) bool { return len(files) == 0 }
`},
	{name: "helperlisterror", rule: report.RuleResourceLeak, code: readsAll + `
func list(text string) ([]string, error) {
	_, err := os.Stat(".")
	if err != nil {
		return nil, err
	}
	files := strings.Split(text, "\n")
	var names []string
	for _, file := range files {
		if fails(err) {
			names = append(names, file)
		}
	}
	return names, nil
}

func fails(err error) bool { return err != nil }
`},
	{name: "helperlistexamined", code: `
func demo() { inDir(func(text string) { Read(text) }) }

func Read(text string) error {
	names, err := list(text)
	if err != nil {
		return err
	}
	if len(names) > 0 {
		return nil
	}
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		if _, err := f.Stat(); err != nil {
			return err
		}
		f.Close()
	}
	return nil
}
` + inDir + parts + `
func isPart(file string) bool { return !strings.HasSuffix(file, "8") }
`},
}

// readsAll has the function Read, which does not close the first file of the list if the write fails: the file is only for reading.
const readsAll = `
func demo() { inDir(func(text string) { Read(text) }) }

func Read(text string) error {
	names, err := list(text)
	if err != nil {
		return err
	}
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		if _, err := f.WriteString("x"); err != nil {
			return err
		}
		f.Close()
	}
	return nil
}
` + inDir

// inDir runs a function with a text that has a line for each of the files 7 and x, and for the directory 8.
const inDir = `
func inDir(run func(text string)) {
	dir, err := os.MkdirTemp("", "list")
	if err != nil {
		return
	}
	defer os.RemoveAll(dir)
	os.WriteFile(filepath.Join(dir, "7"), nil, 0o600)
	os.WriteFile(filepath.Join(dir, "x"), nil, 0o600)
	os.Mkdir(filepath.Join(dir, "8"), 0o700)
	run(filepath.Join(dir, "7") + "\n" + filepath.Join(dir, "x") + "\n" + filepath.Join(dir, "8"))
}
`

// parts has the function list, which gives the files for which isPart is true.
const parts = `
func list(text string) ([]string, error) {
	if len(os.Args) > 9 {
		return nil, errors.New("too many arguments")
	}
	files := strings.Split(text, "\n")
	var names []string
	for _, file := range files {
		if isPart(file) {
			names = append(names, file)
		}
	}
	return names, nil
}
`

// TestHelperLists is TestPathsOccur for helperListCases.
func TestHelperLists(t *testing.T) {
	t.Parallel()
	checkPaths(t, helperListCases)
}
