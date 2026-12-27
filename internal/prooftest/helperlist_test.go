package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// helperListCases have a loop over a list from a function of the package. The loop does not close its file. In the cases that show something,
// the function gives a list with an element. In the others, the list is always empty, or the condition for an element never occurs.
var helperListCases = []pathCase{
	{name: "helperlistall", rule: report.RuleResourceLeak, shows: "file", code: readsAll + `
func list(dir string) ([]string, error) {
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, file := range files {
		names = append(names, filepath.Join(dir, file.Name()))
	}
	return names, nil
}
`},
	{name: "helperlistliteral", rule: report.RuleResourceLeak, shows: "file", code: readsAll + `
func list(dir string) ([]string, error) {
	if _, err := os.Stat(dir); err != nil {
		return nil, err
	}
	return []string{filepath.Join(dir, "7")}, nil
}
`},
	{name: "helperlistpart", rule: report.RuleResourceLeak, shows: "file", code: readsAll + parts + `
func isPart(file os.DirEntry) bool { return !file.IsDir() }
`},
	{name: "helperlistnumber", rule: report.RuleResourceLeak, shows: "file", code: readsAll + parts + `
func isPart(file os.DirEntry) bool {
	if file.IsDir() {
		return false
	}
	_, err := strconv.Atoi(file.Name())
	return err == nil
}
`},
	{name: "helperlistnonumber", rule: report.RuleResourceLeak, shows: "file", code: readsAll + parts + `
func isPart(file os.DirEntry) bool {
	if file.IsDir() {
		return false
	}
	_, err := strconv.Atoi(file.Name())
	return err != nil
}
`},
	// The other programs show nothing.
	{name: "helperlistnever", rule: report.RuleResourceLeak, code: readsAll + `
func list(dir string) ([]string, error) {
	if _, err := os.Stat(dir); err != nil {
		return nil, err
	}
	return nil, nil
}
`},
	{name: "helperlistnoarray", rule: report.RuleResourceLeak, code: readsAll + `
func list(dir string) ([]string, error) {
	if _, err := os.Stat(dir); err != nil {
		return nil, err
	}
	return []string{}, nil
}
`},
	{name: "helperlistwitherror", rule: report.RuleResourceLeak, code: readsAll + `
func list(dir string) ([]string, error) {
	if _, err := os.Stat(dir); err != nil {
		return nil, err
	}
	return []string{dir}, errors.New("more")
}
`},
	{name: "helperlistnopart", rule: report.RuleResourceLeak, code: readsAll + parts + `
func isPart(file os.DirEntry) bool { return false }
`},
	{name: "helperlistnotthis", rule: report.RuleResourceLeak, code: readsAll + parts + `
func isPart(file os.DirEntry) bool {
	_, err := strconv.Atoi("x" + file.Name())
	return err == nil
}
`},
	{name: "helperlistconstant", rule: report.RuleResourceLeak, code: readsAll + parts + `
func isPart(file os.DirEntry) bool {
	_, err := strconv.Atoi("x")
	return err == nil
}
`},
	{name: "helperlistprefix", rule: report.RuleResourceLeak, code: readsAll + parts + `
func isPart(file os.DirEntry) bool {
	if !strings.HasPrefix(file.Name(), "x") {
		return false
	}
	_, err := strconv.Atoi(file.Name())
	return err == nil
}
`},
	{name: "helperlistopposite", rule: report.RuleResourceLeak, code: readsAll + `
func list(dir string) ([]string, error) {
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, file := range files {
		if file.IsDir() {
			continue
		}
		if isDir(file) {
			names = append(names, filepath.Join(dir, file.Name()))
		}
	}
	return names, nil
}

func isDir(file os.DirEntry) bool { return file.IsDir() }
`},
	{name: "helperlistnofiles", rule: report.RuleResourceLeak, code: readsAll + `
func list(dir string) ([]string, error) {
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, file := range files {
		if isEmpty(files) {
			names = append(names, filepath.Join(dir, file.Name()))
		}
	}
	return names, nil
}

func isEmpty(files []os.DirEntry) bool { return len(files) == 0 }
`},
	{name: "helperlisterror", rule: report.RuleResourceLeak, code: readsAll + `
func list(dir string) ([]string, error) {
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, file := range files {
		if fails(err) {
			names = append(names, filepath.Join(dir, file.Name()))
		}
	}
	return names, nil
}

func fails(err error) bool { return err != nil }
`},
	{name: "helperlistexamined", code: `
func demo() { inDir(func(dir string) { Read(dir) }) }

func Read(dir string) error {
	names, err := list(dir)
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
func isPart(file os.DirEntry) bool { return !file.IsDir() }
`},
}

// readsAll has the function Read, which does not close the first file of the list if the write fails: the file is only for reading.
const readsAll = `
func demo() { inDir(func(dir string) { Read(dir) }) }

func Read(dir string) error {
	names, err := list(dir)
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

// inDir runs a function with a directory that has the files 7 and x, and the directory 8.
const inDir = `
func inDir(run func(dir string)) {
	dir, err := os.MkdirTemp("", "list")
	if err != nil {
		return
	}
	defer os.RemoveAll(dir)
	os.WriteFile(filepath.Join(dir, "7"), nil, 0o600)
	os.WriteFile(filepath.Join(dir, "x"), nil, 0o600)
	os.Mkdir(filepath.Join(dir, "8"), 0o700)
	run(dir)
}
`

// parts has the function list, which gives the files for which isPart is true.
const parts = `
func list(dir string) ([]string, error) {
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, file := range files {
		if isPart(file) {
			names = append(names, filepath.Join(dir, file.Name()))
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
