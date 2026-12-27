package prooftest

import (
	"fmt"

	"github.com/ryanfowler/gotcha/internal/report"
)

// textCases returns functions with a deferred nil error that needs a condition about a part of a text. The part never has some texts: the name
// after the last "/" contains no "/". If the condition is possible, demo gets there with the name in the case.
func textCases() (cases []pathCase) {
	const (
		base = `base := name[strings.LastIndex(name, "/")+1:]; `
		scan = `s := bufio.NewScanner(strings.NewReader(name)); s.Scan(); `
		rest = `data := []byte("ab"); n, _ := reader(name).Read(data); `
		read = `line, _ := bufio.NewReader(strings.NewReader(name)).ReadString('\n'); `
	)
	for i, c := range []struct{ before, cond, name string }{
		// No run gets to the error.
		{base, `strings.Contains(base, "/")`, ""},
		{base, `strings.Index(base, "/") >= 0`, ""},
		{base, `base == "/"`, ""},
		{base, `string([]byte(base)) == "/"`, ""},
		{base, `len(base) > 0 && base[0] == '/'`, ""},
		{base, `contains(base, "/", 3)`, ""},
		{base, `strings.TrimSpace(base) == "a/b"`, ""},
		{``, `strings.Contains(name[:strings.Index(name+"/", "/")], "/")`, ""},
		{`i := strings.Index(name, "/"); `, `i >= 0 && len(name[:i]) != i`, ""},
		{``, `len(name) > 2 && name[:2] == "abc"`, ""},
		{`before, _, _ := strings.Cut(name, "/"); `, `strings.Contains(before, "/")`, ""},
		{``, `strings.Contains(strings.Split(name, "/")[0], "/")`, ""},
		{`parts := strings.Fields(name); `, `len(parts) > 0 && parts[0] == ""`, ""},
		{`parts := strings.Fields(name); `, `len(parts) > 0 && strings.Contains(parts[0], " ")`, ""},
		{``, `strings.Contains(filepath.Base(name), "/x")`, ""},
		{``, `filepath.Base(name) == ""`, ""},
		{scan, `strings.Contains(s.Text(), "\n")`, ""},
		{read, `line == "a"`, ""},
		// The place comes from a function that reads.
		{rest, `string(data[n:]) == "x"`, ""},
		{`n, _ := place(name); `, `name[:n] == "a/b"`, ""},
		{`n, _ := place(name); `, `name[n:] == "x"`, ""},
		{rest, `len(data[n:]) == 9`, ""},
		{rest, `n < len(data) && data[n:][0] == 'x'`, ""},
		{``, `strings.HasPrefix(strings.TrimSpace(name), " ")`, ""},
		{``, `strings.TrimSpace(name) == " "`, ""},
		{``, `strings.Contains(strings.ToLower(name), "A")`, ""},
		// Some name gets there, but the search does not follow a recursive function to its end.
		{``, `trimmed(name, "/", 3) == ""`, ""},
		// Some name gets there.
		{``, `strings.TrimSpace(name) == ""`, " "},
		{``, `strings.Split(name, "/")[0] == "a"`, "a/b"},
		{``, `strings.TrimPrefix(name, "/") == "a"`, "/a"},
		{``, `strings.Index(name, "/") == 5`, "aaaaa/"},
	} {
		kind, name := "", c.name
		if c.name != "" {
			kind = "panic"
		} else {
			name = " a/b "
		}
		cases = append(cases, pathCase{name: fmt.Sprintf("textpart%d", i), rule: report.RuleDeferredNilError, shows: kind, code: fmt.Sprintf(`
func demo() {
	if err := Read(%q); err != nil && successes > 0 {
		panic("the deferred call got no error")
	}
}

var successes int

func done(err error) {
	if err == nil {
		successes++
	}
}

func Read(name string) (err error) {
	defer done(err)
	%s
	if %s {
		return errors.New("the name is wrong")
	}
	_, err = os.ReadFile("missing")
	return nil
}

func reader(name string) io.Reader { return strings.NewReader(name) }

func place(name string) (int, error) {
	i := strings.Index(name, "/")
	if i < 0 {
		return 0, errors.New("the name has no slash")
	}
	return i, nil
}

func contains(text, part string, n int) bool {
	if n > 0 {
		return contains(text, part, n-1)
	}
	return strings.Contains(text, part)
}

func trimmed(text, part string, n int) string {
	if n > 0 {
		return trimmed(text, part, n-1)
	}
	return strings.TrimPrefix(text, part)
}
`, name, c.before, c.cond)})
	}
	return cases
}
