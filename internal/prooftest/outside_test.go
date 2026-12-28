package prooftest

import (
	"path"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestCallersOutside checks that a finding is proven only if code of other modules can call the function with the necessary argument. Read has a
// deferred nil error if n is 7. Each case is a package, so that one run of gotcha is sufficient.
func TestCallersOutside(t *testing.T) {
	const (
		body = `(n int) (err error) {
	defer done(err)
	if n == 7 {
		return errors.New("x")
	}
	_, err = os.ReadFile("missing")
	return nil
}

func done(err error) {
	if err == nil {
		println("no error")
	}
}

`
		method   = "type client struct{ size int }\n\nfunc (c *client) Read" + body
		function = "func Read" + body
	)
	cases := []struct {
		dir, code string
		canOccur  bool
	}{
		// Other code has no client, and the code of the package never uses 7.
		{"hidden", method + `func Demo() error { c := &client{}; return c.Read(1) }
`, false},
		{"hiddenvariable", method + `var shared = &client{}

func Demo() error { return shared.Read(1) }
`, false},
		{"hiddenfield", method + `type Service struct{ c client }

func (s *Service) Demo() error { return s.c.Read(1) }
`, false},
		// Other code can get a client.
		{"result", method + `func New() *client { return &client{} }
`, true},
		{"list", method + `func New() map[string][]*client { return map[string][]*client{"a": {{}}} }
`, true},
		{"callback", method + `func Each(f func(c *client)) { f(&client{}) }
`, true},
		{"variable", method + `var Default = &client{}
`, true},
		{"field", method + `type Service struct{ Client *client }
`, true},
		{"embedded", method + `type Service struct{ client }
`, true},
		{"method", method + `type Service struct{}

func (*Service) Client() *client { return &client{} }
`, true},
		{"asinterface", method + `type Reader interface{ Read(n int) error }

func New() Reader { return &client{} }
`, true},
		// Only the module can call the function of an internal package.
		{"internal/one", function, false},
		{"internal/unused", function, false},
		{"exported", function, true},
	}
	files := map[string]string{"use/use.go": `package use

import "example.com/demo/internal/one"

func One() error { return one.Read(1) }
`}
	for _, c := range cases {
		files[c.dir+"/read.go"] = "package " + path.Base(c.dir) + "\n\nimport (\n\t\"errors\"\n\t\"os\"\n)\n\n" + c.code
	}
	clitest.Module(t, files)
	confidence := make(map[string]string)
	for _, f := range clitest.JSONReport(t, "./...").Findings {
		if f.Rule == report.RuleDeferredNilError {
			confidence[f.Package] = string(f.Confidence)
		}
	}
	for _, c := range cases {
		want := string(report.ConfidenceLikely)
		if c.canOccur {
			want = string(report.ConfidenceProven)
		}
		if got := confidence["example.com/demo/"+c.dir]; got != want {
			t.Errorf("%s: got %q, want %q", c.dir, got, want)
		}
	}
}
