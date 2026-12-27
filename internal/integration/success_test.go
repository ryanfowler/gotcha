package integration

import (
	"slices"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestSuccessOfOtherPackages tests that a fact tells if a function of a different package can succeed, and if it can fail with a different
// error than the target of a test. Each function opens a file, and does not close it after such a result.
func TestSuccessOfOtherPackages(t *testing.T) {
	const (
		succeeds = "if err := CALL; err == nil {\n\t\treturn nil\n\t}"
		differs  = "if err := CALL; err != nil && !errors.Is(err, sub.ErrOne) {\n\t\treturn nil\n\t}"
		status   = "resp, err := CALL\n\tif resp.StatusCode == 200 {\n\t\tif err != nil {\n\t\t\treturn err\n\t\t}\n\t}"
		copies   = "if _, err := io.Copy(CALL, f); err != nil {\n\t\treturn err\n\t}"
	)
	cases := []struct {
		name, code, call string
		occurs           bool
	}{
		{"always", succeeds, "sub.Always()", false},
		{"alwaysLibrary", succeeds, "sub.AlwaysLibrary()", false},
		{"bad", succeeds, "sub.Check(true)", false},
		{"good", succeeds, "sub.Check(false)", true},
		{"unknown", succeeds, "sub.Named(name)", true},
		{"empty", succeeds, `sub.Named("")`, false},
		{"strict", succeeds, "(&sub.Options{Strict: true}).Check()", false},
		{"onlyOne", differs, "sub.OnlyOne()", false},
		{"other", differs, "sub.Other()", true},
		{"status", status, "sub.Fetch(name)", false},
		{"null", copies, "sub.Null", true},
		{"replaced", copies, "sub.Replaced", false},
	}
	var main strings.Builder
	main.WriteString("package main\n\nimport (\n\t\"errors\"\n\t\"io\"\n\t\"os\"\n\n\t\"example.com/demo/sub\"\n)\n\nvar _ = errors.Is\nvar _ io.Reader\n")
	main.WriteString("\nfunc main() {\n")
	for _, tc := range cases {
		main.WriteString("\t" + tc.name + "(os.Args[1])\n")
	}
	main.WriteString("}\n")
	for _, tc := range cases {
		main.WriteString("\nfunc " + tc.name + "(name string) error {\n\tf, err := os.Open(name)\n\tif err != nil {\n\t\treturn err\n\t}\n\t" +
			strings.Replace(tc.code, "CALL", tc.call, 1) + "\n\treturn f.Close()\n}\n")
	}
	clitest.Module(t, map[string]string{
		"main.go": main.String(),
		"sub/sub.go": `package sub

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
)

var ErrOne = errors.New("one")

func Always() error { return ErrOne }

func AlwaysLibrary() error { return os.ErrInvalid }

func Check(strict bool) error {
	if strict {
		return ErrOne
	}
	return nil
}

func Named(name string) error {
	if name == "" {
		return ErrOne
	}
	return nil
}

type Options struct{ Strict bool }

func (o *Options) Check() error {
	if o.Strict {
		return ErrOne
	}
	return nil
}

func OnlyOne() error {
	if _, err := os.Stat("missing"); err != nil {
		return fmt.Errorf("a: %w", ErrOne)
	}
	return nil
}

func Other() error {
	if _, err := os.Stat("missing"); err != nil {
		return err
	}
	return nil
}

func Fetch(name string) (*http.Response, error) {
	if name == "" {
		return &http.Response{StatusCode: 500, Body: http.NoBody}, ErrOne
	}
	return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
}

type sink struct{}

func (sink) Write(data []byte) (int, error) { return len(data), nil }

// Null has one value. The function Replace changes Replaced, thus nobody knows its type.
var Null, Replaced io.Writer = sink{}, sink{}

func Replace(w io.Writer) { Replaced = w }
`,
	})
	lines := strings.Split(main.String(), "\n")
	proven := make(map[string]bool) // by the name of the function
	for _, f := range clitest.JSONReport(t, "--enable=leaks", "./...").Findings {
		if f.Rule != report.RuleResourceLeak || f.Confidence != report.ConfidenceProven {
			continue
		}
		for _, line := range slices.Backward(lines[:f.Line]) {
			if after, ok := strings.CutPrefix(line, "func "); ok {
				name, _, _ := strings.Cut(after, "(")
				proven[name] = true
				break
			}
		}
	}
	for _, tc := range cases {
		if got := proven[tc.name]; got != tc.occurs {
			t.Errorf("%s: proven %v, want %v", tc.name, got, tc.occurs)
		}
	}
}
