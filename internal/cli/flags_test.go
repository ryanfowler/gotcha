package cli

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"strings"
	"testing"
)

func TestParseFlags(t *testing.T) {
	for _, tc := range []struct {
		args string // separated by spaces
		want string // format, jobs, out, fix, and the operands; or the error
	}{
		{"", "text 1  false []"},
		{"--format=json --jobs 2 --fix", "json 2  true []"},
		{"--out=a=b --format=", " 1 a=b false []"},
		{"-f json -j2 -o=x", "json 2 x false []"},
		{"--fix ./... --fix=false", "text 1  false [./...]"},
		{"a -j 2 b --fix", "text 2  true [a b]"},
		{"-j 2 -- --fix -j -- a", "text 2  false [--fix -j -- a]"},
		{"- -o -", "text 1 - false [-]"},
		{"--out --fix", "text 1 --fix false []"},
		// Short flags in one argument.
		{"-xj2 a", "text 2  true [a]"},
		{"-xo a", "text 1 a true []"},
		{"-x=false", "text 1  false []"},

		{"-h", flag.ErrHelp.Error()},
		{"a --help --nope", flag.ErrHelp.Error()},
		{"-xh", flag.ErrHelp.Error()},
		{"--nope=1", "unknown flag --nope"},
		{"--=1", "unknown flag --"},
		{"--j=1", "unknown flag --j"},
		{"-xz", `unknown flag -z in "-xz"`},
		{"-xé", `unknown flag -é in "-xé"`},
		{"--out", "the flag --out needs a value"},
		{"-xo", "the flag -o needs a value"},
		{"--jobs=x", `invalid value "x" for the flag --jobs: parse error`},
		{"-jx", `invalid value "x" for the flag -j: parse error`},
		{"--fix=maybe", `invalid value "maybe" for the flag --fix: parse error`},
		// The syntax of the package flag.
		{"-out=x", "write the flag -out with two hyphens, as --out"},
		{"-fix", "write the flag -fix with two hyphens, as --fix"},
		{"-help", "write the flag -help with two hyphens, as --help"},
	} {
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		format := fs.String("format", "text", "")
		jobs := fs.Int("jobs", 1, "")
		out := fs.String("out", "", "")
		fix := fs.Bool("fix", false, "")
		fs.BoolVar(fix, "x-long", false, "")
		shortFlags["x"] = "x-long"
		operands, err := parseFlags(fs, strings.Fields(tc.args))
		delete(shortFlags, "x")

		got := fmt.Sprint(*format, " ", *jobs, " ", *out, " ", *fix, " ", operands)
		if err != nil {
			got = err.Error()
		}
		if got != tc.want {
			t.Errorf("%q: got %q, want %q", tc.args, got, tc.want)
		}
		if tc.want == flag.ErrHelp.Error() && !errors.Is(err, flag.ErrHelp) {
			t.Errorf("%q: the error is not flag.ErrHelp", tc.args)
		}
	}
}

// Each short flag must name a flag of gotcha.
func TestShortFlags(t *testing.T) {
	var out, errOut bytes.Buffer
	Run(t.Context(), []string{"-h"}, &out, &errOut)
	for short, long := range shortFlags {
		if want := "  --" + long + ", -" + short + " "; !strings.Contains(out.String(), want) {
			t.Errorf("-h does not show %q", want)
		}
	}
}
