package driver

import (
	"slices"
	"testing"

	"golang.org/x/tools/go/packages"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestDecide32(t *testing.T) {
	const counterCode = `
type Counter struct {
	id int32
	n  int64
}

func (c *Counter) Add() { atomic.AddInt64(&c.n, 1) }
`
	t.Run("dep type error on 32-bit drops finding", func(t *testing.T) {
		testModule(t, map[string]string{
			"dep/a.go": "package dep\n\nconst Big int = 1 << 40\n",
			"p/a.go":   "package p\n\nimport (\n\t\"sync/atomic\"\n\t\"example.com/m/dep\"\n)\n\nvar _ = dep.Big\n" + counterCode,
		})
		rep, broken, err := Run(t.Context(), testSuite(t, report.RuleAtomicAlign32), []string{"./p"}, Options{Jobs: 2})
		if err != nil || broken != nil {
			t.Fatalf("err = %v, broken = %v", err, broken)
		}
		if len(rep.Findings) != 0 {
			t.Fatalf("got %d findings, want 0", len(rep.Findings))
		}
	})

	t.Run("dep cgo keeps assumption", func(t *testing.T) {
		testModule(t, map[string]string{
			"dep/a.go":   "//go:build !386 && !arm\n\npackage dep\n\nconst Val = 1\n",
			"dep/b.go":   "package dep\n\nvar Use = Val\n",
			"dep/cgo.go": "package dep\n\nimport \"C\"\n\nvar _ = C.int(0)\n",
			"p/a.go":     "package p\n\nimport (\n\t\"sync/atomic\"\n\t\"example.com/m/dep\"\n)\n\nvar _ = dep.Use\n" + counterCode,
		})
		rep, broken, err := Run(t.Context(), testSuite(t, report.RuleAtomicAlign32), []string{"./p"}, Options{Jobs: 2})
		if err != nil || broken != nil {
			t.Fatalf("err = %v, broken = %v", err, broken)
		}
		if len(rep.Findings) != 1 {
			t.Fatalf("got %d findings, want 1", len(rep.Findings))
		}
		if !slices.Contains(rep.Findings[0].Assumptions, report.Assumes32Bit) {
			t.Errorf("assumptions = %v, want %q", rep.Findings[0].Assumptions, report.Assumes32Bit)
		}
	})

	t.Run("dep type error overrides package error", func(t *testing.T) {
		testModule(t, map[string]string{
			"dep/a.go": "package dep\n\nconst Big int = 1 << 40\n",
			"p/a.go":   "//go:build !386 && !arm\n\npackage p\n\nconst Local = 1\n",
			"p/b.go":   "package p\n\nimport (\n\t\"sync/atomic\"\n\t\"example.com/m/dep\"\n)\n\nvar _ = dep.Big\nvar _ = Local\n" + counterCode,
			"p/cgo.go": "package p\n\nimport \"C\"\n\nvar _ = C.int(0)\n",
		})
		rep, broken, err := Run(t.Context(), testSuite(t, report.RuleAtomicAlign32), []string{"./p"}, Options{Jobs: 2})
		if err != nil || broken != nil {
			t.Fatalf("err = %v, broken = %v", err, broken)
		}
		if len(rep.Findings) != 0 {
			t.Fatalf("got %d findings, want 0", len(rep.Findings))
		}

		// Also check directly that an import's never beats a list error on pkg itself.
		depPkg := &packages.Package{PkgPath: "example.com/dep"}
		pkg := &packages.Package{
			PkgPath: "example.com/p",
			Imports: map[string]*packages.Package{"example.com/dep": depPkg},
			Errors:  []packages.Error{{Kind: packages.ListError, Msg: "list error"}},
		}
		deps := map[*packages.Package]*platformEntry{depPkg: {result: never}}
		if _, got := checkPlatformOne(t.Context(), pkg, "", nil, false, deps); got != never {
			t.Errorf("checkPlatformOne = %v, want never", got)
		}
	})

	t.Run("field of imported unexported struct is proven", func(t *testing.T) {
		testModule(t, map[string]string{
			"dep/a.go": "package dep\n\ntype inner struct {\n\tid int32\n\tN  int64\n}\n\nfunc New() *inner { return &inner{} }\n",
			"p/a.go":   "package p\n\nimport (\n\t\"sync/atomic\"\n\t\"example.com/m/dep\"\n)\n\nfunc F() { c := dep.New(); atomic.AddInt64(&c.N, 1) }\n",
		})
		rep, broken, err := Run(t.Context(), testSuite(t, report.RuleAtomicAlign32), []string{"./p"}, Options{Jobs: 2})
		if err != nil || broken != nil {
			t.Fatalf("err = %v, broken = %v", err, broken)
		}
		if len(rep.Findings) != 1 {
			t.Fatalf("got %d findings, want 1", len(rep.Findings))
		}
		if rep.Findings[0].Confidence != report.ConfidenceProven {
			t.Errorf("confidence = %v, want proven (assumptions = %v)", rep.Findings[0].Confidence, rep.Findings[0].Assumptions)
		}
	})
}
