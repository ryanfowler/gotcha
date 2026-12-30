package integration

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestBuildsFor32 tests that atomic-align-32 gives a proof only if the package compiles for a 32-bit platform, and no finding if it cannot.
func TestBuildsFor32(t *testing.T) {
	t.Parallel()
	const counter = `

type Counter struct {
	id int32
	n  int64
}

func (c *Counter) Add() { atomic.AddInt64(&c.n, 1) }
`
	const imports = "import \"sync/atomic\"\n"
	// The trigger of a proof ends with the platform.
	want := map[string]string{
		"builds":   "linux/386",
		"onlyarm":  "linux/arm",
		"withc":    "linux/386",
		"needsc":   report.ConfidenceLikely,
		"only64":   "",
		"overflow": "",
		"imported": "",
		"missing":  "",
		// The commands of these packages need 64 bits, or one of them does not.
		"internal/big": "",
		// The offset is a multiple of 8 on both platforms, or only for 386.
		"padded":        "",
		"padfile":       "",
		"declared":      "",
		"armlayout":     "linux/arm",
		"internal/both": "linux/386",
		"library":       "",
	}
	files := map[string]string{
		"builds/a.go":  "package builds\n\n" + imports + "\nconst Max = int(^uint(0) >> 1)\n" + counter,
		"onlyarm/a.go": "package onlyarm\n\n" + imports + "\nvar _ = size\n" + counter,
		// The file for 386 has no constant, so the package compiles only for the others.
		"onlyarm/a_386.go":       "package onlyarm\n",
		"onlyarm/a_other.go":     "//go:build !386\n\npackage onlyarm\n\nconst size = 1\n",
		"only64/a.go":            "package only64\n",
		"only64/a_amd64.go":      "package only64\n\n" + imports + counter,
		"only64/a_arm64.go":      "package only64\n\n" + imports + counter,
		"withc/a.go":             "package withc\n\n" + imports + "\nvar _ = size\n" + counter,
		"withc/a_c.go":           "//go:build cgo && never\n\npackage withc\n\nimport \"C\"\n\nconst size = 1\n",
		"withc/a_go.go":          "//go:build !cgo || !never\n\npackage withc\n\nconst size = 1\n",
		"needsc/a.go":            "package needsc\n\n" + imports + "\nvar _ = size\n" + counter,
		"needsc/a_amd64.go":      "package needsc\n\nconst size = 1\n",
		"needsc/a_arm64.go":      "package needsc\n\nconst size = 1\n",
		"needsc/a_c.go":          "//go:build cgo && !amd64 && !arm64\n\npackage needsc\n\nimport \"C\"\n\nconst size = 1\n",
		"overflow/a.go":          "package overflow\n\nimport (\n\t\"math\"\n\t\"sync/atomic\"\n)\n\nfunc Fits(n int) bool { return n < math.MaxUint32 }\n" + counter,
		"imported/a.go":          "package imported\n\nimport (\n\t\"sync/atomic\"\n\n\t\"example.com/demo/overflow\"\n)\n\nvar _ = overflow.Fits\n" + counter,
		"missing/a.go":           "package missing\n\n" + imports + "\nvar _ = size\n" + counter,
		"missing/size_amd64.go":  "package missing\n\nconst size = 1\n",
		"missing/size_arm64.go":  "package missing\n\nconst size = 1\n",
		"internal/big/a.go":      "package big\n\n" + imports + counter,
		"internal/both/a.go":     "package both\n\n" + imports + counter,
		"cmd/big/main.go":        "package main\n\nimport (\n\t\"example.com/demo/internal/big\"\n\t\"example.com/demo/internal/both\"\n\t\"example.com/demo/overflow\"\n)\n\nfunc main() { new(big.Counter).Add(); new(both.Counter).Add(); overflow.Fits(1) }\n",
		"cmd/small/main.go":      "package main\n\nimport \"example.com/demo/internal/both\"\n\nfunc main() { new(both.Counter).Add() }\n",
		"padded/a.go":            "package padded\n\nimport (\n\t\"sync/atomic\"\n\t\"unsafe\"\n)\n\ntype Counter struct {\n\tpad [unsafe.Sizeof(uintptr(0)) + 4]byte\n\tn   int64\n}\n\nfunc (c *Counter) Add() { atomic.AddInt64(&c.n, 1) }\n",
		"padfile/a.go":           "package padfile\n\n" + imports + "\ntype Counter struct {\n\ta int32\n\t_ pad\n\tn int64\n}\n\nfunc (c *Counter) Add() { atomic.AddInt64(&c.n, 1) }\n",
		"padfile/pad_other.go":   "//go:build !386 && !arm\n\npackage padfile\n\ntype pad struct{}\n",
		"padfile/pad_32.go":      "//go:build 386 || arm\n\npackage padfile\n\ntype pad [1]int32\n",
		"declared/a.go":          "package declared\n\n" + imports + "\nvar c Counter\n\nfunc Add() { atomic.AddInt64(&c.n, 1) }\n",
		"declared/a_64.go":       "//go:build amd64 || arm64\n\npackage declared\n\ntype Counter struct {\n\ta int32\n\tn int64\n}\n",
		"declared/a_32.go":       "//go:build !amd64 && !arm64\n\npackage declared\n\ntype Counter struct {\n\tn int64\n\ta int32\n}\n",
		"armlayout/a.go":         "package armlayout\n\n" + imports + "\ntype Counter struct {\n\ta int32\n\t_ pad\n\tn int64\n}\n\nfunc (c *Counter) Add() { atomic.AddInt64(&c.n, 1) }\n",
		"armlayout/pad_other.go": "//go:build !386\n\npackage armlayout\n\ntype pad struct{}\n",
		"armlayout/pad_386.go":   "package armlayout\n\ntype pad [1]int32\n",
		"library/a.go":           "package library\n\nimport (\n\t\"sync/atomic\"\n\t\"syscall\"\n)\n\nfunc Seconds(t syscall.Timespec) int64 { return t.Sec }\n" + counter,
	}
	got := make(map[string]string)
	for _, f := range clitest.JSONReportIn(t, clitest.WriteModule(t, files), "--enable="+report.RuleAtomicAlign32, "./...").Findings {
		got[f.Package[len("example.com/demo/"):]] = f.Confidence
		if f.Confidence == report.ConfidenceProven {
			got[f.Package[len("example.com/demo/"):]] = strings.TrimSuffix(f.Trigger[strings.LastIndex(f.Trigger, " ")+1:], ".")
		}
	}
	for pkg, result := range want {
		if got[pkg] != result {
			t.Errorf("%s: got the result %q, want %q", pkg, got[pkg], result)
		}
	}
}

// TestBuildFor32Fails tests that a failure of the load for the 32-bit platform changes neither the finding nor the exit status.
func TestBuildFor32Fails(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the test needs a shell script")
	}
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	const (
		counter = "package demo\n\nimport \"sync/atomic\"\n\ntype Counter struct {\n\tid int32\n\tn  int64\n}\n\nfunc (c *Counter) Add() { atomic.AddInt64(&c.n, 1) }\n"
		needs   = "//go:build 386 || arm\n\npackage demo\n\nimport _ \"example.org/absent\"\n"
		require = "module example.com/demo\n\ngo 1.24\n\nrequire example.org/absent v1.0.0\n"
	)
	for _, test := range []struct {
		name, goflags string
		files         map[string]string
	}{
		{"no network", "-mod=mod", map[string]string{"go.mod": require, "a.go": counter, "a_32.go": needs}},
		{"not in the vendor directory", "-mod=vendor", map[string]string{
			"go.mod": require, "a.go": counter, "a_32.go": needs, "vendor/modules.txt": "# example.org/absent v1.0.0\n## explicit\n",
		}},
		{"no toolchain for the platform", "", map[string]string{"a.go": counter}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("GOPROXY", "off")
			t.Setenv("GOFLAGS", test.goflags)
			if test.goflags == "" {
				bin := t.TempDir()
				script := "#!/bin/sh\ncase \"$GOARCH\" in 386|arm) echo 'no toolchain' >&2; exit 1;; esac\nexec '" + goTool + "' \"$@\"\n"
				if err := os.WriteFile(filepath.Join(bin, "go"), []byte(script), 0o755); err != nil {
					t.Fatal(err)
				}
				t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			}
			dir := clitest.WriteModule(t, test.files)
			status, _, stderr := clitest.RunIn(t, dir, "--enable="+report.RuleAtomicAlign32, "./...")
			if status != 1 || stderr != "" {
				t.Errorf("got the status %d with the errors %q, want 1 without errors", status, stderr)
			}
			findings := clitest.JSONReportIn(t, dir, "--enable="+report.RuleAtomicAlign32, "./...").Findings
			if len(findings) != 1 || findings[0].Confidence != report.ConfidenceLikely {
				t.Errorf("got %+v, want one likely finding", findings)
			}
		})
	}
}
