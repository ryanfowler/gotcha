package checks

import (
	"go/build"
	"os"
	"path/filepath"
	"testing"
)

func TestFileBuildsFor32(t *testing.T) {
	arch := build.Default.GOARCH
	if arch != "amd64" && arch != "arm64" {
		t.Skip("the test needs a 64-bit platform")
	}
	dir := t.TempDir()
	for name, test := range map[string]struct {
		constraint string
		want       bool
	}{
		"all.go":               {"", true},
		"arch.go":              {arch, false},
		"tag.go":               {"fast", true},
		"archtag.go":           {arch + " && fast", false},
		"tagarch.go":           {"fast && !slow && " + arch, true}, // slow is possibly not in the build: not known
		"many.go":              {"(amd64 || arm64 || riscv64) && fast", false},
		"with32.go":            {"(" + arch + " || 386) && fast", true},
		"not32.go":             {"!386 && !arm && !mips && !mipsle && fast", false},
		"name_" + arch + ".go": {"fast", false},
	} {
		file := filepath.Join(dir, name)
		text := "package p\n"
		if test.constraint != "" {
			text = "// Copyright\n\n//go:build " + test.constraint + "\n\n" + text
		}
		if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := fileBuildsFor32(file, os.ReadFile); got != test.want {
			t.Errorf("%s with %q: got %v, want %v", name, test.constraint, got, test.want)
		}
	}
}
