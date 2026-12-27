package driver

import (
	"path/filepath"
	"testing"

	"golang.org/x/tools/go/packages"
)

func TestSourceRoot(t *testing.T) {
	in := func(dir string) *packages.Package {
		return &packages.Package{Module: &packages.Module{Dir: filepath.FromSlash(dir), Main: true}}
	}
	dep := &packages.Package{Module: &packages.Module{Dir: filepath.FromSlash("/cache/dep")}}
	for want, pkgs := range map[string][]*packages.Package{
		"/w/a":   {in("/w/a"), in("/w/a")},
		"/w":     {in("/w/a"), in("/w/b/c"), {}},
		"/w/abc": {in("/w/abc/d"), in("/w/abc")},
		"/":      {in("/w/ab"), in("/x/ab")},
		// The module of a dependency does not move the root.
		"/w/m": {dep, in("/w/m")},
	} {
		if got := sourceRoot(pkgs, ""); got != filepath.FromSlash(want) {
			t.Errorf("sourceRoot = %q, want %q", got, want)
		}
	}
}
