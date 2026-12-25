package lockset

import "testing"

// TestQuietPackages checks the packages for which this analysis and package races have
// different answers.
func TestQuietPackages(t *testing.T) {
	for path, want := range map[string]bool{
		"fmt": true, "crypto/hmac": true, "math/cmplx": true, "hash": true, "log/slog": true,
		"context": false, "runtime": false, "unsafe": false, "os": false, "sync": false,
	} {
		if got := isQuietPkg(path); got != want {
			t.Errorf("isQuietPkg(%q) = %v, want %v", path, got, want)
		}
	}
}
