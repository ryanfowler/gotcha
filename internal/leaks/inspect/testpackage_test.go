package inspect

import "testing"

func TestIsTestPackage(t *testing.T) {
	for path, want := range map[string]bool{
		"example.com/internal/testutil":  true,
		"example.com/http_mock":          true,
		"example.com/api-test-server":    true,
		"example.com/mock-server/routes": true,
		"example.com/server":             false,
		"example.com/ab-test-service":    false,
		"example.com/speedtest-server":   false,
	} {
		if got := IsTestPackage(path); got != want {
			t.Errorf("IsTestPackage(%q) = %v, want %v", path, got, want)
		}
	}
}
