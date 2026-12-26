//go:build unix

package eval

import (
	"runtime"
	"syscall"
)

// peakRSSMiB returns the process-lifetime peak resident set size in MiB.
func peakRSSMiB() int64 {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	maxRSS := int64(ru.Maxrss)
	if runtime.GOOS == "darwin" {
		return maxRSS / (1024 * 1024)
	}
	return maxRSS / 1024
}
