//go:build !unix

package main

// peakRSSMiB returns 0 on platforms without getrusage.
func peakRSSMiB() int64 {
	return 0
}
