// Command gotcha is a static analyzer for Go that catches concurrency bugs,
// resource leaks, unsafe memory usage, common API mistakes, and security
// vulnerabilities.
//
// Usage:
//
//	gotcha [flags] [packages]
//	gotcha --serve [flags] [packages]
//	gotcha explain [flags] [rule]
//	gotcha version
//
// Exit status is 0 when there are no new findings, 1 when findings are
// reported, 2 on invalid configuration or package load errors, and 130
// when interrupted.
package main

import (
	"context"
	"os"
	"runtime/debug"

	"github.com/ryanfowler/gotcha/internal/cli"
)

// gcPercent is the default garbage collection target. The analysis allocates
// much memory for a short time. With the default of Go, the collection takes
// about 20% more CPU time, and saves only about 25% of the memory.
const gcPercent = 200

func main() {
	if _, set := os.LookupEnv("GOGC"); !set {
		debug.SetGCPercent(gcPercent)
	}
	os.Exit(cli.Run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}
