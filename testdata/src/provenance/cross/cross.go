// Package cross checks that unsafe summaries arrive from another package.
package cross

import (
	"unsafe"

	"provenance/dep"
)

func Use(p *int) *int {
	return (*int)(unsafe.Pointer(dep.Addr(p))) // want `uintptr returned by dep.Addr is converted to unsafe.Pointer`
}
