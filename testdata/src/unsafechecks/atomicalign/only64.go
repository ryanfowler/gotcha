//go:build amd64 || arm64 || riscv64 || loong64 || ppc64le || s390x

package atomicalign

import "sync/atomic"

// The file is not part of a build for a 32-bit platform.
type only64 struct {
	state int32
	n     int64
}

func (o *only64) Inc() { atomic.AddInt64(&o.n, 1) }
