//go:build linux || openbsd || dragonfly || solaris

package driver

import (
	"io/fs"
	"syscall"
)

// identityOf returns the fields of a fileStamp that only some systems give.
func identityOf(info fs.FileInfo) (changeTime int64, inode, device uint64) {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return st.Ctim.Nano(), uint64(st.Ino), uint64(st.Dev)
	}
	return 0, 0, 0
}
