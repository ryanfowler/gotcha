//go:build darwin || netbsd || freebsd

package driver

import (
	"io/fs"
	"syscall"
)

// identityOf returns the fields of a fileStamp that only some systems give.
func identityOf(info fs.FileInfo) (changeTime int64, inode, device uint64) {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return st.Ctimespec.Nano(), uint64(st.Ino), uint64(st.Dev)
	}
	return 0, 0, 0
}
