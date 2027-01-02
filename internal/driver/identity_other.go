//go:build !(linux || freebsd || openbsd || dragonfly || solaris || darwin || netbsd)

package driver

import "io/fs"

// identityOf returns nothing. Windows gives the change time only for an open file.
func identityOf(fs.FileInfo) (changeTime int64, inode, device uint64) { return 0, 0, 0 }
