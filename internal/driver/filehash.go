package driver

import (
	"bytes"
	"crypto/sha256"
	"encoding/gob"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// This file finds the hashes of the source files. On some computers, it is expensive to open a file, but not to
// ask for its size and its times. So the cache has one file for each source root, with the hashes of the source
// files and what the system told about them. A later run opens only the files that changed.

const hashesFileMagic = "GTH1"

// fileWorkers is the number of files to open at the same time. It is larger than the number of processors, because
// on a computer where opening a file is slow, the processors wait most of this time.
const fileWorkers = 40

// A fileStamp is what the system tells about a file without opening it. Each write to a file gives it a different stamp, if
// enough time is between the last two changes; see isStable.
type fileStamp struct {
	Size    int64
	ModTime int64 // in nanoseconds, as ChangeTime
	// A program can set the modification time of a file to an old value, but not the change time. ChangeTime is 0 on a
	// system that does not give it. There, a stamp is good only for the life of the process.
	ChangeTime    int64
	Inode, Device uint64
}

func stampOf(info fs.FileInfo) fileStamp {
	s := fileStamp{Size: info.Size(), ModTime: info.ModTime().UnixNano()}
	s.ChangeTime, s.Inode, s.Device = identityOf(info)
	return s
}

// isStable reports whether a file with this stamp was old enough at the time now. If not, a later write can give
// the file the same times again, because the clock of a file system has steps.
func (s fileStamp) isStable(now time.Time) bool {
	return now.UnixNano()-max(s.ModTime, s.ChangeTime) > int64(stableAge)
}

// fileHash is the hash of a file whose stamp was stable before the run read its content.
type fileHash struct {
	Stamp fileStamp
	Sum   [sha256.Size]byte
	Used  int64 // the time of the last use in seconds, with the precision pruneInterval
}

// processHashes has the hashes that the runs of this process made: path -> fileHash.
var processHashes sync.Map

// hashFile describes a file as it is now. If it returns true, known is the hash for later runs. At the call, known can
// have a hash from an earlier run.
//
// When checkModTime is true, it marks the file as edited if its modification time is after loadStart. Generated
// files in CompiledGoFiles pass false because go list can touch GOCACHE during the load.
func (c *diskCache) hashFile(path string, checkModTime bool, known *fileHash, buf []byte) (file sourceFile, keep bool) {
	if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
		if stamp := stampOf(info); stamp.isStable(c.loadStart) {
			if known.Stamp != stamp {
				if h, ok := processHashes.Load(path); ok {
					*known = h.(fileHash)
				}
			}
			if known.Stamp == stamp && stamp != (fileStamp{}) { // an unknown file has an empty stamp
				return sourceFile{sum: hex.EncodeToString(known.Sum[:]), size: stamp.Size}, true
			}
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return sourceFile{}, false
	}
	defer f.Close()
	h := sha256.New()
	size, err := hashReader(h, f, buf)
	if err != nil {
		return sourceFile{}, false
	}
	// The times must come after the content. Then they also show an edit just before the content was read, and
	// isCurrent finds each later edit.
	info, err := f.Stat()
	if err != nil {
		return sourceFile{}, false
	}
	file = sourceFile{sum: hex.EncodeToString(h.Sum(nil)), size: size, edited: checkModTime && info.ModTime().After(c.loadStart)}
	if stamp := stampOf(info); info.Mode().IsRegular() && stamp.Size == size && stamp.isStable(c.loadStart) {
		*known = fileHash{Stamp: stamp}
		h.Sum(known.Sum[:0])
		processHashes.Store(path, *known)
		return file, true
	}
	return file, false
}

// hashPaths describes the files as they are now. isSource tells for which files an edit during the run matters; see hashFile.
func (c *diskCache) hashPaths(paths []string, isSource func(path string) bool) map[string]sourceFile {
	hashes := c.readHashes()
	files, known, keep := make([]sourceFile, len(paths)), make([]fileHash, len(paths)), make([]bool, len(paths))
	for i, path := range paths {
		known[i] = hashes[path]
	}
	bufs := sync.Pool{New: func() any { return new([32 * 1024]byte) }}
	eachParallel(len(paths), fileWorkers, func(i int) {
		buf := bufs.Get().(*[32 * 1024]byte)
		files[i], keep[i] = c.hashFile(paths[i], isSource(paths[i]), &known[i], buf[:])
		bufs.Put(buf)
	})

	result := make(map[string]sourceFile, len(paths))
	now := c.loadStart.Unix()
	changed := false
	for i, path := range paths {
		result[path] = files[i]
		if h := known[i]; keep[i] && h.Stamp.ChangeTime != 0 {
			old := hashes[path]
			if age := now - old.Used; age < 0 || age > int64(pruneInterval/time.Second) || h.Stamp != old.Stamp {
				h.Used = now
				hashes[path] = h
				changed = true
			}
		}
	}
	if changed {
		c.writeHashes(hashes, now)
	}
	return result
}

func (c *diskCache) hashesPath() string {
	key := hashParts([]string{"hashes", c.root})
	return filepath.Join(c.dir, key[:2], key+".hashes")
}

// readHashes returns the hashes that earlier runs wrote for the source root, by path. A file that is damaged has no hashes.
func (c *diskCache) readHashes() map[string]fileHash {
	path := c.hashesPath()
	data, ok := c.getFramed(path, hashesFileMagic)
	hashes := make(map[string]fileHash)
	if !ok || gob.NewDecoder(bytes.NewReader(data)).Decode(&hashes) != nil {
		return make(map[string]fileHash)
	}
	markUsed(path, time.Now())
	return hashes
}

// writeHashes replaces the hashes of the source root, without those that no run used for a long time. If two processes write
// at the same time, the hashes of one of them stay, and the next run makes the others again.
func (c *diskCache) writeHashes(hashes map[string]fileHash, now int64) {
	for path, h := range hashes {
		if now-h.Used > int64(maxUnused/time.Second) {
			delete(hashes, path)
		}
	}
	var buf bytes.Buffer
	if gob.NewEncoder(&buf).Encode(hashes) == nil {
		c.putFramed(c.hashesPath(), hashesFileMagic, buf.Bytes())
	}
}
