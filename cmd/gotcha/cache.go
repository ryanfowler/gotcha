package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"golang.org/x/tools/go/packages"

	"github.com/ryanfowler/gotcha/internal/report"
	"github.com/ryanfowler/gotcha/internal/suite"
)

const cacheSchemaVersion = "gotcha-cache-v1"

var (
	binHashOnce sync.Once
	binHashVal  string
)

func binaryHash() string {
	binHashOnce.Do(func() {
		exe, err := os.Executable()
		if err != nil {
			return
		}
		f, err := os.Open(exe)
		if err != nil {
			return
		}
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return
		}
		binHashVal = hex.EncodeToString(h.Sum(nil))
	})
	return binHashVal
}

// goEnvSnapshot captures the effective Go toolchain and target settings
// (including values from go env -w / GOENV) so target or toolchain
// changes always invalidate cached entries.
func goEnvSnapshot() ([]byte, error) {
	cmd := exec.Command("go", "env", "-json",
		"GOOS", "GOARCH", "CGO_ENABLED", "GOFLAGS", "GOEXPERIMENT", "GOVERSION",
		"GOAMD64", "GOARM", "GOARM64", "GO386", "GOMIPS", "GOMIPS64", "GOPPC64", "GORISCV64", "GOWASM",
	)
	return cmd.Output()
}

type pkgCacheEntry struct {
	Findings []report.Finding          `json:"findings,omitempty"`
	Matrices []report.LockMatrixReport `json:"matrices,omitempty"`
}

type diskCache struct {
	dir        string
	configHash string
	fileHashes map[string]string
	pkgHashes  map[*packages.Package]string
	pkgFailed  map[*packages.Package]bool
	inProgress map[*packages.Package]bool
}

// openDiskCache initializes the per-package disk cache for this run, or
// returns nil if caching is disabled (the default) or unavailable.
func openDiskCache(o *options, s *suite.Suite) *diskCache {
	var dir string
	switch {
	case o.cacheDir != "":
		if strings.EqualFold(o.cacheDir, "off") || o.cacheDir == "0" {
			return nil
		}
		dir = o.cacheDir
	case o.cache:
		if env := os.Getenv("GOTCHA_CACHE"); env != "" &&
			!strings.EqualFold(env, "off") && env != "0" &&
			!strings.EqualFold(env, "on") && env != "1" && !strings.EqualFold(env, "true") {
			dir = env
		} else {
			base, err := os.UserCacheDir()
			if err != nil || base == "" {
				return nil
			}
			dir = filepath.Join(base, "gotcha")
		}
	default:
		if o.cacheExplicit {
			return nil // explicit -cache=false overrides GOTCHA_CACHE
		}
		env := os.Getenv("GOTCHA_CACHE")
		if env == "" || strings.EqualFold(env, "off") || env == "0" {
			return nil
		}
		if strings.EqualFold(env, "on") || env == "1" || strings.EqualFold(env, "true") {
			base, err := os.UserCacheDir()
			if err != nil || base == "" {
				return nil
			}
			dir = filepath.Join(base, "gotcha")
		} else {
			dir = env
		}
	}
	bh := binaryHash()
	if bh == "" {
		return nil
	}
	goEnv, err := goEnvSnapshot()
	if err != nil {
		return nil
	}
	return &diskCache{
		dir:        dir,
		configHash: computeConfigHash(bh, goEnv, o, s),
		fileHashes: make(map[string]string),
		pkgHashes:  make(map[*packages.Package]string),
		pkgFailed:  make(map[*packages.Package]bool),
		inProgress: make(map[*packages.Package]bool),
	}
}

func computeConfigHash(binHash string, goEnv []byte, o *options, s *suite.Suite) string {
	h := sha256.New()
	writeBytes := func(v []byte) {
		var lenBuf [8]byte
		binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(v)))
		h.Write(lenBuf[:])
		h.Write(v)
	}
	writeStr := func(v string) { writeBytes([]byte(v)) }
	writeStr(cacheSchemaVersion)
	writeStr(binHash)
	writeBytes(goEnv)
	for _, rule := range s.EnabledRules() {
		writeStr(rule)
	}
	writeStr(fmt.Sprintf("%t:%d:%x", o.includeTests, o.locks.MinAccesses, math.Float64bits(o.locks.DominanceRatio)))
	return hex.EncodeToString(h.Sum(nil))
}

func (c *diskCache) resetHashes() {
	clear(c.fileHashes)
	clear(c.pkgHashes)
	clear(c.pkgFailed)
	clear(c.inProgress)
}

func (c *diskCache) hashFile(path string) (string, bool) {
	if h, ok := c.fileHashes[path]; ok {
		return h, true
	}
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", false
	}
	sum := hex.EncodeToString(h.Sum(nil))
	c.fileHashes[path] = sum
	return sum, true
}

// pkgKey computes the transitive content-addressed cache key for pkg.
// It returns ("", false) if pkg or any dependency has errors or
// unreadable files.
func (c *diskCache) pkgKey(pkg *packages.Package) (string, bool) {
	if pkg == nil || pkg.IllTyped || len(pkg.Errors) > 0 {
		return "", false
	}
	if h, ok := c.pkgHashes[pkg]; ok {
		return h, true
	}
	if c.pkgFailed[pkg] || c.inProgress[pkg] {
		return "", false
	}
	c.inProgress[pkg] = true
	defer delete(c.inProgress, pkg)

	h := sha256.New()
	writeStr := func(v string) {
		var lenBuf [8]byte
		binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(v)))
		h.Write(lenBuf[:])
		h.Write([]byte(v))
	}
	writeStr(c.configHash)
	writeStr(pkg.ID)
	writeStr(pkg.PkgPath)
	if pkg.Module != nil {
		writeStr(pkg.Module.Path)
		writeStr(pkg.Module.Version)
		writeStr(pkg.Module.GoVersion)
	} else {
		writeStr("")
	}

	fileSet := make(map[string]bool, len(pkg.GoFiles)+len(pkg.CompiledGoFiles))
	for _, f := range pkg.GoFiles {
		fileSet[f] = true
	}
	for _, f := range pkg.CompiledGoFiles {
		fileSet[f] = true
	}
	for _, f := range slices.Sorted(maps.Keys(fileSet)) {
		sum, ok := c.hashFile(f)
		if !ok {
			c.pkgFailed[pkg] = true
			return "", false
		}
		writeStr(f)
		writeStr(sum)
	}

	for _, impPath := range slices.Sorted(maps.Keys(pkg.Imports)) {
		depKey, ok := c.pkgKey(pkg.Imports[impPath])
		if !ok {
			c.pkgFailed[pkg] = true
			return "", false
		}
		writeStr(impPath)
		writeStr(depKey)
	}

	key := hex.EncodeToString(h.Sum(nil))
	c.pkgHashes[pkg] = key
	return key, true
}

func (c *diskCache) entryPath(key string) string {
	return filepath.Join(c.dir, key[:2], key+".json")
}

func (c *diskCache) get(key string) (*pkgCacheEntry, bool) {
	data, err := os.ReadFile(c.entryPath(key))
	if err != nil {
		return nil, false
	}
	var entry pkgCacheEntry
	if err := json.Unmarshal(data, &entry); err != nil {
		return nil, false
	}
	return &entry, true
}

func (c *diskCache) put(key string, entry pkgCacheEntry) {
	data, err := json.Marshal(entry)
	if err != nil {
		return
	}
	path := c.entryPath(key)
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	tmp, err := os.CreateTemp(dir, ".gotcha-cache-*")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return
	}
	if err := tmp.Close(); err != nil {
		return
	}
	if err := os.Rename(tmpName, path); err != nil {
		return
	}
	cleanup = false
}
