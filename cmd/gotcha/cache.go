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
	"time"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/packages"

	"github.com/ryanfowler/gotcha/internal/reach"
	"github.com/ryanfowler/gotcha/internal/report"
	"github.com/ryanfowler/gotcha/internal/suite"
)

const cacheSchemaVersion = "gotcha-cache-v11"

const factsFileMagic = "GTFA"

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
	Reach    *reach.Summary            `json:"reach,omitempty"`
}

type diskCache struct {
	dir            string
	configHash     string
	factConfigHash string
	loadStart      time.Time
	fileHashes     map[string]string
	pkgHashes      map[*packages.Package]string
	pkgFailed      map[*packages.Package]bool
	factHashes     map[*packages.Package]string
	factFailed     map[*packages.Package]bool
	inProgress     map[*packages.Package]bool
}

// openDiskCache initializes the per-package disk cache for this run, or
// returns nil if caching is disabled (the default) or unavailable.
func openDiskCache(o *options, s *suite.Suite, loadStart time.Time) *diskCache {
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
		dir:            dir,
		configHash:     computeConfigHash(bh, goEnv, o, s),
		factConfigHash: computeFactConfigHash(bh, goEnv, o, s),
		loadStart:      loadStart,
		fileHashes:     make(map[string]string),
		pkgHashes:      make(map[*packages.Package]string),
		pkgFailed:      make(map[*packages.Package]bool),
		factHashes:     make(map[*packages.Package]string),
		factFailed:     make(map[*packages.Package]bool),
		inProgress:     make(map[*packages.Package]bool),
	}
}

func computeFactConfigHash(binHash string, goEnv []byte, o *options, s *suite.Suite) string {
	h := sha256.New()
	writeBytes := func(v []byte) {
		var lenBuf [8]byte
		binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(v)))
		h.Write(lenBuf[:])
		h.Write(v)
	}
	writeStr := func(v string) { writeBytes([]byte(v)) }
	writeStr(cacheSchemaVersion + ":facts")
	writeStr(binHash)
	writeBytes(goEnv)
	for _, rule := range s.Key() {
		writeStr(rule)
	}
	writeStr(fmt.Sprintf("%t", o.includeTests))

	seen := make(map[*analysis.Analyzer]bool)
	var factNames []string
	var visit func(a *analysis.Analyzer)
	visit = func(a *analysis.Analyzer) {
		if seen[a] {
			return
		}
		seen[a] = true
		if len(a.FactTypes) > 0 {
			factNames = append(factNames, a.Name)
		}
		for _, req := range a.Requires {
			visit(req)
		}
	}
	for _, a := range s.Analyzers {
		visit(a)
	}
	slices.Sort(factNames)
	for _, name := range factNames {
		writeStr(name)
	}
	return hex.EncodeToString(h.Sum(nil))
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
	for _, rule := range s.Key() {
		writeStr(rule)
	}
	writeStr(fmt.Sprintf("%t:%d:%x", o.includeTests, o.locks.MinAccesses, math.Float64bits(o.locks.DominanceRatio)))
	return hex.EncodeToString(h.Sum(nil))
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
	return c.computePkgKey(pkg, c.configHash, c.pkgHashes, c.pkgFailed)
}

// factKey computes the transitive content-addressed cache key for pkg's
// exported analysis facts. Unlike pkgKey, it does not depend on root-only
// tuning parameters such as min-accesses or dominance-ratio.
func (c *diskCache) factKey(pkg *packages.Package) (string, bool) {
	return c.computePkgKey(pkg, c.factConfigHash, c.factHashes, c.factFailed)
}

func (c *diskCache) computePkgKey(pkg *packages.Package, cfgHash string, hashes map[*packages.Package]string, failed map[*packages.Package]bool) (string, bool) {
	if pkg == nil || pkg.IllTyped || len(pkg.Errors) > 0 {
		return "", false
	}
	if h, ok := hashes[pkg]; ok {
		return h, true
	}
	if failed[pkg] || c.inProgress[pkg] {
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
	writeStr(cfgHash)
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
			failed[pkg] = true
			return "", false
		}
		writeStr(f)
		writeStr(sum)
	}

	for _, impPath := range slices.Sorted(maps.Keys(pkg.Imports)) {
		imp := pkg.Imports[impPath]
		if imp != nil && imp.PkgPath == "unsafe" {
			continue
		}
		depKey, ok := c.computePkgKey(imp, cfgHash, hashes, failed)
		if !ok {
			failed[pkg] = true
			return "", false
		}
		writeStr(impPath)
		writeStr(depKey)
	}

	key := hex.EncodeToString(h.Sum(nil))
	hashes[pkg] = key
	return key, true
}

// verifyUnchanged checks that the source files of pkg still have the
// same SHA-256 digest as when cache keys were computed and were not
// modified after packages.Load started. Safe for concurrent calls from
// workers (reads c.fileHashes without mutating it).
func (c *diskCache) verifyUnchanged(pkg *packages.Package) bool {
	seen := make(map[string]bool, len(pkg.GoFiles)+len(pkg.CompiledGoFiles))
	for _, files := range [][]string{pkg.GoFiles, pkg.CompiledGoFiles} {
		for _, path := range files {
			if seen[path] {
				continue
			}
			seen[path] = true
			want, ok := c.fileHashes[path]
			if !ok {
				return false
			}
			got, modTime, ok := hashFileDirect(path)
			if !ok || got != want {
				return false
			}
			if !c.loadStart.IsZero() && modTime.After(c.loadStart) {
				return false
			}
		}
	}
	return true
}

func hashFileDirect(path string) (string, time.Time, bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", time.Time{}, false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", time.Time{}, false
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", time.Time{}, false
	}
	return hex.EncodeToString(h.Sum(nil)), info.ModTime(), true
}

func (c *diskCache) factsPath(key string) string {
	return filepath.Join(c.dir, key[:2], key+".facts")
}

// getFacts reads and validates a framed .facts cache file (4-byte magic +
// 32-byte SHA-256 checksum + payload). Missing, truncated, zero-length, or
// corrupted files are treated as cache misses so the package is re-analyzed.
func (c *diskCache) getFacts(key string) ([]byte, bool) {
	raw, err := os.ReadFile(c.factsPath(key))
	const headerLen = len(factsFileMagic) + sha256.Size
	if err != nil || len(raw) < headerLen {
		return nil, false
	}
	if string(raw[:len(factsFileMagic)]) != factsFileMagic {
		return nil, false
	}
	payload := raw[headerLen:]
	sum := sha256.Sum256(payload)
	if !slices.Equal(raw[len(factsFileMagic):headerLen], sum[:]) {
		return nil, false
	}
	return payload, true
}

func (c *diskCache) putFacts(key string, data []byte) {
	sum := sha256.Sum256(data)
	framed := make([]byte, 0, len(factsFileMagic)+sha256.Size+len(data))
	framed = append(framed, factsFileMagic...)
	framed = append(framed, sum[:]...)
	framed = append(framed, data...)
	writeAtomicFile(c.factsPath(key), framed)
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
	writeAtomicFile(c.entryPath(key), data)
}

func writeAtomicFile(path string, data []byte) {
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
