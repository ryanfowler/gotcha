package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"iter"
	"maps"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/packages"

	"github.com/ryanfowler/gotcha/internal/reach"
	"github.com/ryanfowler/gotcha/internal/report"
	"github.com/ryanfowler/gotcha/internal/suite"
)

const cacheSchemaVersion = "gotcha-cache-v12"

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
	factHashes     map[*packages.Package]string // "" for a package without a key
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
			!strings.EqualFold(env, "off") && env != "0" && !strings.EqualFold(env, "false") &&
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
		if env == "" || strings.EqualFold(env, "off") || env == "0" || strings.EqualFold(env, "false") {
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
		factHashes:     make(map[*packages.Package]string),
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

// lookUp computes the cache keys of the nodes, and reads the results of the
// roots that an earlier run analyzed.
func (c *diskCache) lookUp(nodes []*pkgNode, workers int) {
	c.hashFiles(nodes, workers)
	for _, n := range nodes {
		n.factCacheKey = c.factKey(n.pkg)
		if n.isRoot && n.factCacheKey != "" {
			n.rootCacheKey = c.rootKey(n.factCacheKey)
		}
	}
	eachParallel(len(nodes), workers, func(i int) {
		if n := nodes[i]; n.rootCacheKey != "" {
			n.cached = c.get(n.rootCacheKey)
		}
	})
}

// hashFiles computes the hashes of all source files of the nodes. A file that
// is not readable has no hash.
func (c *diskCache) hashFiles(nodes []*pkgNode, workers int) {
	c.fileHashes = make(map[string]string)
	var paths []string
	for _, n := range nodes {
		for path := range sourceFiles(n.pkg) {
			if _, ok := c.fileHashes[path]; !ok {
				c.fileHashes[path] = ""
				paths = append(paths, path)
			}
		}
	}
	sums := make([]string, len(paths))
	eachParallel(len(paths), workers, func(i int) { sums[i], _, _ = hashFile(paths[i]) })
	for i, path := range paths {
		c.fileHashes[path] = sums[i]
	}
}

// eachParallel calls f for each index below n, in at most workers goroutines.
func eachParallel(n, workers int, f func(i int)) {
	workers = min(workers, n)
	if workers <= 1 {
		for i := range n {
			f(i)
		}
		return
	}
	var next atomic.Int64
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for i := int(next.Add(1)) - 1; i < n; i = int(next.Add(1)) - 1 {
				f(i)
			}
		})
	}
	wg.Wait()
}

// sourceFiles gives each Go file of pkg one time.
func sourceFiles(pkg *packages.Package) iter.Seq[string] {
	return func(yield func(string) bool) {
		for _, f := range pkg.GoFiles {
			if !yield(f) {
				return
			}
		}
		for _, f := range pkg.CompiledGoFiles {
			if !slices.Contains(pkg.GoFiles, f) && !yield(f) {
				return
			}
		}
	}
}

// rootKey returns the key for the results of a root package. Unlike the key of
// its facts, it depends on the settings that change only the findings.
func (c *diskCache) rootKey(factKey string) string {
	sum := sha256.Sum256([]byte(c.configHash + factKey))
	return hex.EncodeToString(sum[:])
}

// factKey returns the key for the facts of pkg. It depends on the source files of
// pkg and of all its dependencies. It is "" if one of these packages has errors,
// or files that are not readable.
func (c *diskCache) factKey(pkg *packages.Package) string {
	if key, ok := c.factHashes[pkg]; ok {
		return key
	}
	c.factHashes[pkg] = "" // for a cycle, and for each error below
	if pkg.IllTyped || len(pkg.Errors) > 0 {
		return ""
	}

	h := sha256.New()
	writeStr := func(v string) {
		var lenBuf [8]byte
		binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(v)))
		h.Write(lenBuf[:])
		io.WriteString(h, v)
	}
	writeStr(c.factConfigHash)
	writeStr(pkg.ID)
	writeStr(pkg.PkgPath)
	if pkg.Module != nil {
		writeStr(pkg.Module.Path)
		writeStr(pkg.Module.Version)
		writeStr(pkg.Module.GoVersion)
	} else {
		writeStr("")
	}
	for _, f := range slices.Sorted(sourceFiles(pkg)) {
		sum := c.fileHashes[f]
		if sum == "" {
			return ""
		}
		writeStr(f)
		writeStr(sum)
	}
	for _, impPath := range slices.Sorted(maps.Keys(pkg.Imports)) {
		imp := pkg.Imports[impPath]
		if imp != nil && imp.PkgPath == "unsafe" {
			continue
		}
		if imp == nil {
			return ""
		}
		depKey := c.factKey(imp)
		if depKey == "" {
			return ""
		}
		writeStr(impPath)
		writeStr(depKey)
	}

	key := hex.EncodeToString(h.Sum(nil))
	c.factHashes[pkg] = key
	return key
}

// verifyUnchanged checks that the source files of pkg still have the
// same SHA-256 digest as when cache keys were computed and were not
// modified after packages.Load started. Safe for concurrent calls from
// workers (reads c.fileHashes without mutating it).
func (c *diskCache) verifyUnchanged(pkg *packages.Package) bool {
	for path := range sourceFiles(pkg) {
		want := c.fileHashes[path]
		got, modTime, err := hashFile(path)
		if err != nil || got != want || !c.loadStart.IsZero() && modTime.After(c.loadStart) {
			return false
		}
	}
	return true
}

func hashFile(path string) (sum string, modTime time.Time, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", time.Time{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", time.Time{}, err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", time.Time{}, err
	}
	return hex.EncodeToString(h.Sum(nil)), info.ModTime(), nil
}

// facts returns the facts of a package from an earlier run.
func (c *diskCache) facts(n *pkgNode) (*pkgFacts, bool) {
	if n.factCacheKey == "" {
		return nil, false
	}
	data, ok := c.getFacts(n.factCacheKey)
	if !ok {
		return nil, false
	}
	facts, err := decodeGobFacts(n.pkg.PkgPath, data)
	return facts, err == nil
}

// store writes the facts and the results of a package that the run analyzed. It
// does nothing if the cache is off, or if the source changed during the run.
func (c *diskCache) store(n *pkgNode) error {
	if c == nil || n.factCacheKey == "" || n.changed {
		return nil
	}
	data, err := n.ownFacts.encodeGob(n.pkg.PkgPath)
	if err != nil {
		return err
	}
	c.putFacts(n.factCacheKey, data)
	if n.isRoot {
		c.put(n.rootCacheKey, pkgCacheEntry{Findings: n.findings, Matrices: n.matrices, Reach: n.reach})
	}
	return nil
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

// get returns the results of a root package, or nil.
func (c *diskCache) get(key string) *pkgCacheEntry {
	data, err := os.ReadFile(c.entryPath(key))
	if err != nil {
		return nil
	}
	entry := new(pkgCacheEntry)
	if err := json.Unmarshal(data, entry); err != nil {
		return nil
	}
	return entry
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
