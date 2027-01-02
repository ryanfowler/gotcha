package driver

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/build"
	"go/token"
	"go/types"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/tools/go/gcexportdata"
	"golang.org/x/tools/go/packages"

	"github.com/ryanfowler/gotcha/internal/report"
	"github.com/ryanfowler/gotcha/internal/suite"
)

const (
	factsFileMagic  = "GTFA"
	typesFileMagic  = "GTT2"
	resultFileMagic = "GTR2"
)

const (
	tempPrefix  = ".gotcha-cache-"
	binHashFile = ".gotcha-binary"
	stableAge   = 2 * time.Second
)

// minRealModTime rejects constant timestamps (such as 0, 1, or pre-2009
// SOURCE_DATE_EPOCH values) that packages or containers assign to binaries.
var minRealModTime = time.Date(2009, 1, 1, 0, 0, 0, 0, time.UTC)

var (
	binHashOnce sync.Once
	binHashVal  string
)

type binHashMeta struct {
	Path        string `json:"path"`
	Size        int64  `json:"size"`
	ModTimeNano int64  `json:"mod"`
	BuildInfo   string `json:"build"`
}

type cachedBinHash struct {
	binHashMeta
	Sum string `json:"sum"`
}

// binaryHash returns the hash of the running program, or "". It is a part of
// each key, thus a new version of gotcha never uses an old result.
func binaryHash(cacheDir string, loadStart time.Time) string {
	binHashOnce.Do(func() {
		exe, err := os.Executable()
		if err != nil {
			return
		}
		var buildInfo string
		if bi, ok := debug.ReadBuildInfo(); ok {
			buildInfo = bi.String()
		}
		binHashVal = binaryHashOf(exe, cacheDir, buildInfo, loadStart)
	})
	return binHashVal
}

// binaryHashOf returns the SHA-256 hex digest of exe. When cacheDir is non-empty
// and exe has a plausible modification time older than stableAge, it caches the
// digest by resolved path, size, modification time, and build info in cacheDir.
func binaryHashOf(exe, cacheDir, buildInfo string, loadStart time.Time) string {
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	info, statErr := os.Stat(exe)
	stable := buildInfo != "" && statErr == nil && info.Mode().IsRegular() &&
		info.ModTime().After(minRealModTime) && loadStart.Sub(info.ModTime()) > stableAge
	var meta binHashMeta
	var cachePath string
	if stable && cacheDir != "" {
		meta = binHashMeta{Path: exe, Size: info.Size(), ModTimeNano: info.ModTime().UnixNano(), BuildInfo: buildInfo}
		cachePath = filepath.Join(cacheDir, binHashFile)
		if raw, err := os.ReadFile(cachePath); err == nil {
			var cached cachedBinHash
			if json.Unmarshal(raw, &cached) == nil && cached.binHashMeta == meta && len(cached.Sum) == hex.EncodedLen(sha256.Size) {
				return cached.Sum
			}
		}
	}
	f, err := os.Open(exe)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	var buf [32 * 1024]byte
	if _, err := hashReader(h, f, buf[:]); err != nil {
		return ""
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if cachePath != "" {
		if raw, err := json.Marshal(cachedBinHash{binHashMeta: meta, Sum: sum}); err == nil {
			writeAtomicFile(cachePath, raw)
		}
	}
	return sum
}

// hashReader copies from r into h using buf and returns the byte count.
func hashReader(h io.Writer, r io.Reader, buf []byte) (int64, error) {
	var total int64
	for {
		n, err := r.Read(buf)
		if n > 0 {
			h.Write(buf[:n])
			total += int64(n)
		}
		if err == io.EOF {
			return total, nil
		}
		if err != nil {
			return total, err
		}
	}
}

var (
	goEnvMu       sync.Mutex
	goEnvCacheKey string
	goEnvCacheVal []byte
)

// goEnvCacheKeyNow builds a key from all environment variables and the go/env
// file that can affect goEnvSnapshot.
func goEnvCacheKeyNow() string {
	vars := []string{
		"GOOS", "GOARCH", "CGO_ENABLED", "GOFLAGS", "GOEXPERIMENT", "GOVERSION",
		"GOAMD64", "GOARM", "GOARM64", "GO386", "GOMIPS", "GOMIPS64", "GOPPC64", "GORISCV64", "GOWASM",
		"GOENV", "GOROOT", "PATH",
	}
	var b strings.Builder
	for _, k := range vars {
		v, ok := os.LookupEnv(k)
		b.WriteString(k)
		if ok {
			b.WriteByte('=')
			b.WriteString(v)
		}
		b.WriteByte(0)
	}
	envPath := os.Getenv("GOENV")
	if envPath == "" {
		if cfgDir, err := os.UserConfigDir(); err == nil {
			envPath = filepath.Join(cfgDir, "go", "env")
		}
	}
	if envPath != "" && envPath != "off" {
		if data, err := os.ReadFile(envPath); err == nil {
			b.WriteString(envPath)
			b.WriteByte('=')
			b.Write(data)
		}
	}
	return b.String()
}

// goEnvSnapshot captures the effective Go toolchain and target settings
// (including values from go env -w / GOENV) so target or toolchain
// changes always invalidate cached entries.
func goEnvSnapshot() ([]byte, error) {
	key := goEnvCacheKeyNow()
	goEnvMu.Lock()
	if goEnvCacheVal != nil && goEnvCacheKey == key {
		val := goEnvCacheVal
		goEnvMu.Unlock()
		return val, nil
	}
	goEnvMu.Unlock()

	cmd := exec.Command("go", "env", "-json",
		"GOOS", "GOARCH", "CGO_ENABLED", "GOFLAGS", "GOEXPERIMENT", "GOVERSION",
		"GOAMD64", "GOARM", "GOARM64", "GO386", "GOMIPS", "GOMIPS64", "GOPPC64", "GORISCV64", "GOWASM",
	)
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	goEnvMu.Lock()
	goEnvCacheKey = key
	goEnvCacheVal = out
	goEnvMu.Unlock()
	return out, nil
}

type diskCache struct {
	dir            string
	configHash     string // of all the settings that change findings
	factConfigHash string // of all the settings that change facts
	loadStart      time.Time
	files          map[string]sourceFile
	factHashes     map[*packages.Package]string // "" for a package without a key
	stored         atomic.Bool                  // the run wrote a result or facts
}

// pkgContentKeys holds the content-based cache keys and output digests for one
// pkgNode. All fields are managed by diskCache.
type pkgContentKeys struct {
	factKey             string // content key for .facts
	rootKey             string // content key for .json (only used if !hasDepPosition)
	transTypesNoPosHash string // transitive exported types without positions
	transFactsHash      string // transitive exported facts
	factsData           []byte // raw .facts bytes from loadContent, until process returns
}

type keyPart struct {
	name   string
	values []string
}

func hashKeyParts(parts []keyPart) string {
	h := sha256.New()
	for _, p := range parts {
		for _, v := range p.values {
			writePart(h, v)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// sourceFile describes a source file at the time of the cache keys.
type sourceFile struct {
	sum  string // the hash of the content, or "" if the file is not readable
	size int64
	// edited is true if the file changed after the run started to read the
	// packages. The list of the imports can then be that of the old content.
	edited bool
}

// openCache returns the cache in the directory dir for a run of s. It returns nil
// if dir is empty, or if the cache cannot find the program or the settings of the
// go command. The text tags is a result of normalTags. loadStart is a time before the
// run read the packages.
func openCache(dir string, s *suite.Suite, tags string, loadStart time.Time) *diskCache {
	if dir == "" {
		return nil
	}
	program := binaryHash(dir, loadStart)
	if program == "" {
		return nil
	}
	goEnv, err := goEnvSnapshot()
	if err != nil {
		return nil
	}
	resultSchema := schemaFingerprint(reflect.TypeFor[pkgResult]())
	factSchema := factSchemaFingerprint(s)
	// An analyzer also uses build.Default. It has the variables of the environment, but not the settings of go env -w.
	target := fmt.Sprint(build.Default.GOOS, " ", build.Default.GOARCH, " ", build.Default.CgoEnabled, " ", build.Default.ToolTags)
	hash := func(kind, schema string, key []string) string {
		return hashParts(slices.Concat([]string{kind, schema, program, string(goEnv), target, tags}, key))
	}
	return &diskCache{
		dir:            dir,
		configHash:     hash("results", resultSchema, s.Key()),
		factConfigHash: hash("facts", factSchema, s.FactKey()),
		loadStart:      loadStart,
		factHashes:     make(map[*packages.Package]string),
	}
}

// factSchemaFingerprint hashes the structural layout of gobFact and of every
// fact type reachable from s.Analyzers and s.DepAnalyzers, so changes to any
// of them automatically invalidate cached .facts files.
func factSchemaFingerprint(s *suite.Suite) string {
	types := []reflect.Type{reflect.TypeFor[gobFact]()}
	seen := make(map[reflect.Type]bool)
	for a := range newActions(slices.Concat(s.Analyzers, s.DepAnalyzers)) {
		for _, f := range a.FactTypes {
			t := reflect.TypeOf(f)
			if !seen[t] {
				seen[t] = true
				types = append(types, t)
			}
		}
	}
	slices.SortFunc(types, compareType)
	return schemaFingerprint(types...)
}

// schemaFingerprint computes a deterministic SHA-256 fingerprint of the
// recursive structural layout (kind, package path, name, exported field names,
// field types, and struct tags) of the given Go types.
func schemaFingerprint(roots ...reflect.Type) string {
	h := sha256.New()
	seen := make(map[reflect.Type]int)
	var visit func(t reflect.Type)
	visit = func(t reflect.Type) {
		if t == nil {
			writePart(h, "<nil>")
			return
		}
		if id, ok := seen[t]; ok {
			writePart(h, "ref")
			var buf [8]byte
			binary.LittleEndian.PutUint64(buf[:], uint64(id))
			h.Write(buf[:])
			return
		}
		id := len(seen)
		seen[t] = id
		writePart(h, t.Kind().String())
		writePart(h, t.PkgPath())
		writePart(h, t.Name())
		switch t.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Chan:
			visit(t.Elem())
		case reflect.Array:
			var buf [8]byte
			binary.LittleEndian.PutUint64(buf[:], uint64(t.Len()))
			h.Write(buf[:])
			visit(t.Elem())
		case reflect.Map:
			visit(t.Key())
			visit(t.Elem())
		case reflect.Struct:
			for i := range t.NumField() {
				f := t.Field(i)
				// Include unexported anonymous (embedded) fields because
				// encoding/json serializes their promoted exported fields.
				if !f.IsExported() && !f.Anonymous {
					continue
				}
				if f.Anonymous {
					writePart(h, "embedded")
				} else {
					writePart(h, "field")
				}
				writePart(h, f.Name)
				writePart(h, string(f.Tag))
				visit(f.Type)
			}
			writePart(h, "end-struct")
		}
	}
	for _, t := range roots {
		visit(t)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// hashParts returns the hash of a list of texts. The hash also depends on where
// each text ends.
func hashParts(parts []string) string {
	h := sha256.New()
	for _, part := range parts {
		writePart(h, part)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// writePart writes the length of a text, and then the text.
func writePart(h io.Writer, part string) {
	var length [8]byte
	binary.LittleEndian.PutUint64(length[:], uint64(len(part)))
	h.Write(length[:])
	io.WriteString(h, part)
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
	now := time.Now()
	eachParallel(len(nodes), workers, func(i int) {
		n := nodes[i]
		if n.factCacheKey == "" {
			return
		}
		// A run that has all the results does not read the facts, but the next
		// run after a change needs them.
		markUsed(c.factsPath(n.factCacheKey), now)
		markUsed(c.typesPath(n.factCacheKey), now)
		if n.rootCacheKey != "" {
			markUsed(c.entryPath(n.rootCacheKey), now)
			n.pkgResult, n.cached = c.get(n.rootCacheKey)
		}
	})
}

// hashFiles computes the hashes of all source files of the nodes. A file that
// is not readable has no hash.
func (c *diskCache) hashFiles(nodes []*pkgNode, workers int) {
	c.files = make(map[string]sourceFile)
	isSource := make(map[string]bool)
	var paths []string
	for _, n := range nodes {
		for _, path := range n.pkg.GoFiles {
			isSource[path] = true
		}
		for path := range sourceFiles(n.pkg) {
			if _, ok := c.files[path]; !ok {
				c.files[path] = sourceFile{}
				paths = append(paths, path)
			}
		}
	}
	files := make([]sourceFile, len(paths))
	var bufPool = sync.Pool{New: func() any { b := make([]byte, 32*1024); return &b }}
	eachParallel(len(paths), workers, func(i int) {
		bp := bufPool.Get().(*[]byte)
		files[i] = c.hashFile(paths[i], isSource[paths[i]] || isAssembly(paths[i]), *bp)
		bufPool.Put(bp)
	})
	for i, path := range paths {
		c.files[path] = files[i]
	}
}

// fileSize returns the size of a source file, or 0 if it is not readable. The
// cache can be nil.
func (c *diskCache) fileSize(path string) int64 {
	if c != nil {
		if f := c.files[path]; f.sum != "" {
			return f.size
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return info.Size()
}

// rootKey returns the key for the results of a root package. Unlike the key of
// its facts, it depends on the settings that change only the findings.
func (c *diskCache) rootKey(factKey string) string {
	sum := sha256.Sum256([]byte(c.configHash + factKey))
	return hex.EncodeToString(sum[:])
}

// ownKeyParts returns the named key parts for pkg itself (config, identity,
// module, source file contents, and ignored file names). It returns false if
// any source file is unreadable.
func (c *diskCache) ownKeyParts(pkg *packages.Package) ([]keyPart, bool) {
	var mod []string
	if pkg.Module != nil {
		mod = []string{pkg.Module.Path, pkg.Module.Version, pkg.Module.GoVersion}
	} else {
		mod = []string{""}
	}
	var srcVals []string
	for _, f := range slices.Sorted(sourceFiles(pkg)) {
		sum := c.files[f].sum
		if sum == "" {
			return nil, false
		}
		srcVals = append(srcVals, f, sum)
	}
	var ignVals []string
	for _, f := range slices.Sorted(slices.Values(pkg.IgnoredFiles)) {
		ignVals = append(ignVals, "ignored "+f)
	}
	return []keyPart{
		{"factConfig", []string{c.factConfigHash}},
		{"pkgID", []string{pkg.ID}},
		{"pkgPath", []string{pkg.PkgPath}},
		{"module", mod},
		{"sourceFiles", srcVals},
		{"ignoredFiles", ignVals},
	}, true
}

// factKey returns the key for the facts of pkg. It depends on all that setFiles
// gives to an analyzer, for pkg and for all its dependencies. It is "" if one of
// these packages has errors, or files that are not readable.
func (c *diskCache) factKey(pkg *packages.Package) string {
	if key, ok := c.factHashes[pkg]; ok {
		return key
	}
	c.factHashes[pkg] = "" // for a cycle, and for each error below
	if pkg.IllTyped || len(pkg.Errors) > 0 {
		return ""
	}
	parts, ok := c.ownKeyParts(pkg)
	if !ok {
		return ""
	}
	var depVals []string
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
		depVals = append(depVals, impPath, depKey)
	}
	key := hashKeyParts(append(parts, keyPart{"deps", depVals}))
	c.factHashes[pkg] = key
	return key
}

// isCurrent reports whether hash, the report.ContentHash of a source file that the run read, is
// that of the content for which the cache made its keys, and whether the list of the packages
// is for the same content. Several goroutines can call it at the same time.
func (c *diskCache) isCurrent(path, hash string) bool {
	f := c.files[path]
	return f.sum != "" && !f.edited && f.sum == hash
}

// verifyUnparsed is isCurrent for the source files of pkg that the run does not
// parse. These are the assembly files, and the files from which cgo makes other files.
func (c *diskCache) verifyUnparsed(pkg *packages.Package) bool {
	for path := range sourceFiles(pkg) {
		if slices.Contains(pkg.CompiledGoFiles, path) {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil || !c.isCurrent(path, report.ContentHash(data)) {
			return false
		}
	}
	return true
}

type cachedFileHash struct {
	size        int64
	modTimeNano int64
	sum         string
}

// fileHashCache memoizes SHA-256 hashes of stable source files (such as the
// standard library) across runs in the same process. Entries are only used when
// the file's size and mtime match and the mtime is well before loadStart.
var fileHashCache sync.Map // path string -> cachedFileHash

// hashFile describes a file as it is now. When checkModTime is true, it marks
// the file as edited if its modification time is after loadStart. Generated
// files in CompiledGoFiles pass false because go list can touch GOCACHE during
// the load.
func (c *diskCache) hashFile(path string, checkModTime bool, buf []byte) sourceFile {
	if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() && c.loadStart.Sub(info.ModTime()) > stableAge {
		if v, ok := fileHashCache.Load(path); ok {
			e := v.(cachedFileHash)
			if e.size == info.Size() && e.modTimeNano == info.ModTime().UnixNano() {
				return sourceFile{sum: e.sum, size: e.size}
			}
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return sourceFile{}
	}
	defer f.Close()
	h := sha256.New()
	size, err := hashReader(h, f, buf)
	if err != nil {
		return sourceFile{}
	}
	info, statErr := f.Stat()
	var edited bool
	if checkModTime {
		// The time must come after the content. Then it also shows an edit just before
		// the content was read, and isCurrent finds each later edit.
		if statErr != nil {
			return sourceFile{}
		}
		edited = info.ModTime().After(c.loadStart)
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if !edited && statErr == nil && info.Mode().IsRegular() && c.loadStart.Sub(info.ModTime()) > stableAge {
		fileHashCache.Store(path, cachedFileHash{
			size:        size,
			modTimeNano: info.ModTime().UnixNano(),
			sum:         sum,
		})
	}
	return sourceFile{
		sum:    sum,
		size:   size,
		edited: edited,
	}
}

// hasEdited reports whether any source file of n or any of its dependencies was
// missing or edited after loadStart.
func (c *diskCache) hasEdited(n *pkgNode) bool {
	for _, dep := range n.deps {
		if dep.changed {
			return true
		}
	}
	for path := range sourceFiles(n.pkg) {
		f := c.files[path]
		if f.sum == "" || f.edited {
			return true
		}
	}
	return false
}

// keyLock serializes concurrent cold-cache builds of the same dependency key
// across parallel driver.Run invocations in the same process so only one run
// analyzes each uncached dependency while others reuse the stored facts/types.
type keyLockEntry struct {
	mu   sync.Mutex
	refs int
}

var (
	keyLocksMu sync.Mutex
	keyLocks   = make(map[string]*keyLockEntry)
)

func (c *diskCache) lockKey(key string) func() {
	full := c.dir + "\x00" + key
	keyLocksMu.Lock()
	e := keyLocks[full]
	if e == nil {
		e = &keyLockEntry{}
		keyLocks[full] = e
	}
	e.refs++
	keyLocksMu.Unlock()

	e.mu.Lock()
	return func() {
		e.mu.Unlock()
		keyLocksMu.Lock()
		e.refs--
		if e.refs == 0 {
			delete(keyLocks, full)
		}
		keyLocksMu.Unlock()
	}
}

// load tries to satisfy n from the cache, first by its source key and then by
// its content key (using the already-computed digests of its dependencies).
// factsHit reports whether n.ownFacts (and n.pkgResult if root) was loaded;
// fullHit reports whether n needs no further work. A content-key hit never
// loads .types so needed packages rebuild fresh types (with exact positions)
// without running analyzers.
func (c *diskCache) load(n *pkgNode, fset *token.FileSet, exportMu *sync.Mutex) (factsHit, fullHit bool) {
	if (!n.isRoot || n.cached) && n.factCacheKey != "" {
		if data, ok := c.getFacts(n.factCacheKey); ok {
			if facts, err := decodeGobFacts(n.pkg.PkgPath, data); err == nil {
				n.ownFacts = facts
				factsHit = true
				if n.needed && !c.hasEdited(n) {
					if tpkg, files, noPosSum, ok := c.typesByKey(n, n.factCacheKey, fset, exportMu); ok {
						n.tpkg = tpkg
						n.files = files
						c.recordDigests(n, data, noPosSum)
						return true, true
					}
				}
			}
		}
	}
	if !factsHit && !c.hasEdited(n) {
		return c.loadContent(n)
	}
	return factsHit, false
}

// isImmutablePkg reports whether pkg is in the Go standard library or a
// versioned (non-replaced) module dependency. Such packages do not change
// during normal edits, so their source-based factCacheKey serves directly as
// their content digests without hashing export data or storing content entries.
func isImmutablePkg(pkg *packages.Package) bool {
	return pkg.Module == nil || (!pkg.Module.Main && pkg.Module.Replace == nil && pkg.Module.Version != "")
}

// loadContent computes n's content keys from its dependencies' output digests
// and loads n's root result and/or facts if present.
func (c *diskCache) loadContent(n *pkgNode) (factsHit, fullHit bool) {
	if n.factCacheKey == "" || isImmutablePkg(n.pkg) {
		return false, false
	}
	if n.content.factKey == "" {
		parts, ok := c.contentFactKeyParts(n)
		if !ok {
			return false, false
		}
		n.content.factKey = hashKeyParts(parts)
		if n.isRoot {
			n.content.rootKey = hashKeyParts(c.contentRootKeyParts(n.content.factKey))
		}
	}

	var res pkgResult
	var targetRootKey string
	if n.isRoot && !n.cached {
		var ok bool
		if targetRootKey, ok = c.getRef(n.content.rootKey); !ok {
			return false, false
		}
		if res, ok = c.get(targetRootKey); !ok || hasDepPosition(n.pkg, res) {
			return false, false
		}
	}
	var facts *pkgFacts
	var factsData []byte
	var targetFactKey string
	if n.needed {
		var ok bool
		if targetFactKey, ok = c.getRef(n.content.factKey); !ok {
			return false, false
		}
		if factsData, ok = c.getFacts(targetFactKey); !ok {
			return false, false
		}
		var err error
		if facts, err = decodeGobFacts(n.pkg.PkgPath, factsData); err != nil {
			return false, false
		}
	}

	now := time.Now()
	if n.isRoot && !n.cached {
		n.pkgResult = res
		n.cached = true
		markUsed(c.refPath(n.content.rootKey), now)
		markUsed(c.entryPath(targetRootKey), now)
		c.put(n.rootCacheKey, res)
	}
	if !n.needed {
		return true, true
	}
	n.ownFacts = facts
	n.content.factsData = factsData
	markUsed(c.refPath(n.content.factKey), now)
	markUsed(c.factsPath(targetFactKey), now)
	c.putFramed(c.factsPath(n.factCacheKey), factsFileMagic, factsData)
	return true, false
}

func depNodeByPkg(n *pkgNode, pkg *packages.Package) *pkgNode {
	for _, dn := range n.deps {
		if dn.pkg == pkg {
			return dn
		}
	}
	return nil
}

// contentFactKeyParts returns the named parts of n's content-based fact key:
// own package inputs plus transitive dependencies' position-free types and facts.
func (c *diskCache) contentFactKeyParts(n *pkgNode) ([]keyPart, bool) {
	pkg := n.pkg
	if pkg.IllTyped || len(pkg.Errors) > 0 {
		return nil, false
	}
	own, ok := c.ownKeyParts(pkg)
	if !ok {
		return nil, false
	}
	var typeVals, factVals []string
	for _, impPath := range slices.Sorted(maps.Keys(pkg.Imports)) {
		imp := pkg.Imports[impPath]
		if imp != nil && imp.PkgPath == "unsafe" {
			continue
		}
		if imp == nil {
			return nil, false
		}
		dn := depNodeByPkg(n, imp)
		if dn == nil || dn.content.transTypesNoPosHash == "" || dn.content.transFactsHash == "" {
			return nil, false
		}
		typeVals = append(typeVals, impPath, dn.content.transTypesNoPosHash)
		factVals = append(factVals, impPath, dn.content.transFactsHash)
	}
	parts := make([]keyPart, 0, len(own)+3)
	parts = append(parts, keyPart{"version", []string{"content-facts-v1"}})
	parts = append(parts, own...)
	parts = append(parts,
		keyPart{"transTypesNoPos", typeVals},
		keyPart{"transFacts", factVals},
	)
	return parts, true
}

func (c *diskCache) contentRootKeyParts(contentFactKey string) []keyPart {
	return []keyPart{
		{"version", []string{"content-result-v1"}},
		{"config", []string{c.configHash}},
		{"factKey", []string{contentFactKey}},
	}
}

// hasDepPosition reports whether any string in res is the path of a file that is
// not one of pkg, or mentions such a file, as in "written at other.go:12". An
// edit that only moves lines in a dependency keeps the content key, so the line
// in such a result can be old.
func hasDepPosition(pkg *packages.Package, res pkgResult) bool {
	own := make(map[string]bool)
	ownBase := make(map[string]bool)
	for f := range sourceFiles(pkg) {
		own[f] = true
		ownBase[filepath.Base(f)] = true
	}
	checkString := func(s string) bool {
		if (strings.HasSuffix(s, ".go") || strings.HasSuffix(s, ".s")) && !own[s] {
			return true
		}
		for {
			before, after, ok := strings.Cut(s, ".go:")
			if !ok {
				return false
			}
			file := before[strings.LastIndexAny(before, " \t\n:'\"()")+1:] + ".go"
			if !own[file] && !ownBase[file] {
				return true
			}
			s = after
		}
	}
	var walk func(v reflect.Value) bool
	walk = func(v reflect.Value) bool {
		if !v.IsValid() {
			return false
		}
		switch v.Kind() {
		case reflect.String:
			return checkString(v.String())
		case reflect.Pointer, reflect.Interface:
			if v.IsNil() {
				return false
			}
			return walk(v.Elem())
		case reflect.Slice, reflect.Array:
			for i := range v.Len() {
				if walk(v.Index(i)) {
					return true
				}
			}
		case reflect.Map:
			iter := v.MapRange()
			for iter.Next() {
				if walk(iter.Key()) || walk(iter.Value()) {
					return true
				}
			}
		case reflect.Struct:
			typ := v.Type()
			for i := range typ.NumField() {
				if typ.Field(i).IsExported() && walk(v.Field(i)) {
					return true
				}
			}
		}
		return false
	}
	return walk(reflect.ValueOf(res))
}

// recordDigests computes n's position-free output digests (transTypesNoPosHash,
// transFactsHash) so importers can form their content keys.
func (c *diskCache) recordDigests(n *pkgNode, factsData []byte, noPosSum [sha256.Size]byte) {
	if !n.needed || n.tpkg == nil || n.changed || n.defect != nil {
		return
	}
	if isImmutablePkg(n.pkg) && n.factCacheKey != "" {
		n.content.transTypesNoPosHash = "immutable:" + n.factCacheKey
		n.content.transFactsHash = "immutable:" + n.factCacheKey
		return
	}

	ht := sha256.New()
	writePart(ht, "trans-types-nopos-v1")
	writePart(ht, n.pkg.PkgPath)
	ht.Write(noPosSum[:])

	hf := sha256.New()
	writePart(hf, "trans-facts-v1")
	writePart(hf, n.pkg.PkgPath)
	factsSum := sha256.Sum256(factsData)
	hf.Write(factsSum[:])

	for _, impPath := range slices.Sorted(maps.Keys(n.pkg.Imports)) {
		imp := n.pkg.Imports[impPath]
		if imp == nil || imp.PkgPath == "unsafe" {
			continue
		}
		dn := depNodeByPkg(n, imp)
		if dn == nil || dn.content.transTypesNoPosHash == "" || dn.content.transFactsHash == "" {
			return
		}
		writePart(ht, impPath)
		writePart(ht, dn.content.transTypesNoPosHash)
		writePart(hf, impPath)
		writePart(hf, dn.content.transFactsHash)
	}
	n.content.transTypesNoPosHash = hex.EncodeToString(ht.Sum(nil))
	n.content.transFactsHash = hex.EncodeToString(hf.Sum(nil))
}

// hashPkgTypesNoPos computes a position-free SHA-256 digest of all declarations
// exported by pkg (and any unexported types/fields/methods of pkg reachable from
// them). External types are hashed by (PkgPath, Name, TypeArgs); their own
// definitions are covered by transTypesNoPosHash of the imported packages.
func hashPkgTypesNoPos(pkg *types.Package) [sha256.Size]byte {
	h := sha256.New()
	writePart(h, "pkg-types-nopos-v1")
	writePart(h, pkg.Path())
	writePart(h, pkg.Name())
	var numBuf [8]byte
	writeInt := func(v int64) {
		binary.LittleEndian.PutUint64(numBuf[:], uint64(v))
		h.Write(numBuf[:])
	}
	writeBool := func(b bool) {
		if b {
			writeInt(1)
		} else {
			writeInt(0)
		}
	}
	seen := make(map[types.Type]int)
	var walkType func(t types.Type)
	walkTypeArgs := func(targs *types.TypeList) {
		if targs == nil {
			writeInt(0)
			return
		}
		writeInt(int64(targs.Len()))
		for i := range targs.Len() {
			walkType(targs.At(i))
		}
	}
	walkTypeParams := func(tps *types.TypeParamList) {
		if tps == nil {
			writeInt(0)
			return
		}
		writeInt(int64(tps.Len()))
		for i := range tps.Len() {
			tp := tps.At(i)
			writePart(h, tp.Obj().Name())
			walkType(tp.Constraint())
		}
	}
	walkMethods := func(n int, at func(int) *types.Func) {
		writeInt(int64(n))
		methods := make([]*types.Func, n)
		for i := range methods {
			methods[i] = at(i)
		}
		slices.SortFunc(methods, func(a, b *types.Func) int { return cmp.Compare(a.Name(), b.Name()) })
		for _, m := range methods {
			writePart(h, m.Name())
			walkType(m.Type())
		}
	}
	walkTuple := func(tup *types.Tuple) {
		writeInt(int64(tup.Len()))
		for i := range tup.Len() {
			v := tup.At(i)
			writePart(h, v.Name())
			walkType(v.Type())
		}
	}
	walkNamedOrAlias := func(kind string, obj *types.TypeName, targs *types.TypeList, tps *types.TypeParamList) bool {
		if obj.Pkg() != pkg {
			writePart(h, "ext-"+kind)
			if obj.Pkg() != nil {
				writePart(h, obj.Pkg().Path())
			} else {
				writePart(h, "")
			}
			writePart(h, obj.Name())
			walkTypeArgs(targs)
			return false
		}
		writePart(h, kind)
		writePart(h, obj.Name())
		walkTypeArgs(targs)
		walkTypeParams(tps)
		return true
	}
	walkType = func(t types.Type) {
		if t == nil {
			writePart(h, "nil")
			return
		}
		if id, ok := seen[t]; ok {
			writePart(h, "ref")
			writeInt(int64(id))
			return
		}
		seen[t] = len(seen)
		switch t := t.(type) {
		case *types.Basic:
			writePart(h, "basic")
			writeInt(int64(t.Kind()))
			writePart(h, t.Name())
		case *types.Named:
			if walkNamedOrAlias("named", t.Obj(), t.TypeArgs(), t.TypeParams()) {
				walkType(t.Underlying())
				walkMethods(t.NumMethods(), t.Method)
			}
		case *types.Alias:
			if walkNamedOrAlias("alias", t.Obj(), t.TypeArgs(), t.TypeParams()) {
				walkType(t.Rhs())
			}
		case *types.Struct:
			writePart(h, "struct")
			writeInt(int64(t.NumFields()))
			for i := range t.NumFields() {
				f := t.Field(i)
				writePart(h, f.Name())
				writeBool(f.Embedded())
				writePart(h, t.Tag(i))
				walkType(f.Type())
			}
		case *types.Interface:
			writePart(h, "iface")
			walkMethods(t.NumExplicitMethods(), t.ExplicitMethod)
			writeInt(int64(t.NumEmbeddeds()))
			for i := range t.NumEmbeddeds() {
				walkType(t.EmbeddedType(i))
			}
		case *types.Signature:
			writePart(h, "sig")
			writeBool(t.Variadic())
			if recv := t.Recv(); recv != nil {
				writePart(h, "recv")
				walkType(recv.Type())
				walkTypeParams(t.RecvTypeParams())
			}
			walkTypeParams(t.TypeParams())
			walkTuple(t.Params())
			walkTuple(t.Results())
		case *types.Pointer:
			writePart(h, "ptr")
			walkType(t.Elem())
		case *types.Slice:
			writePart(h, "slice")
			walkType(t.Elem())
		case *types.Array:
			writePart(h, "array")
			writeInt(t.Len())
			walkType(t.Elem())
		case *types.Map:
			writePart(h, "map")
			walkType(t.Key())
			walkType(t.Elem())
		case *types.Chan:
			writePart(h, "chan")
			writeInt(int64(t.Dir()))
			walkType(t.Elem())
		case *types.TypeParam:
			writePart(h, "tparam")
			writeInt(int64(t.Index()))
			writePart(h, t.Obj().Name())
		case *types.Union:
			writePart(h, "union")
			writeInt(int64(t.Len()))
			for i := range t.Len() {
				term := t.Term(i)
				writeBool(term.Tilde())
				walkType(term.Type())
			}
		default:
			writePart(h, t.String())
		}
	}

	scope := pkg.Scope()
	for _, name := range scope.Names() {
		obj := scope.Lookup(name)
		if obj == nil || obj.Pkg() != pkg {
			continue
		}
		writePart(h, name)
		switch o := obj.(type) {
		case *types.Const:
			writePart(h, "const")
			writeInt(int64(o.Val().Kind()))
			writePart(h, o.Val().ExactString())
			walkType(o.Type())
		case *types.Var:
			writePart(h, "var")
			walkType(o.Type())
		case *types.Func:
			writePart(h, "func")
			walkType(o.Type())
		case *types.TypeName:
			if o.IsAlias() {
				writePart(h, "typealias")
			} else {
				writePart(h, "typename")
			}
			walkType(o.Type())
		}
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return sum
}

// getTypes reads the stored position-free type digest and gcexportdata payload
// from the .types cache file for key.
func (c *diskCache) getTypes(key string) (exportData []byte, noPosSum [sha256.Size]byte, ok bool) {
	if key == "" {
		return nil, noPosSum, false
	}
	data, ok := c.getFramed(c.typesPath(key), typesFileMagic)
	if !ok || len(data) < sha256.Size {
		return nil, noPosSum, false
	}
	copy(noPosSum[:], data[:sha256.Size])
	return data[sha256.Size:], noPosSum, true
}

// typesByKey loads the exported types of n and its stored position-free type
// digest from disk under key.
func (c *diskCache) typesByKey(n *pkgNode, key string, fset *token.FileSet, mu *sync.Mutex) (*types.Package, []*token.File, [sha256.Size]byte, bool) {
	exportData, noPosSum, ok := c.getTypes(key)
	if !ok {
		return nil, nil, noPosSum, false
	}
	imports := make(map[string]*types.Package, len(n.transDeps)+1)
	imports["unsafe"] = types.Unsafe
	for _, dep := range n.transDeps {
		if dep.tpkg != nil {
			imports[dep.tpkg.Path()] = dep.tpkg
		}
	}
	mu.Lock()
	tpkg, err := gcexportdata.Read(bytes.NewReader(exportData), fset, imports, n.pkg.PkgPath)
	mu.Unlock()
	if err != nil || tpkg == nil {
		return nil, nil, [sha256.Size]byte{}, false
	}
	return tpkg, collectExportFiles(fset, tpkg), noPosSum, true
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

// collectExportFiles returns the token.Files referenced by objects declared in pkg.
func collectExportFiles(fset *token.FileSet, pkg *types.Package) []*token.File {
	seen := make(map[*token.File]bool)
	var files []*token.File
	add := func(pos token.Pos) {
		if !pos.IsValid() {
			return
		}
		if f := fset.File(pos); f != nil && !seen[f] {
			seen[f] = true
			files = append(files, f)
		}
	}
	scope := pkg.Scope()
	for _, name := range scope.Names() {
		obj := scope.Lookup(name)
		if obj == nil || obj.Pkg() != pkg {
			continue
		}
		add(obj.Pos())
		if tn, ok := obj.(*types.TypeName); ok {
			if named, ok := tn.Type().(*types.Named); ok {
				for i := range named.NumMethods() {
					add(named.Method(i).Pos())
				}
			}
		}
	}
	return files
}

// writeTypes computes the position-free type digest of n.tpkg and writes
// [noPosSum || gcexportdata] to n's .types cache file.
func (c *diskCache) writeTypes(n *pkgNode, fset *token.FileSet) ([sha256.Size]byte, bool) {
	var noPosSum [sha256.Size]byte
	if !isImmutablePkg(n.pkg) {
		noPosSum = hashPkgTypesNoPos(n.tpkg)
	}
	var buf bytes.Buffer
	buf.Write(noPosSum[:])
	if err := gcexportdata.Write(&buf, fset, n.tpkg); err != nil {
		return noPosSum, false
	}
	c.stored.Store(true)
	c.putFramed(c.typesPath(n.factCacheKey), typesFileMagic, buf.Bytes())
	return noPosSum, true
}

// storeTypes writes the exported types of n to disk if they are available.
// On a content-key hit, it records n's output digests in memory and skips
// gcexportdata.Write: importers in this run use n.tpkg from memory, and a
// later run either hits rootCacheKey or rebuilds types cheaply via typesOnly.
func (c *diskCache) storeTypes(n *pkgNode, fset *token.FileSet) {
	if c == nil || n.factCacheKey == "" || n.changed || n.tpkg == nil {
		return
	}
	if factsData := n.content.factsData; factsData != nil {
		var noPosSum [sha256.Size]byte
		if !isImmutablePkg(n.pkg) {
			noPosSum = hashPkgTypesNoPos(n.tpkg)
		}
		c.recordDigests(n, factsData, noPosSum)
		return
	}
	noPosSum, ok := c.writeTypes(n, fset)
	if ok && n.needed && n.content.transTypesNoPosHash == "" {
		if data, err := n.ownFacts.encodeGob(n.pkg.PkgPath); err == nil {
			c.recordDigests(n, data, noPosSum)
		}
	}
}

// store writes the facts and the results of a package that the run analyzed. It
// does nothing if the cache is off, or if the source changed during the run.
func (c *diskCache) store(n *pkgNode, fset *token.FileSet) error {
	if c == nil || n.factCacheKey == "" || n.changed {
		return nil
	}
	data, err := n.ownFacts.encodeGob(n.pkg.PkgPath)
	if err != nil {
		return err
	}
	c.stored.Store(true)
	c.putFramed(c.factsPath(n.factCacheKey), factsFileMagic, data)
	if n.content.factKey != "" && n.content.factKey != n.factCacheKey {
		c.putRef(n.content.factKey, n.factCacheKey)
	}
	if n.tpkg != nil {
		if noPosSum, ok := c.writeTypes(n, fset); ok {
			c.recordDigests(n, data, noPosSum)
		}
	}
	if n.isRoot {
		c.storeResult(n)
	}
	return nil
}

// storeResult writes the results of a root under the conditions of store.
func (c *diskCache) storeResult(n *pkgNode) {
	if c != nil && n.factCacheKey != "" && !n.changed {
		c.stored.Store(true)
		c.put(n.rootCacheKey, n.pkgResult)
		if n.content.rootKey != "" && n.content.rootKey != n.rootCacheKey {
			c.putRef(n.content.rootKey, n.rootCacheKey)
		}
	}
}

func (c *diskCache) refPath(key string) string {
	return filepath.Join(c.dir, key[:2], key+".ref")
}

func (c *diskCache) getRef(key string) (string, bool) {
	raw, err := os.ReadFile(c.refPath(key))
	if err != nil || len(raw) != hex.EncodedLen(sha256.Size) {
		return "", false
	}
	target := string(raw)
	if !isHex(target) {
		return "", false
	}
	return target, true
}

func (c *diskCache) putRef(key, target string) {
	writeAtomicFile(c.refPath(key), []byte(target))
}

func (c *diskCache) factsPath(key string) string {
	return filepath.Join(c.dir, key[:2], key+".facts")
}

func (c *diskCache) typesPath(key string) string {
	return filepath.Join(c.dir, key[:2], key+".types")
}

func (c *diskCache) getFacts(key string) ([]byte, bool) {
	return c.getFramed(c.factsPath(key), factsFileMagic)
}

// getFramed reads and validates a cache file (4-byte magic + 32-byte SHA-256
// checksum + payload). Missing, truncated, zero-length, or corrupted files are
// treated as cache misses so the package is re-analyzed.
func (c *diskCache) getFramed(path, magic string) ([]byte, bool) {
	raw, err := os.ReadFile(path)
	headerLen := len(magic) + sha256.Size
	if err != nil || len(raw) < headerLen {
		return nil, false
	}
	if string(raw[:len(magic)]) != magic {
		return nil, false
	}
	payload := raw[headerLen:]
	sum := sha256.Sum256(payload)
	if !slices.Equal(raw[len(magic):headerLen], sum[:]) {
		return nil, false
	}
	return payload, true
}

func (c *diskCache) putFramed(path, magic string, data []byte) {
	sum := sha256.Sum256(data)
	framed := make([]byte, 0, len(magic)+sha256.Size+len(data))
	framed = append(framed, magic...)
	framed = append(framed, sum[:]...)
	framed = append(framed, data...)
	writeAtomicFile(path, framed)
}

func (c *diskCache) entryPath(key string) string {
	return filepath.Join(c.dir, key[:2], key+".json")
}

// resultGobHeader holds the gob type descriptors for pkgResult, encoded once so
// cached .json entries omit repeated type definitions and pooled decoders skip
// re-parsing them on every file.
var (
	resultGobOnce   sync.Once
	resultGobHeader []byte
	resultEncPool   sync.Pool // *pooledResultEncoder
	resultDecPool   sync.Pool // *pooledResultDecoder
)

// pooledResultEncoder holds a gob.Encoder already primed with pkgResult's type
// descriptors and its reusable output buffer.
type pooledResultEncoder struct {
	w   bytes.Buffer
	enc *gob.Encoder
}

// pooledResultDecoder holds a gob.Decoder already primed with pkgResult's type
// descriptors and its reusable input reader.
type pooledResultDecoder struct {
	r   bytes.Reader
	dec *gob.Decoder
}

func initResultGob() {
	resultGobOnce.Do(func() {
		var buf bytes.Buffer
		if err := gob.NewEncoder(&buf).Encode(pkgResult{}); err != nil {
			panic(fmt.Sprintf("initResultGob: %v", err))
		}
		resultGobHeader = buf.Bytes()
	})
}

func getResultEncoder() *pooledResultEncoder {
	if v := resultEncPool.Get(); v != nil {
		return v.(*pooledResultEncoder)
	}
	e := &pooledResultEncoder{}
	e.enc = gob.NewEncoder(&e.w)
	if err := e.enc.Encode(pkgResult{}); err != nil {
		panic(fmt.Sprintf("getResultEncoder: %v", err))
	}
	e.w.Reset()
	return e
}

func getResultDecoder() *pooledResultDecoder {
	if v := resultDecPool.Get(); v != nil {
		return v.(*pooledResultDecoder)
	}
	initResultGob()
	d := &pooledResultDecoder{}
	d.r.Reset(resultGobHeader)
	d.dec = gob.NewDecoder(&d.r)
	var discard pkgResult
	if err := d.dec.Decode(&discard); err != nil {
		panic(fmt.Sprintf("getResultDecoder: %v", err))
	}
	return d
}

// get reads the results of a root package.
func (c *diskCache) get(key string) (res pkgResult, ok bool) {
	data, ok := c.getFramed(c.entryPath(key), resultFileMagic)
	if !ok {
		return pkgResult{}, false
	}
	d := getResultDecoder()
	d.r.Reset(data)
	if err := d.dec.Decode(&res); err != nil {
		return pkgResult{}, false
	}
	if d.r.Len() == 0 {
		d.r.Reset(nil)
		resultDecPool.Put(d)
	}
	return res, true
}

// cacheableResult returns a copy of res with fields tagged `json:"-"` cleared,
// without modifying res (which the current run still uses).
func cacheableResult(res pkgResult) pkgResult {
	if len(res.Findings) > 0 {
		findings := slices.Clone(res.Findings)
		for i := range findings {
			findings[i].Finding.Pos = 0
			findings[i].Finding.Func = ""
		}
		res.Findings = findings
	}
	if res.Reach != nil && res.Reach.Needs != nil {
		cp := *res.Reach
		cp.Needs = nil
		res.Reach = &cp
	}
	return res
}

func (c *diskCache) put(key string, res pkgResult) {
	e := getResultEncoder()
	e.w.Reset()
	if err := e.enc.Encode(cacheableResult(res)); err != nil {
		return
	}
	c.putFramed(c.entryPath(key), resultFileMagic, e.w.Bytes())
	if e.w.Cap() <= 1<<20 {
		e.w.Reset()
		resultEncPool.Put(e)
	}
}

func writeAtomicFile(path string, data []byte) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	tmp, err := os.CreateTemp(dir, tempPrefix+"*")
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

// The cache removes the files that no run used for maxUnused, and then the least
// recently used files until the others have at most maxCacheBytes. Each build of
// gotcha makes new files for all packages: about 35 MB for a project with 2500
// packages and dependencies. Thus the limit has space for many builds.
//
// As the build cache of Go does, the cache writes the time of the last use only if
// the old one is older than usePrecision. A run that stores nothing looks for files
// to remove at most once in each pruneInterval.
const (
	maxUnused     = 7 * 24 * time.Hour
	maxCacheBytes = 512 << 20
	usePrecision  = time.Hour
	pruneInterval = 24 * time.Hour
	pruneMarker   = ".gotcha-last-prune"
)

// markUsed records in the modification time of a cache file that a run uses it.
func markUsed(path string, now time.Time) {
	if info, err := os.Stat(path); err == nil && now.Sub(info.ModTime()) > usePrecision {
		os.Chtimes(path, now, now)
	}
}

// prune removes the files that no run used for a long time, and then removes
// files from a cache that is too large until it fits in maxCacheBytes. It
// removes .types files first, then .facts, and then .json (oldest first in each
// group), because .types files use most of the space and are cheapest to rebuild.
// It removes only files with the names that the cache gives, because the user
// selects the directory. A failure is not an error: a later run tries again.
func (c *diskCache) prune(now time.Time) {
	if c == nil {
		return
	}
	marker := filepath.Join(c.dir, pruneMarker)
	// Only a run that stores files can make the cache too large.
	if info, err := os.Stat(marker); err == nil && !c.stored.Load() {
		// A time in the future is wrong. It must not stop the removal.
		if age := now.Sub(info.ModTime()); age >= 0 && age < pruneInterval {
			return
		}
	}
	dirs, err := os.ReadDir(c.dir)
	if err != nil {
		return // no run stored a result
	}
	writeAtomicFile(marker, nil)
	if err := os.Chtimes(marker, now, now); err != nil {
		return // the directory is not writable
	}

	type entry struct {
		path string
		kind int // 0: .types, 1: .facts, 2: .json
		size int64
		used time.Time
	}
	var entries []entry
	var total int64
	for _, dir := range dirs {
		if !dir.IsDir() || len(dir.Name()) != 2 || !isHex(dir.Name()) {
			continue
		}
		files, _ := os.ReadDir(filepath.Join(c.dir, dir.Name()))
		for _, file := range files {
			if !isCacheFile(dir.Name(), file.Name()) {
				continue
			}
			info, err := file.Info()
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			path := filepath.Join(c.dir, dir.Name(), file.Name())
			if now.Sub(info.ModTime()) > maxUnused {
				os.Remove(path)
				continue
			}
			// Another run can be writing a recent temporary file.
			if !strings.HasPrefix(file.Name(), tempPrefix) {
				entries = append(entries, entry{path, cacheFileKind(file.Name()), info.Size(), info.ModTime()})
				total += info.Size()
			}
		}
	}
	if total <= maxCacheBytes {
		return
	}
	slices.SortFunc(entries, func(a, b entry) int {
		return cmp.Or(cmp.Compare(a.kind, b.kind), a.used.Compare(b.used), cmp.Compare(a.path, b.path))
	})
	for _, e := range entries {
		if total <= maxCacheBytes {
			return
		}
		// Another run can have removed the file.
		if err := os.Remove(e.path); err == nil || os.IsNotExist(err) {
			total -= e.size
		}
	}
}

func cacheFileKind(name string) int {
	switch filepath.Ext(name) {
	case ".types":
		return 0
	case ".facts":
		return 1
	default:
		return 2
	}
}

// isCacheFile reports whether the cache makes files with this name in the
// directory dir: an entry, or the temporary file of a run that did not end.
func isCacheFile(dir, name string) bool {
	if strings.HasPrefix(name, tempPrefix) {
		return true
	}
	key, ext, _ := strings.Cut(name, ".")
	return (ext == "facts" || ext == "json" || ext == "types" || ext == "ref") && len(key) == hex.EncodedLen(sha256.Size) && isHex(key) && strings.HasPrefix(key, dir)
}

// isHex reports whether s has only the digits that package hex writes.
func isHex(s string) bool { return strings.Trim(s, "0123456789abcdef") == "" }
