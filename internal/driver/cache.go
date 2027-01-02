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
	typesFileMagic  = "GTTY"
	resultFileMagic = "GTRE"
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

// factSchemaFingerprint hashes the structural layout of every fact type
// reachable from s.Analyzers and s.DepAnalyzers, so changes to any exported
// fact struct automatically invalidate cached .facts files.
func factSchemaFingerprint(s *suite.Suite) string {
	var types []reflect.Type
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

	h := sha256.New()
	writeStr := func(v string) { writePart(h, v) }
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
		sum := c.files[f].sum
		if sum == "" {
			return ""
		}
		writeStr(f)
		writeStr(sum)
	}
	for _, f := range slices.Sorted(slices.Values(pkg.IgnoredFiles)) {
		writeStr("ignored " + f)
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

// types loads the exported types of a cached dependency package from disk.
func (c *diskCache) types(n *pkgNode, fset *token.FileSet, imports map[string]*types.Package, mu *sync.Mutex) (*types.Package, []*token.File, bool) {
	if n.factCacheKey == "" {
		return nil, nil, false
	}
	data, ok := c.getFramed(c.typesPath(n.factCacheKey), typesFileMagic)
	if !ok {
		return nil, nil, false
	}
	mu.Lock()
	tpkg, err := gcexportdata.Read(bytes.NewReader(data), fset, imports, n.pkg.PkgPath)
	mu.Unlock()
	if err != nil || tpkg == nil {
		return nil, nil, false
	}
	return tpkg, collectExportFiles(fset, tpkg), true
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

// storeTypes writes the exported types of n to disk if they are available.
func (c *diskCache) storeTypes(n *pkgNode, fset *token.FileSet) {
	if c == nil || n.factCacheKey == "" || n.changed || n.tpkg == nil {
		return
	}
	var buf bytes.Buffer
	if err := gcexportdata.Write(&buf, fset, n.tpkg); err != nil {
		return
	}
	c.stored.Store(true)
	c.putFramed(c.typesPath(n.factCacheKey), typesFileMagic, buf.Bytes())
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
	c.putFacts(n.factCacheKey, data)
	if n.tpkg != nil {
		c.storeTypes(n, fset)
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
	}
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

func (c *diskCache) putFacts(key string, data []byte) {
	c.putFramed(c.factsPath(key), factsFileMagic, data)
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

// get reads the results of a root package.
func (c *diskCache) get(key string) (res pkgResult, ok bool) {
	data, ok := c.getFramed(c.entryPath(key), resultFileMagic)
	if !ok {
		return pkgResult{}, false
	}
	if err := gob.NewDecoder(bytes.NewReader(data)).Decode(&res); err != nil {
		return pkgResult{}, false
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
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(cacheableResult(res)); err != nil {
		return
	}
	c.putFramed(c.entryPath(key), resultFileMagic, buf.Bytes())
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
	return (ext == "facts" || ext == "json" || ext == "types") && len(key) == hex.EncodedLen(sha256.Size) && isHex(key) && strings.HasPrefix(key, dir)
}

// isHex reports whether s has only the digits that package hex writes.
func isHex(s string) bool { return strings.Trim(s, "0123456789abcdef") == "" }
