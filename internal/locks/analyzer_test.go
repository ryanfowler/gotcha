package locks_test

import (
	"go/token"
	"os"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/locks"
	"github.com/ryanfowler/gotcha/internal/report"
)

const testdata = "../../testdata"

// runFiles runs one rule with DefaultConfig on the given files and packages.
func runFiles(t *testing.T, rule string, files map[string]string, pkgs ...string) {
	t.Helper()
	dir := analyzertest.WriteFiles(t, files)
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{rule: true}
	analyzertest.Run(t, dir, locks.NewAnalyzer(cfg), pkgs...)
}

// TestAnalyzerDoesNotNeedSyntax checks that the locks analyzer does not
// keep syntax trees alive.
func TestAnalyzerDoesNotNeedSyntax(t *testing.T) {
	if engine.NeedsSyntax(locks.Analyzer) {
		t.Fatal("locks.Analyzer must not require engine.Syntax")
	}
}

// TestPositives checks the accesses that must be reported.
func TestPositives(t *testing.T) {
	analyzertest.Run(t, testdata, locks.Analyzer, "inference/positives")
}

// TestProven checks the difference between a proven defect and an outlier.
func TestProven(t *testing.T) {
	res := analyzertest.Run(t, testdata, locks.Analyzer, "inference/proven")
	for _, r := range res {
		for _, f := range r.Result.(*locks.Result).Findings {
			want := report.RuleUnlockedOutlier
			if strings.Contains(f.Message, "held for the same field") || strings.Contains(f.Message, "acquires for the same field") {
				want = report.RuleUnlockedFieldAccess
			}
			if f.Rule != want {
				t.Errorf("line %d: rule %s, want %s", f.Line, f.Rule, want)
			}
		}
	}
}

// TestUsedBefore tests a read that comes before the lock for the same field.
func TestUsedBefore(t *testing.T) {
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{report.RuleUnlockedFieldAccess: true}
	analyzertest.Run(t, testdata, locks.NewAnalyzer(cfg), "inference/before")
}

// TestUnknownCallers tests functions whose callers the analysis does not know.
func TestUnknownCallers(t *testing.T) {
	analyzertest.Run(t, testdata, locks.Analyzer, "inference/unknown")
}

// TestTraps checks code that looks unsafe and is not: no diagnostics.
func TestTraps(t *testing.T) {
	analyzertest.Run(t, testdata, locks.Analyzer, "inference/traps")
}

// TestProtectedData tests the uses of data without its lock that no
// statistics can find.
func TestProtectedData(t *testing.T) {
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{report.RuleProtectedData: true, report.RuleMapAfterUnlock: true}
	analyzertest.Run(t, testdata, locks.NewAnalyzer(cfg), "inference/protected", "inference/callers", "inference/outer", "inference/elements")
}

// TestOuterLockReason checks that a trace names the lock of the callers.
func TestOuterLockReason(t *testing.T) {
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{report.RuleProtectedData: true}
	const want = "all runs of the access and of the writes hold outer.client.mu"
	found := false
	cfg.TraceGuard = func(_ token.Position, msg string) { found = found || strings.Contains(msg, want) }
	analyzertest.Run(discard{t}, testdata, locks.NewAnalyzer(cfg), "inference/outer")
	if !found {
		t.Errorf("no trace contains %q", want)
	}
}

// TestContents tests locks that protect the data behind a field, and not the
// field.
func TestContents(t *testing.T) {
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{report.RuleUnlockedOutlier: true}
	analyzertest.Run(t, testdata, locks.NewAnalyzer(cfg), "inference/contents")
}

// TestMapUse tests the uses of a map after the release of its lock.
func TestMapUse(t *testing.T) {
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{report.RuleMapAfterUnlock: true}
	analyzertest.Run(t, testdata, locks.NewAnalyzer(cfg), "inference/mapuse")
}

// TestIncludeTests checks that test files are skipped by default and
// analyzed with --include-tests.
func TestIncludeTests(t *testing.T) {
	cfg := locks.DefaultConfig()
	cfg.IncludeTests = true
	analyzertest.Run(t, testdata, locks.NewAnalyzer(cfg), "inference/tests")

	res := analyzertest.Run(discard{t}, testdata, locks.Analyzer, "inference/tests")
	for _, r := range res {
		if n := len(r.Diagnostics); n != 0 {
			t.Errorf("%s: %d diagnostics without --include-tests, want 0", r.Pass.Pkg.Path(), n)
		}
	}
}

// TestRuleFilter checks that disabled rules emit no diagnostics and that
// disabling unlocked-field-access does not relabel proven defects as outliers.
func TestRuleFilter(t *testing.T) {
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{report.RuleUnlockedFieldAccess: true}
	var provenCount int
	for _, r := range analyzertest.Run(discard{t}, testdata, locks.NewAnalyzer(cfg), "inference/proven") {
		for _, f := range r.Result.(*locks.Result).Findings {
			if f.Rule != report.RuleUnlockedFieldAccess {
				t.Errorf("line %d: unexpected rule %s", f.Line, f.Rule)
			}
			provenCount++
		}
		for _, d := range r.Diagnostics {
			if d.Category != report.RuleUnlockedFieldAccess {
				t.Errorf("unexpected diagnostic category %s", d.Category)
			}
		}
	}
	if provenCount == 0 {
		t.Error("expected at least one unlocked-field-access finding")
	}

	// Enabling only unlocked-access-outlier must not emit the proven defects.
	allProven := make(map[int]bool)
	for _, r := range analyzertest.Run(discard{t}, testdata, locks.Analyzer, "inference/proven") {
		for _, f := range r.Result.(*locks.Result).Findings {
			if f.Rule == report.RuleUnlockedFieldAccess {
				allProven[f.Line] = true
			}
		}
	}
	outlierCfg := locks.DefaultConfig()
	outlierCfg.Rules = map[string]bool{report.RuleUnlockedOutlier: true}
	for _, r := range analyzertest.Run(discard{t}, testdata, locks.NewAnalyzer(outlierCfg), "inference/proven") {
		for _, f := range r.Result.(*locks.Result).Findings {
			if f.Rule != report.RuleUnlockedOutlier {
				t.Errorf("line %d: unexpected rule %s", f.Line, f.Rule)
			}
			if allProven[f.Line] {
				t.Errorf("line %d: proven defect was relabeled as %s", f.Line, f.Rule)
			}
		}
	}
}

// discard hides the "no diagnostic was reported" errors of a run whose
// diagnostics the test checks itself.
type discard struct{ *testing.T }

func (discard) Errorf(string, ...any) {}

// TestMatrix checks the lock-access matrix of one struct.
func TestMatrix(t *testing.T) {
	res := analyzertest.Run(t, testdata, locks.Analyzer, "inference/positives")
	found := false
	for _, r := range res {
		for _, m := range r.Result.(*locks.Result).Matrices {
			if m.Struct != "Store" {
				continue
			}
			found = true
			if m.Outliers != 2 {
				t.Errorf("Store has %d outliers, want 2", m.Outliers)
			}
			for _, f := range m.Fields {
				if f.Name != "items" {
					continue
				}
				if f.Guard != "Store.mu" || f.Protected != 5 || f.Total != 6 {
					t.Errorf("items: guard %q %d/%d, want Store.mu 5/6", f.Guard, f.Protected, f.Total)
				}
				status := make(map[string]string)
				for _, c := range f.Cells {
					status[c.Method] = c.Status
				}
				if status["Peek"] != "unlocked" || status["Get"] != "lock" || status["NewStore"] != "exempt" {
					t.Errorf("cell status = %v", status)
				}
			}
		}
	}
	if !found {
		t.Error("no matrix for Store")
	}
}

// TestPrecision checks small programs that are safe for a reason that
// the analysis must respect. Each directory holds one program, and none
// of them has a diagnostic.
func TestPrecision(t *testing.T) {
	analyzertest.Run(t, testdata, locks.Analyzer, "inference/precision/...")
}

// TestThresholds checks the inference thresholds at their limits.
func TestThresholds(t *testing.T) {
	analyzertest.Run(t, testdata, locks.Analyzer, "inference/thresholds/...")

	for name, change := range map[string]func(*locks.Config){
		"min-accesses 5":      func(c *locks.Config) { c.MinAccesses = 5 },
		"dominance-ratio 0.8": func(c *locks.Config) { c.DominanceRatio = 0.8 },
	} {
		cfg := locks.DefaultConfig()
		change(&cfg)
		res := analyzertest.Run(discard{t}, testdata, locks.NewAnalyzer(cfg), "inference/thresholds/limit")
		for _, r := range res {
			if n := len(r.Diagnostics); n != 0 {
				t.Errorf("%s: %d diagnostics, want 0", name, n)
			}
		}
	}
}

// TestFlags checks that the analyzer flags change its configuration.
func TestFlags(t *testing.T) {
	a := locks.NewAnalyzer(locks.DefaultConfig())
	if err := a.Flags.Set("min-accesses", "5"); err != nil {
		t.Fatal(err)
	}
	res := analyzertest.Run(discard{t}, testdata, a, "inference/thresholds/limit")
	for _, r := range res {
		if n := len(r.Diagnostics); n != 0 {
			t.Errorf("--min-accesses=5: %d diagnostics, want 0", n)
		}
	}
}

func TestCrossPkgProvenUnlocked(t *testing.T) {
	dir := analyzertest.WriteFiles(t, map[string]string{
		"dep2/dep2.go": `package dep2

func DeepWait(done <-chan struct{}) {
	<-done
}
`,
		"dep/dep.go": `package dep

import (
	"dep2"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"iter"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"sync/atomic"
)

func QuietHelper(n int) string {
	return fmt.Sprintf("%d", n)
}

func WaitHelper(done <-chan struct{}) {
	<-done
}

func DeferWaitHelper(done <-chan struct{}) {
	defer func() { <-done }()
}

func CallFunc(f func()) {
	f()
}

func DecodeReader(r io.Reader) int {
	var v int
	_ = json.NewDecoder(r).Decode(&v)
	return v
}

func ScanReader(r io.Reader) int {
	var v int
	_, _ = fmt.Fscan(r, &v)
	return v
}

func WalkWithCallback(f func()) {
	_ = filepath.WalkDir(".", func(_ string, _ fs.DirEntry, _ error) error {
		f()
		return nil
	})
}

func RegexpWithCallback(f func()) {
	_ = regexp.MustCompile("a").ReplaceAllStringFunc("a", func(x string) string {
		f()
		return x
	})
}

func CollectSeq(seq iter.Seq[int]) []int {
	return slices.Collect(seq)
}

func SortWithCallback(xs []int, f func()) {
	slices.SortFunc(xs, func(a, b int) int {
		f()
		return a - b
	})
}

func TwoHopWait(done <-chan struct{}) {
	dep2.DeepWait(done)
}

type Waiter struct{}

func (*Waiter) WaitMethod(done <-chan struct{}) {
	<-done
}

func GenericWait[T any](ch <-chan T) T {
	return <-ch
}

func SelectWait(ch <-chan struct{}) {
	select {
	case <-ch:
	}
}

func CondWait(c *sync.Cond) {
	c.Wait()
}

func WGWait(wg *sync.WaitGroup) {
	wg.Wait()
}

func AtomicSpin(flag *atomic.Bool) {
	for !flag.Load() {
	}
}
`,
		"p/p.go": `package p

import (
	"dep"
	"io"
	"io/fs"
	"iter"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

type Store struct {
	mu sync.Mutex
	n  int
}

func (s *Store) Inc() {
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
}

func (s *Store) Set(v int) {
	s.mu.Lock()
	s.n = v
	s.mu.Unlock()
}

func (s *Store) Get() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.n
}

func (s *Store) Add(d int) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n += d
	return s.n
}

func (s *Store) Sub(d int) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n -= d
	return s.n
}

func (s *Store) Double() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n *= 2
	return s.n
}

func (s *Store) Reset() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.n
	s.n = 0
	return prev
}

func (s *Store) Peek1() int  { s.mu.Lock(); defer s.mu.Unlock(); return s.n }
func (s *Store) Peek2() int  { s.mu.Lock(); defer s.mu.Unlock(); return s.n }
func (s *Store) Peek3() int  { s.mu.Lock(); defer s.mu.Unlock(); return s.n }
func (s *Store) Peek4() int  { s.mu.Lock(); defer s.mu.Unlock(); return s.n }
func (s *Store) Peek5() int  { s.mu.Lock(); defer s.mu.Unlock(); return s.n }
func (s *Store) Peek6() int  { s.mu.Lock(); defer s.mu.Unlock(); return s.n }
func (s *Store) Peek7() int  { s.mu.Lock(); defer s.mu.Unlock(); return s.n }
func (s *Store) Peek8() int  { s.mu.Lock(); defer s.mu.Unlock(); return s.n }
func (s *Store) Peek9() int  { s.mu.Lock(); defer s.mu.Unlock(); return s.n }
func (s *Store) Peek10() int { s.mu.Lock(); defer s.mu.Unlock(); return s.n }
func (s *Store) Peek11() int { s.mu.Lock(); defer s.mu.Unlock(); return s.n }
func (s *Store) Peek12() int { s.mu.Lock(); defer s.mu.Unlock(); return s.n }
func (s *Store) Peek13() int { s.mu.Lock(); defer s.mu.Unlock(); return s.n }
func (s *Store) Peek14() int { s.mu.Lock(); defer s.mu.Unlock(); return s.n }
func (s *Store) Peek15() int { s.mu.Lock(); defer s.mu.Unlock(); return s.n }
func (s *Store) Peek16() int { s.mu.Lock(); defer s.mu.Unlock(); return s.n }
func (s *Store) Peek17() int { s.mu.Lock(); defer s.mu.Unlock(); return s.n }
func (s *Store) Peek18() int { s.mu.Lock(); defer s.mu.Unlock(); return s.n }
func (s *Store) Peek19() int { s.mu.Lock(); defer s.mu.Unlock(); return s.n }
func (s *Store) Peek20() int { s.mu.Lock(); defer s.mu.Unlock(); return s.n }

func (s *Store) ReadAfterQuietForeign() int {
	s.mu.Lock()
	n := s.n
	s.mu.Unlock()
	_ = dep.QuietHelper(n)
	return n + s.n // want ` + "`" + `field Store\.n is read without holding Store\.mu` + "`" + `
}

func (s *Store) ReadAfterTimer() int {
	s.mu.Lock()
	n := s.n
	s.mu.Unlock()
	<-time.After(time.Millisecond)
	return n + s.n // want ` + "`" + `field Store\.n is read without holding Store\.mu` + "`" + `
}

func (s *Store) ReadAfterErrorString(err error) int {
	s.mu.Lock()
	n := s.n
	s.mu.Unlock()
	if err != nil {
		_ = err.Error()
	}
	return n + s.n // want ` + "`" + `field Store\.n is read without holding Store\.mu` + "`" + `
}

func (s *Store) ReadAfterWaitForeign(done <-chan struct{}) int {
	s.mu.Lock()
	n := s.n
	s.mu.Unlock()
	dep.WaitHelper(done)
	return n + s.n
}

func (s *Store) ReadAfterDeferWaitForeign(done <-chan struct{}) int {
	s.mu.Lock()
	n := s.n
	s.mu.Unlock()
	dep.DeferWaitHelper(done)
	return n + s.n
}

func (s *Store) ReadAfterDynamicForeign(f func()) int {
	s.mu.Lock()
	n := s.n
	s.mu.Unlock()
	dep.CallFunc(f)
	return n + s.n
}

func (s *Store) ReadAfterDirectWalkWait(done <-chan struct{}) int {
	s.mu.Lock()
	n := s.n
	s.mu.Unlock()
	_ = filepath.WalkDir(".", func(_ string, _ fs.DirEntry, _ error) error {
		<-done
		return nil
	})
	return n + s.n
}

func (s *Store) ReadAfterDirectRegexpWait(done <-chan struct{}) int {
	s.mu.Lock()
	n := s.n
	s.mu.Unlock()
	_ = regexp.MustCompile("a").ReplaceAllStringFunc("a", func(x string) string {
		<-done
		return x
	})
	return n + s.n
}

func (s *Store) ReadAfterDirectSortWait(xs []int, done <-chan struct{}) int {
	s.mu.Lock()
	n := s.n
	s.mu.Unlock()
	slices.SortFunc(xs, func(a, b int) int {
		<-done
		return a - b
	})
	return n + s.n
}

func (s *Store) ReadAfterDirectCollectWait(seq iter.Seq[int]) int {
	s.mu.Lock()
	n := s.n
	s.mu.Unlock()
	_ = slices.Collect(seq)
	return n + s.n
}

func (s *Store) ReadAfterDepDecode(r io.Reader) int {
	s.mu.Lock()
	n := s.n
	s.mu.Unlock()
	_ = dep.DecodeReader(r)
	return n + s.n
}

func (s *Store) ReadAfterDepScan(r io.Reader) int {
	s.mu.Lock()
	n := s.n
	s.mu.Unlock()
	_ = dep.ScanReader(r)
	return n + s.n
}

func (s *Store) ReadAfterDepWalk(done <-chan struct{}) int {
	s.mu.Lock()
	n := s.n
	s.mu.Unlock()
	dep.WalkWithCallback(func() { <-done })
	return n + s.n
}

func (s *Store) ReadAfterDepRegexp(done <-chan struct{}) int {
	s.mu.Lock()
	n := s.n
	s.mu.Unlock()
	dep.RegexpWithCallback(func() { <-done })
	return n + s.n
}

func (s *Store) ReadAfterDepCollect(seq iter.Seq[int]) int {
	s.mu.Lock()
	n := s.n
	s.mu.Unlock()
	_ = dep.CollectSeq(seq)
	return n + s.n
}

func (s *Store) ReadAfterDepSort(xs []int, done <-chan struct{}) int {
	s.mu.Lock()
	n := s.n
	s.mu.Unlock()
	dep.SortWithCallback(xs, func() { <-done })
	return n + s.n
}

func (s *Store) ReadAfterTwoHopWait(done <-chan struct{}) int {
	s.mu.Lock()
	n := s.n
	s.mu.Unlock()
	dep.TwoHopWait(done)
	return n + s.n
}

func (s *Store) ReadAfterDepMethodWait(w *dep.Waiter, done <-chan struct{}) int {
	s.mu.Lock()
	n := s.n
	s.mu.Unlock()
	w.WaitMethod(done)
	return n + s.n
}

func (s *Store) ReadAfterDepGenericWait(ch <-chan int) int {
	s.mu.Lock()
	n := s.n
	s.mu.Unlock()
	_ = dep.GenericWait(ch)
	return n + s.n
}

func (s *Store) ReadAfterDepSelect(ch <-chan struct{}) int {
	s.mu.Lock()
	n := s.n
	s.mu.Unlock()
	dep.SelectWait(ch)
	return n + s.n
}

func (s *Store) ReadAfterDepCond(c *sync.Cond) int {
	s.mu.Lock()
	n := s.n
	s.mu.Unlock()
	dep.CondWait(c)
	return n + s.n
}

func (s *Store) ReadAfterDepWG(wg *sync.WaitGroup) int {
	s.mu.Lock()
	n := s.n
	s.mu.Unlock()
	dep.WGWait(wg)
	return n + s.n
}

func (s *Store) ReadAfterDepAtomicSpin(flag *atomic.Bool) int {
	s.mu.Lock()
	n := s.n
	s.mu.Unlock()
	dep.AtomicSpin(flag)
	return n + s.n
}
`,
	})
	cfg := locks.DefaultConfig()
	cfg.DominanceRatio = 0.6
	cfg.Rules = map[string]bool{report.RuleUnlockedFieldAccess: true}
	analyzertest.Run(t, dir, locks.NewAnalyzer(cfg), "p")
}

func TestWriteUnderRLockContainers(t *testing.T) {
	dir := analyzertest.WriteFiles(t, map[string]string{
		"p/p.go": `package p

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha3"
	"container/heap"
	"container/list"
	"container/ring"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"hash/maphash"
	"io"
	"maps"
	"math/big"
	"math/rand"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
)

type IntList []int

type IntHeap []int

func (h IntHeap) Len() int           { return len(h) }
func (h IntHeap) Less(i, j int) bool { return h[i] < h[j] }
func (h IntHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *IntHeap) Push(x any)        { *h = append(*h, x.(int)) }
func (h *IntHeap) Pop() any {
	old := *h
	n := len(old)
	x := old[n-1]
	*h = old[:n-1]
	return x
}

type Cache struct {
	mu    sync.RWMutex
	m     map[string]int
	items IntList
	buf   bytes.Buffer
	sb    strings.Builder
	bw    *bufio.Writer
	rng   *rand.Rand
	r     *bytes.Reader
	total *big.Int
	lru   *list.List
	elem  *list.Element
	hdr   http.Header
	vals  url.Values
	pq    IntHeap
	rg    *ring.Ring
	raw   []byte
	enc   *json.Encoder
	gw    *gzip.Writer
	mh    maphash.Hash
	h3    *sha3.SHA3
	xof   *sha3.SHAKE
}

func NewCache() *Cache {
	l := list.New()
	e := l.PushBack(1)
	return &Cache{
		m:     map[string]int{"a": 1},
		items: IntList{3, 1, 2},
		bw:    bufio.NewWriter(io.Discard),
		rng:   rand.New(rand.NewSource(1)),
		r:     bytes.NewReader([]byte("abc")),
		total: big.NewInt(0),
		lru:   l,
		elem:  e,
		hdr:   make(http.Header),
		vals:  make(url.Values),
		pq:    IntHeap{1, 2},
		rg:    ring.New(2),
		raw:   make([]byte, 16),
		enc:   json.NewEncoder(io.Discard),
		gw:    gzip.NewWriter(io.Discard),
		h3:    sha3.New256(),
		xof:   sha3.NewSHAKE256(),
	}
}

func (c *Cache) ReadLocked() {
	c.mu.RLock()
	defer c.mu.RUnlock()
	_ = maps.Clone(c.m)
	_ = slices.Clone(c.items)
	_ = c.buf.Len()
	_ = c.sb.String()
	_ = c.bw.Buffered()
	_ = c.total.String()
	_ = c.total.Cmp(big.NewInt(1))
	_ = c.lru.Front()
	_ = c.lru.Len()
	_ = c.rng.Intn(10)
	_ = slices.Insert(slices.Clone(c.items), 0, 99)
	var b [2]byte
	_, _ = c.r.ReadAt(b[:], 0)
}

func (c *Cache) WriteLocked() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m["b"] = 2
	c.items = append(c.items, 4)
	c.buf.WriteString("ok")
	c.sb.WriteString("ok")
	_, _ = c.bw.WriteString("ok")
	var rb [4]byte
	_, _ = c.rng.Read(rb[:])
	c.total.Add(c.total, big.NewInt(1))
	c.lru.PushBack(2)
	var b [2]byte
	_, _ = c.r.Read(b[:])
	c.hdr.Set("k", "1")
	c.vals.Set("k", "1")
	heap.Push(&c.pq, 1)
	c.rg.Link(ring.New(1))
	binary.BigEndian.PutUint64(c.raw, 1)
	c.enc.SetIndent("", " ")
	_, _ = c.gw.Write(b[:])
	_, _ = c.mh.WriteString("a")
	_, _ = c.h3.Write(b[:])
	_, _ = c.xof.Write(b[:])
}

func (c *Cache) WriteLocked2() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m["c"] = 3
	c.items = append(c.items, 5)
	c.buf.WriteString("ok2")
	c.sb.WriteString("ok2")
	_, _ = c.bw.WriteString("ok2")
	var rb [4]byte
	_, _ = c.rng.Read(rb[:])
	c.total.Add(c.total, big.NewInt(2))
	c.lru.PushBack(3)
	var b [2]byte
	_, _ = c.r.Read(b[:])
	c.hdr.Set("k", "2")
	c.vals.Set("k", "2")
	heap.Push(&c.pq, 2)
	c.rg.Link(ring.New(1))
	binary.BigEndian.PutUint64(c.raw, 2)
	c.enc.SetIndent("", "  ")
	_, _ = c.gw.Write(b[:])
	_, _ = c.mh.WriteString("b")
	_, _ = c.h3.Write(b[:])
	_, _ = c.xof.Write(b[:])
}

func (c *Cache) WriteLocked3() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m["d"] = 4
	c.items = slices.Clip(c.items)
	c.buf.WriteString("ok3")
	c.sb.WriteString("ok3")
	_, _ = c.bw.WriteString("ok3")
	var rb [4]byte
	_, _ = c.rng.Read(rb[:])
	c.total.Add(c.total, big.NewInt(3))
	c.lru.PushBack(4)
	var b [2]byte
	_, _ = c.r.Read(b[:])
	c.hdr.Set("k", "3")
	c.vals.Set("k", "3")
	heap.Push(&c.pq, 3)
	c.rg.Link(ring.New(1))
	binary.BigEndian.PutUint64(c.raw, 3)
	c.enc.SetIndent("", "   ")
	_, _ = c.gw.Write(b[:])
	_, _ = c.mh.WriteString("c")
	_, _ = c.h3.Write(b[:])
	_, _ = c.xof.Write(b[:])
}

// Trap 1: pointee mutation must not trigger unlocked-field-access on nil check.
func (c *Cache) SnapshotTotalSafe() (string, bool) {
	c.mu.Lock()
	v := c.total.String()
	c.mu.Unlock()
	return v, c.total != nil
}

// Trap 3: slices.Insert can allocate without mutating when clipped.
func (c *Cache) ClippedInsertSafe(x int) []int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return slices.Insert(c.items, len(c.items), x)
}

// Trap: sorting a slice swapped out under the lock.
func (c *Cache) SwapAndSortSafe() []int {
	c.mu.Lock()
	local := c.items
	c.items = nil
	c.mu.Unlock()
	slices.Sort(local)
	return local
}

// --- Positives: write-under-rlock ---

func (c *Cache) BadMapsCopy(src map[string]int) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	maps.Copy(c.m, src) // want ` + "`" + `field Cache\.m is written while holding only a read lock on Cache\.mu` + "`" + `
}

func (c *Cache) BadMapsDeleteFunc() {
	c.mu.RLock()
	defer c.mu.RUnlock()
	maps.DeleteFunc(c.m, func(_ string, v int) bool { return v == 0 }) // want ` + "`" + `field Cache\.m is written while holding only a read lock on Cache\.mu` + "`" + `
}

func (c *Cache) BadSlicesSort() {
	c.mu.RLock()
	defer c.mu.RUnlock()
	slices.Sort(c.items) // want ` + "`" + `field Cache\.items is written while holding only a read lock on Cache\.mu` + "`" + `
}

func (c *Cache) BadSlicesDelete() {
	c.mu.RLock()
	defer c.mu.RUnlock()
	_ = slices.Delete(c.items, 0, 1) // want ` + "`" + `field Cache\.items is written while holding only a read lock on Cache\.mu` + "`" + `
}

func (c *Cache) BadSortIntsNamedSlice() {
	c.mu.RLock()
	defer c.mu.RUnlock()
	sort.Ints(c.items) // want ` + "`" + `field Cache\.items is written while holding only a read lock on Cache\.mu` + "`" + `
}

func (c *Cache) BadSortSlice() {
	c.mu.RLock()
	defer c.mu.RUnlock()
	sort.Slice(c.items, func(i, j int) bool { return c.items[i] < c.items[j] }) // want ` + "`" + `field Cache\.items is written while holding only a read lock on Cache\.mu` + "`" + `
}

func (c *Cache) BadBufferWrite() {
	c.mu.RLock()
	defer c.mu.RUnlock()
	c.buf.WriteString("bad") // want ` + "`" + `field Cache\.buf is written while holding only a read lock on Cache\.mu` + "`" + `
}

func (c *Cache) BadBuilderWrite() {
	c.mu.RLock()
	defer c.mu.RUnlock()
	c.sb.WriteString("bad") // want ` + "`" + `field Cache\.sb is written while holding only a read lock on Cache\.mu` + "`" + `
}

func (c *Cache) BadBufioWrite() {
	c.mu.RLock()
	defer c.mu.RUnlock()
	_, _ = c.bw.WriteString("bad") // want ` + "`" + `field Cache\.bw is written while holding only a read lock on Cache\.mu` + "`" + `
}

func (c *Cache) BadRandReadUnderRLock() {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var rb [4]byte
	_, _ = c.rng.Read(rb[:]) // want ` + "`" + `field Cache\.rng is written while holding only a read lock on Cache\.mu` + "`" + `
}

func (c *Cache) BadBigIntAddUnderRLock() {
	c.mu.RLock()
	defer c.mu.RUnlock()
	c.total.Add(c.total, big.NewInt(1)) // want ` + "`" + `field Cache\.total is written while holding only a read lock on Cache\.mu` + "`" + `
}

func (c *Cache) BadBigIntFillBytesUnderRLock(x *big.Int) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	x.FillBytes(c.raw) // want ` + "`" + `field Cache\.raw is written while holding only a read lock on Cache\.mu` + "`" + `
}

func (c *Cache) BadLRUMoveToFrontUnderRLock() {
	c.mu.RLock()
	defer c.mu.RUnlock()
	c.lru.MoveToFront(c.elem) // want ` + "`" + `field Cache\.lru is written while holding only a read lock on Cache\.mu` + "`" + `
}

func (c *Cache) BadHTTPHeaderSetUnderRLock() {
	c.mu.RLock()
	defer c.mu.RUnlock()
	c.hdr.Set("x", "y") // want ` + "`" + `field Cache\.hdr is written while holding only a read lock on Cache\.mu` + "`" + `
}

func (c *Cache) BadURLValuesSetUnderRLock() {
	c.mu.RLock()
	defer c.mu.RUnlock()
	c.vals.Set("x", "y") // want ` + "`" + `field Cache\.vals is written while holding only a read lock on Cache\.mu` + "`" + `
}

func (c *Cache) BadHeapPushUnderRLock() {
	c.mu.RLock()
	defer c.mu.RUnlock()
	heap.Push(&c.pq, 9) // want ` + "`" + `field Cache\.pq is written while holding only a read lock on Cache\.mu` + "`" + `
}

func (c *Cache) BadRingLinkUnderRLock() {
	c.mu.RLock()
	defer c.mu.RUnlock()
	c.rg.Link(ring.New(1)) // want ` + "`" + `field Cache\.rg is written while holding only a read lock on Cache\.mu` + "`" + `
}

func (c *Cache) BadBinaryPutUnderRLock() {
	c.mu.RLock()
	defer c.mu.RUnlock()
	binary.BigEndian.PutUint64(c.raw, 9) // want ` + "`" + `field Cache\.raw is written while holding only a read lock on Cache\.mu` + "`" + `
}

func (c *Cache) BadHexEncodeUnderRLock(src []byte) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	hex.Encode(c.raw, src) // want ` + "`" + `field Cache\.raw is written while holding only a read lock on Cache\.mu` + "`" + `
}

func (c *Cache) SafeJSONEncodeUnderRLock() {
	c.mu.RLock()
	defer c.mu.RUnlock()
	_ = c.enc.Encode(1)
}

func (c *Cache) BadJSONSetIndentUnderRLock() {
	c.mu.RLock()
	defer c.mu.RUnlock()
	c.enc.SetIndent("", "\t") // want ` + "`" + `field Cache\.enc is written while holding only a read lock on Cache\.mu` + "`" + `
}

func (c *Cache) BadGzipWriteUnderRLock() {
	c.mu.RLock()
	defer c.mu.RUnlock()
	_, _ = c.gw.Write([]byte("x")) // want ` + "`" + `field Cache\.gw is written while holding only a read lock on Cache\.mu` + "`" + `
}

func (c *Cache) BadMaphashWriteUnderRLock() {
	c.mu.RLock()
	defer c.mu.RUnlock()
	_, _ = c.mh.WriteString("x") // want ` + "`" + `field Cache\.mh is written while holding only a read lock on Cache\.mu` + "`" + `
}

func (c *Cache) BadSHA3WriteUnderRLock() {
	c.mu.RLock()
	defer c.mu.RUnlock()
	_, _ = c.h3.Write([]byte("x")) // want ` + "`" + `field Cache\.h3 is written while holding only a read lock on Cache\.mu` + "`" + `
}

func (c *Cache) BadSHAKEReadUnderRLock(dst []byte) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	_, _ = c.xof.Read(dst) // want ` + "`" + `field Cache\.xof is written while holding only a read lock on Cache\.mu` + "`" + `
}

type names struct{ codes map[string]int }

func (n *names) Encode(name string, create bool) int { return n.encode("a"+name, create) }

func (n *names) encode(name string, create bool) int {
	code, ok := n.codes[name]
	if !ok && create {
		code = len(n.codes)
		n.codes[name] = code
	}
	return code
}

// Count writes in all calls, and encodes only in some.
func (n *names) Count(name string, create bool) {
	n.codes["count"] = 1
	n.encode(name, create)
}

type Manager struct {
	mu sync.RWMutex
	nm *names
}

func (m *Manager) Add(name string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.nm.Encode(name, true)
}

func (m *Manager) Find(name string) int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.nm.Encode(name, false)
}

func (m *Manager) BadFind(name string) int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.nm.Encode(name, true) // want ` + "`" + `field Manager\.nm is written while holding only a read lock on Manager\.mu` + "`" + `
}

func (m *Manager) BadFindMaybe(name string, create bool) int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.nm.Encode(name, create) // want ` + "`" + `field Manager\.nm is written while holding only a read lock on Manager\.mu` + "`" + `
}

func (m *Manager) BadCount(name string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	m.nm.Count(name, false) // want ` + "`" + `field Manager\.nm is written while holding only a read lock on Manager\.mu` + "`" + `
}
`,
	})
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{
		report.RuleWriteUnderRLock:     true,
		report.RuleUnlockedFieldAccess: true,
	}
	analyzertest.Run(t, dir, locks.NewAnalyzer(cfg), "p")
}

func TestUnlockedBeforeLock(t *testing.T) {
	runFiles(t, report.RuleUnlockedFieldAccess, map[string]string{
		"p/p.go": `package p

import "sync"

// --- Positives ---

type Manager struct {
	sync.Mutex
	policy int
}

func (m *Manager) SetPolicy(p int) {
	m.Lock()
	m.policy = p
	m.Unlock()
}

func (m *Manager) GetPolicy() int {
	m.Lock()
	defer m.Unlock()
	return m.policy
}

func (m *Manager) ShouldRestart() bool {
	if m.policy == 0 { // want ` + "`" + `field Manager\.policy is read without holding Manager\.Mutex, which the function acquires for the same field at line 30` + "`" + `
		return false
	}
	m.Lock()
	defer m.Unlock()
	return m.policy > 1
}

type Registry struct {
	m        sync.Mutex
	registry map[string]int
}

func (r *Registry) Register(k string, v int) {
	r.m.Lock()
	r.registry[k] = v
	r.m.Unlock()
}

func (r *Registry) Has(k string) bool {
	r.m.Lock()
	_, ok := r.registry[k]
	r.m.Unlock()
	return ok
}

func (r *Registry) List() []string {
	out := make([]string, 0, len(r.registry)) // want ` + "`" + `field Registry\.registry is read without holding Registry\.m, which the function acquires for the same field at line 54` + "`" + `
	r.m.Lock()
	for k := range r.registry {
		out = append(out, k)
	}
	r.m.Unlock()
	return out
}

// --- Negatives (safe patterns) ---

type Starter interface {
	Start()
}

type Sub struct{}

func (s *Sub) Start() { go func() {}() }

type Worker struct {
	mu  sync.Mutex
	n   int
	sub Sub
	s   Starter
}

// Enough locked accesses so Worker.mu is inferred as the guard of Worker.n.
func (w *Worker) Set(n int)   { w.mu.Lock(); w.n = n; w.mu.Unlock() }
func (w *Worker) Get1() int   { w.mu.Lock(); defer w.mu.Unlock(); return w.n }
func (w *Worker) Get2() int   { w.mu.Lock(); defer w.mu.Unlock(); return w.n }
func (w *Worker) Get3() int   { w.mu.Lock(); defer w.mu.Unlock(); return w.n }
func (w *Worker) Get4() int   { w.mu.Lock(); defer w.mu.Unlock(); return w.n }
func (w *Worker) Get5() int   { w.mu.Lock(); defer w.mu.Unlock(); return w.n }
func (w *Worker) Get6() int   { w.mu.Lock(); defer w.mu.Unlock(); return w.n }
func (w *Worker) Get7() int   { w.mu.Lock(); defer w.mu.Unlock(); return w.n }
func (w *Worker) Get8() int   { w.mu.Lock(); defer w.mu.Unlock(); return w.n }
func (w *Worker) Get9() int   { w.mu.Lock(); defer w.mu.Unlock(); return w.n }
func (w *Worker) Get10() int  { w.mu.Lock(); defer w.mu.Unlock(); return w.n }
func (w *Worker) Get11() int  { w.mu.Lock(); defer w.mu.Unlock(); return w.n }
func (w *Worker) Get12() int  { w.mu.Lock(); defer w.mu.Unlock(); return w.n }
func (w *Worker) Get13() int  { w.mu.Lock(); defer w.mu.Unlock(); return w.n }
func (w *Worker) Get14() int  { w.mu.Lock(); defer w.mu.Unlock(); return w.n }
func (w *Worker) Get15() int  { w.mu.Lock(); defer w.mu.Unlock(); return w.n }
func (w *Worker) Get16() int  { w.mu.Lock(); defer w.mu.Unlock(); return w.n }
func (w *Worker) Get17() int  { w.mu.Lock(); defer w.mu.Unlock(); return w.n }
func (w *Worker) Get18() int  { w.mu.Lock(); defer w.mu.Unlock(); return w.n }
func (w *Worker) Get19() int  { w.mu.Lock(); defer w.mu.Unlock(); return w.n }
func (w *Worker) Get20() int  { w.mu.Lock(); defer w.mu.Unlock(); return w.n }

func (w *Worker) run()          { w.mu.Lock(); w.n++; w.mu.Unlock() }
func (w *Worker) startWorkers() { go w.run() }

func startAll() { go func() {}() }

func (w *Worker) SafeSetupWriteBeforeLock() int {
	w.n = 1
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.n
}

func (w *Worker) SafeInitBeforeGo() int {
	_ = w.n
	go w.run()
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.n
}

func (w *Worker) SafeSetupWriteWithGoAfterLock() int {
	w.n = 1
	w.mu.Lock()
	v := w.n
	w.mu.Unlock()
	go w.run()
	return v
}

func (w *Worker) SafeInitBeforeHelper() int {
	_ = w.n
	w.startWorkers()
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.n
}

func (w *Worker) SafeInitBeforeFieldMethod() int {
	_ = w.n
	w.sub.Start()
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.n
}

func (w *Worker) SafeInitBeforeInterfaceStart() int {
	_ = w.n
	w.s.Start()
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.n
}

func (w *Worker) SafeInitBeforeGlobalStart() int {
	_ = w.n
	startAll()
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.n
}

func (w *Worker) SafeClosureStart(x int) int {
	f := func(y int) int {
		_ = y
		_ = w.n
		w.startWorkers()
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.n
	}
	return f(x)
}
`,
	}, "p")
}

func TestOutlierSelfFieldLockAndInit(t *testing.T) {
	dir := analyzertest.WriteFiles(t, map[string]string{
		"p/p.go": `package p

import "sync"

type Node struct {
	mu    sync.Mutex
	isDir bool
	data  []byte
}

type File struct {
	n *Node
}

// f.n.mu is reached through f.n, so it cannot be inferred as the guard of File.n.
func (f *File) Read() int {
	if f.n.isDir {
		return 0
	}
	f.n.mu.Lock()
	defer f.n.mu.Unlock()
	return len(f.n.data)
}

func (f *File) Write(b []byte) {
	f.n.mu.Lock()
	defer f.n.mu.Unlock()
	f.n.data = append(f.n.data, b...)
	f.n.data = append(f.n.data, b...)
	f.n.data = append(f.n.data, b...)
}

func (f *File) Size() int {
	f.n.mu.Lock()
	defer f.n.mu.Unlock()
	return len(f.n.data) + cap(f.n.data) + len(f.n.data)
}

func (f *File) Copy(dst []byte) int {
	f.n.mu.Lock()
	defer f.n.mu.Unlock()
	n := copy(dst, f.n.data)
	return n + len(f.n.data) + cap(f.n.data)
}

func (f *File) Reset() {
	f.n = nil
}

// Sibling lock GuardedFile.mu still guards GuardedFile.n.
type GuardedFile struct {
	mu sync.Mutex
	n  *Node
}

func (g *GuardedFile) Set(n *Node) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.n = n
}

func (g *GuardedFile) Get() *Node {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.n
}

func (g *GuardedFile) Has() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.n != nil
}

func (g *GuardedFile) BadGet() *Node {
	return g.n // want "GuardedFile.n is read without holding GuardedFile.mu"
}

// Init before goroutine launch is suppressed for unlocked-access-outlier,
// while Init after goroutine launch or after unlock is still reported.
type Service struct {
	mu sync.Mutex
	v  int
}

func (s *Service) Init(v int) {
	s.v = v
	_ = s.v
	go s.loop()
}

// Accessing an unrelated parameter in Setup must still be reported.
type Manager struct{}

func (m *Manager) Setup(s *Service) int {
	return s.v // want "Service.v is read without holding Service.mu"
}

// Unlocking the inferred guard in Init without a protected access must still be reported.
type ServiceUnlockInit struct {
	mu sync.Mutex
	v  int
}

func (s *ServiceUnlockInit) Init(v int) {
	s.mu.Lock()
	s.mu.Unlock()
	s.v = v // want "ServiceUnlockInit.v is written without holding ServiceUnlockInit.mu"
}

func (s *ServiceUnlockInit) Get() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.v
}

func (s *ServiceUnlockInit) Inc() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.v++
}

func (s *ServiceUnlockInit) Set(v int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.v = v
}

// Async closure inside Setup must still be reported.
type ServiceClosureGo struct {
	mu sync.Mutex
	v  int
}

func (s *ServiceClosureGo) Setup(v int) {
	go func() {
		s.v = v // want "ServiceClosureGo.v is written without holding ServiceClosureGo.mu"
	}()
}

func (s *ServiceClosureGo) Get() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.v
}

func (s *ServiceClosureGo) Inc() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.v++
}

func (s *ServiceClosureGo) Set(v int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.v = v
}

// Initialize invoked directly via go statement must still be reported.
type ServiceSpawnedInit struct {
	mu sync.Mutex
	v  int
}

func StartSpawnedInit(s *ServiceSpawnedInit) {
	go s.Initialize(42)
}

func (s *ServiceSpawnedInit) Initialize(v int) {
	s.v = v // want "ServiceSpawnedInit.v is written without holding ServiceSpawnedInit.mu"
}

func (s *ServiceSpawnedInit) Get() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.v
}

func (s *ServiceSpawnedInit) Inc() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.v++
}

func (s *ServiceSpawnedInit) Set(v int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.v = v
}

type ServiceAfterGo struct {
	mu sync.Mutex
	v  int
}

func (s *ServiceAfterGo) Init(v int) {
	go s.loop()
	s.v = v // want "ServiceAfterGo.v is written without holding ServiceAfterGo.mu"
}

func (s *ServiceAfterGo) loop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.v++
}

func (s *ServiceAfterGo) Get() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.v
}

func (s *ServiceAfterGo) Inc() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.v++
}

func (s *Service) loop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.v++
}

func (s *Service) Get() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.v
}

func (s *Service) Inc() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.v++
}

func (s *Service) Add(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.v += n
}

func (s *Service) Set(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.v = n
}

func (s *Service) Double() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.v *= 2
}

func (s *Service) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.v = 0
}

func (s *Service) Dec() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.v--
}

func (s *Service) Peek() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.v
}

func (s *Service) Copy() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.v
}

func (s *Service) Neg() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.v = -s.v
}
`,
	})
	cfg := locks.DefaultConfig()
	cfg.DominanceRatio = 0.5
	cfg.Rules = map[string]bool{
		report.RuleUnlockedFieldAccess: true,
		report.RuleUnlockedOutlier:     true,
	}
	analyzertest.Run(t, dir, locks.NewAnalyzer(cfg), "p")
}

func TestOutlierPointerMutexAlloc(t *testing.T) {
	dir := analyzertest.WriteFiles(t, map[string]string{
		"p/p.go": `package p

import "sync"

type PtrMutexSvc struct {
	mu      *sync.Mutex
	configs map[int]int
}

func publishPtrMutex(s *PtrMutexSvc) {
	go s.loop()
}

func pubAny(x any) {
	publishPtrMutex(x.(*PtrMutexSvc))
}

var sharedPtrMutex PtrMutexSvc

// Safe: writes field immediately before allocating pointer mutex in same block.
func (s *PtrMutexSvc) ProvisionBefore() {
	s.configs = make(map[int]int)
	s.mu = new(sync.Mutex)
}

// Safe: allocates pointer mutex with &sync.Mutex{} then initializes field using builtin len.
func (s *PtrMutexSvc) ProvisionAfter(m map[int]int) {
	s.mu = &sync.Mutex{}
	s.configs = make(map[int]int, len(m))
	defer publishPtrMutex(s)
}

// Unsafe: conditional mutex allocation in another block must not suppress earlier access.
func (s *PtrMutexSvc) BadLazyAlloc(cond bool) {
	s.configs = nil // want "PtrMutexSvc.configs is written without holding PtrMutexSvc.mu"
	if cond {
		s.mu = new(sync.Mutex)
	}
}

// Unsafe: goroutine launched between mutex allocation and field write.
func (s *PtrMutexSvc) BadAfterGo() {
	s.mu = new(sync.Mutex)
	go s.loop()
	s.configs = nil // want "PtrMutexSvc.configs is written without holding PtrMutexSvc.mu"
}

// Unsafe: call between mutex allocation and field write may publish s.
func (s *PtrMutexSvc) BadAfterPublish() {
	s.mu = new(sync.Mutex)
	publishPtrMutex(s)
	s.configs = nil // want "PtrMutexSvc.configs is written without holding PtrMutexSvc.mu"
}

// Unsafe: call passing s before field write may publish s.
func (s *PtrMutexSvc) BadBeforePublish() {
	publishPtrMutex(s)
	s.configs = nil // want "PtrMutexSvc.configs is written without holding PtrMutexSvc.mu"
	s.mu = new(sync.Mutex)
}

// Unsafe: publication before mutex allocation with access after allocation.
func (s *PtrMutexSvc) BadPublishBeforeAllocAfterAccess() {
	publishPtrMutex(s)
	s.mu = new(sync.Mutex)
	s.configs = nil // want "PtrMutexSvc.configs is written without holding PtrMutexSvc.mu"
}

// Unsafe: loop publishes on iteration 0 before iteration 1 writes s.configs.
func (s *PtrMutexSvc) BadLoopPublish() {
	for i := 0; i < 2; i++ {
		s.mu = new(sync.Mutex)
		s.configs = nil // want "PtrMutexSvc.configs is written without holding PtrMutexSvc.mu"
		publishPtrMutex(s)
	}
}

// Unsafe: interface boxing publication before access.
func (s *PtrMutexSvc) BadInterfaceBoxPublish() {
	pubAny(s)
	s.configs = nil // want "PtrMutexSvc.configs is written without holding PtrMutexSvc.mu"
	s.mu = new(sync.Mutex)
}

// Unsafe: channel send before access.
func (s *PtrMutexSvc) BadChanSendBefore(out chan *PtrMutexSvc) {
	out <- s
	s.configs = nil // want "PtrMutexSvc.configs is written without holding PtrMutexSvc.mu"
	s.mu = new(sync.Mutex)
}

// Unsafe: channel send between allocation and access.
func (s *PtrMutexSvc) BadChanSendBetween(out chan *PtrMutexSvc) {
	s.mu = new(sync.Mutex)
	out <- s
	s.configs = nil // want "PtrMutexSvc.configs is written without holding PtrMutexSvc.mu"
}

// Unsafe: global struct unrelated to receiver.
func (s *PtrMutexSvc) BadGlobalStruct() {
	sharedPtrMutex.configs = nil // want "PtrMutexSvc.configs is written without holding PtrMutexSvc.mu"
	sharedPtrMutex.mu = new(sync.Mutex)
}

// Unsafe: prior guard release before re-allocating mutex.
func (s *PtrMutexSvc) BadPriorRelease() {
	s.mu.Lock()
	s.mu.Unlock()
	s.mu = new(sync.Mutex)
	s.configs = nil // want "PtrMutexSvc.configs is written without holding PtrMutexSvc.mu"
}

func (s *PtrMutexSvc) loop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.configs[0] = 1
}

func (s *PtrMutexSvc) Get(k int) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.configs[k]
}

func (s *PtrMutexSvc) Set(k, v int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.configs[k] = v
}

func (s *PtrMutexSvc) Del(k int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.configs, k)
}

func (s *PtrMutexSvc) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.configs)
}

func (s *PtrMutexSvc) Has(k int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.configs[k]
	return ok
}

func (s *PtrMutexSvc) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.configs = nil
}

func (s *PtrMutexSvc) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.configs = make(map[int]int)
}

func (s *PtrMutexSvc) Copy() map[int]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.configs
}

func (s *PtrMutexSvc) Empty() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.configs) == 0
}

func (s *PtrMutexSvc) Clone() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.configs) + 1
}

func (s *PtrMutexSvc) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.configs) + 2
}

func (s *PtrMutexSvc) Swap(m map[int]int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.configs = m
}

func (s *PtrMutexSvc) Keys() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for range s.configs {
		n++
	}
	return n
}

func (s *PtrMutexSvc) Values() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, v := range s.configs {
		n += v
	}
	return n
}

func (s *PtrMutexSvc) First() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.configs[1]
}

func (s *PtrMutexSvc) Second() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.configs[2]
}

func (s *PtrMutexSvc) Third() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.configs[3]
}

func (s *PtrMutexSvc) Fourth() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.configs[4]
}

func (s *PtrMutexSvc) Fifth() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.configs[5] + s.configs[6] + s.configs[7] + s.configs[8] + s.configs[9] + s.configs[10] + s.configs[11]
}
`,
	})
	cfg := locks.DefaultConfig()
	cfg.DominanceRatio = 0.5
	cfg.Rules = map[string]bool{
		report.RuleUnlockedFieldAccess: true,
		report.RuleUnlockedOutlier:     true,
	}
	analyzertest.Run(t, dir, locks.NewAnalyzer(cfg), "p")
}

func TestOutlierAfterWaitGroupWait(t *testing.T) {
	dir := analyzertest.WriteFiles(t, map[string]string{
		"p/p.go": `package p

import "sync"

type StreamCtx struct {
	wg  sync.WaitGroup
	mu  sync.Mutex
	err error
}

func (c *StreamCtx) worker() {
	defer c.wg.Done()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err == nil {
		c.err = nil
	}
}

func (c *StreamCtx) SetErr(e error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.err = e
}

func (c *StreamCtx) GetErr() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

func (c *StreamCtx) HasErr() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err != nil
}

func (c *StreamCtx) ClearErr() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.err = nil
}

// Safe: reading after dominating WaitGroup.Wait on the same struct.
func SafeReadAfterWait(c *StreamCtx) error {
	c.wg.Add(1)
	go c.worker()
	c.wg.Wait()
	return c.err
}

// Safe: writing after dominating WaitGroup.Wait on the same struct.
func SafeWriteAfterWait(c *StreamCtx) {
	c.wg.Add(1)
	go c.worker()
	c.wg.Wait()
	c.err = nil
}

// Safe: unrelated WaitGroup.Add between Wait and read does not invalidate c.wg.Wait().
func SafeUnrelatedWGAddAfterWait(c *StreamCtx, otherWG *sync.WaitGroup) error {
	c.wg.Add(1)
	go c.worker()
	c.wg.Wait()
	otherWG.Add(1)
	return c.err
}

// Safe: WaitGroup.Go coordinates the worker before Wait.
func SafeWaitGroupGoAfterWait(c *StreamCtx) error {
	c.wg.Go(func() {
		c.SetErr(nil)
	})
	c.wg.Wait()
	return c.err
}

// Unsafe: helper call restarts workers between Wait and read.
func restartStream(c *StreamCtx) {
	c.wg.Add(1)
	go c.worker()
}

func BadHelperRestartAfterWait(c *StreamCtx) error {
	c.wg.Add(1)
	go c.worker()
	c.wg.Wait()
	restartStream(c)
	return c.err // want "StreamCtx.err is read without holding StreamCtx.mu"
}

// Unsafe: goroutine spawned without participating in c.wg.
func BadUnrelatedGoBeforeWait(c *StreamCtx) error {
	c.wg.Add(1)
	go c.worker()
	go c.SetErr(nil)
	c.wg.Wait()
	return c.err // want "StreamCtx.err is read without holding StreamCtx.mu"
}

// Unsafe: receiver field reassigned between Wait and read.
type StreamHolder struct {
	c *StreamCtx
}

func BadReassignedReceiverAfterWait(h *StreamHolder, other *StreamCtx) error {
	h.c.wg.Add(1)
	go h.c.worker()
	h.c.wg.Wait()
	h.c = other
	return h.c.err // want "StreamCtx.err is read without holding StreamCtx.mu"
}

// Unsafe: concurrent waiter calling Wait without coordinating Add/Go.
func BadConcurrentWaiterOnly(c *StreamCtx) error {
	c.wg.Wait()
	return c.err // want "StreamCtx.err is read without holding StreamCtx.mu"
}

// Unsafe: reading before WaitGroup.Wait.
func BadReadBeforeWait(c *StreamCtx) error {
	c.wg.Add(1)
	go c.worker()
	e := c.err // want "StreamCtx.err is read without holding StreamCtx.mu"
	c.wg.Wait()
	return e
}

// Unsafe: launching a goroutine after WaitGroup.Wait.
func BadGoAfterWait(c *StreamCtx) error {
	c.wg.Add(1)
	go c.worker()
	c.wg.Wait()
	go c.worker()
	return c.err // want "StreamCtx.err is read without holding StreamCtx.mu"
}

// Unsafe: calling WaitGroup.Add after WaitGroup.Wait.
func BadAddAfterWait(c *StreamCtx) error {
	c.wg.Add(1)
	go c.worker()
	c.wg.Wait()
	c.wg.Add(1)
	return c.err // want "StreamCtx.err is read without holding StreamCtx.mu"
}

// Unsafe: waiting on a different struct's WaitGroup.
func BadUnrelatedWait(c, other *StreamCtx) error {
	other.wg.Add(1)
	go other.worker()
	other.wg.Wait()
	return c.err // want "StreamCtx.err is read without holding StreamCtx.mu"
}

// Unsafe: releasing the guard lock after WaitGroup.Wait.
func BadReleaseAfterWait(c *StreamCtx) error {
	c.wg.Add(1)
	go c.worker()
	c.wg.Wait()
	c.mu.Lock()
	c.mu.Unlock()
	return c.err // want "StreamCtx.err is read without holding StreamCtx.mu"
}

// Unsafe: conditional WaitGroup.Wait does not dominate the read.
func BadConditionalWait(c *StreamCtx, wait bool) error {
	c.wg.Add(1)
	go c.worker()
	if wait {
		c.wg.Wait()
	}
	return c.err // want "StreamCtx.err is read without holding StreamCtx.mu"
}
`,
	})
	cfg := locks.DefaultConfig()
	cfg.DominanceRatio = 0.25
	cfg.Rules = map[string]bool{
		report.RuleUnlockedFieldAccess: true,
		report.RuleUnlockedOutlier:     true,
	}
	analyzertest.Run(t, dir, locks.NewAnalyzer(cfg), "p")
}

func TestOutlierCalleeRelease(t *testing.T) {
	dir := analyzertest.WriteFiles(t, map[string]string{
		"p/p.go": `package p

import "sync"

type Sub struct {
	mu        sync.Mutex
	wg        sync.WaitGroup
	listeners []chan int
	status    int
}

func (s *Sub) setStatus(st int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status = st
}

func (s *Sub) registerListener(ch chan int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.listeners = append(s.listeners, ch)
}

func (s *Sub) registerDirect(ch chan int) {
	s.mu.Lock()
	s.listeners = append(s.listeners, ch)
	s.mu.Unlock()
}

func (s *Sub) unlockThenRelock() {
	s.mu.Unlock()
	s.mu.Lock()
}

func (s *Sub) unlockOnly() {
	s.mu.Unlock()
}

func (s *Sub) maybeLock(cond bool, ch chan int) {
	if cond {
		s.mu.Lock()
		s.listeners = append(s.listeners, ch)
		s.mu.Unlock()
	}
}

func (s *Sub) stopAndWait() {
	s.mu.Lock()
	s.listeners = nil
	s.mu.Unlock()
	s.wg.Wait()
}

func (s *Sub) worker() {
	defer s.wg.Done()
	s.setStatus(1)
}

// Unsafe: reads status without lock right after helper acquires and releases s.mu.
func (s *Sub) BadStatusChanged(ch chan int) bool {
	s.registerListener(ch)
	return s.status == 1 // want "Sub.status is read after registerListener released Sub.mu"
}

// Unsafe: reads status after helper with direct Lock/Unlock.
func (s *Sub) BadDirectUnlockHelper(ch chan int) bool {
	s.registerDirect(ch)
	return s.status == 1 // want "Sub.status is read after registerDirect released Sub.mu"
}

// Unsafe: WaitGroup.Wait followed by helper lock/unlock before read must still report.
func (s *Sub) BadHelperAfterWGWait(ch chan int) int {
	s.wg.Add(1)
	go s.worker()
	s.wg.Wait()
	s.registerListener(ch)
	return s.status // want "Sub.status is read after registerListener released Sub.mu"
}

// Safe: helper returns with lock re-acquired.
func (s *Sub) SafeUnlockThenRelockHelper() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unlockThenRelock()
	return s.status
}

// Safe: unlock-only helper does not prove caller lacked the lock.
func (s *Sub) SafeUnlockOnlyHelper() int {
	s.unlockOnly()
	return s.status
}

// Safe: helper only conditionally locks/unlocks.
func (s *Sub) SafeConditionalLockInHelper(cond bool, ch chan int) int {
	s.maybeLock(cond, ch)
	return s.status
}

// Safe: channel wait between helper call and read synchronizes the read.
func (s *Sub) SafeWaitBetweenHelperAndRead(ch chan int, done <-chan struct{}) int {
	s.registerListener(ch)
	<-done
	return s.status
}

// Safe: helper waits for workers before returning, so reading status after is synchronized.
func (s *Sub) SafeAfterStopAndWait() int {
	s.stopAndWait()
	return s.status
}

// Safe: helper was called on a different Sub instance.
func (s *Sub) SafeOtherSubHelper(other *Sub, ch chan int) int {
	other.registerListener(ch)
	return s.status
}

// Safe: conditional helper call does not dominate the read.
func (s *Sub) SafeConditionalHelper(cond bool, ch chan int) int {
	if cond {
		s.registerListener(ch)
	}
	return s.status
}

func (s *Sub) current() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status
}

// Unsafe: one call of the helper is no wait.
func (s *Sub) BadAfterOneCall() int {
	if s.current() != 2 {
		return 0
	}
	return s.status // want "Sub.status is read after current released Sub.mu"
}

// Safe: the loop polls the object until the other goroutines are done.
func (s *Sub) SafeAfterPolling() int {
	for s.current() != 2 {
	}
	return s.status
}
`,
	})
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{
		report.RuleUnlockedFieldAccess: true,
		report.RuleUnlockedOutlier:     true,
	}
	analyzertest.Run(t, dir, locks.NewAnalyzer(cfg), "p")
}

func TestMutatingMethodSummary(t *testing.T) {
	dir := analyzertest.WriteFiles(t, map[string]string{
		"local/dep/dep.go": `package dep

import (
	"container/heap"
	"sync"
	"sync/atomic"
)

type data[T any] struct {
	items []T
}

func (d *data[T]) Len() int           { return len(d.items) }
func (d *data[T]) Less(i, j int) bool { return i < j }
func (d *data[T]) Swap(i, j int)      { d.items[i], d.items[j] = d.items[j], d.items[i] }
func (d *data[T]) Push(x any)         { d.items = append(d.items, x.(T)) }
func (d *data[T]) Pop() any {
	n := len(d.items)
	v := d.items[n-1]
	d.items = d.items[:n-1]
	return v
}

type Heap[T any] struct {
	data     *data[T]
	NotifyCh chan struct{}
	Flag     atomic.Bool
	Count    int
}

func NewHeap[T any]() *Heap[T] {
	return &Heap[T]{data: &data[T]{}, NotifyCh: make(chan struct{}, 1)}
}

func (h *Heap[T]) Add(v T) {
	heap.Push(h.data, v)
}

func (h *Heap[T]) Pop() T {
	return heap.Pop(h.data).(T)
}

func (h *Heap[T]) Len() int {
	return len(h.data.items)
}

type SafeBox struct {
	mu sync.Mutex
	v  int
}

func (b *SafeBox) Set(v int) {
	b.mu.Lock()
	b.v = v
	b.mu.Unlock()
}

func (b *SafeBox) Get() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.v
}

// Deferred mutation while lock is still held (LIFO: defer b.inc runs before defer b.mu.Unlock).
func (b *SafeBox) SafeDeferUnderLock() {
	b.mu.Lock()
	defer b.mu.Unlock()
	defer b.inc()
}

// Deferred mutation after lock is released: executes unlocked!
func (b *SafeBox) BadDeferAfterUnlock() {
	b.mu.Lock()
	defer b.inc()
	b.mu.Unlock()
}

func (b *SafeBox) inc() {
	b.v++
}

// Closure mutation without holding a lock.
func (b *SafeBox) BadDeferClosure() {
	defer func() { b.v++ }()
}

// Closure mutation that acquires its own lock.
func (b *SafeBox) SafeDeferLockedClosure() {
	defer func() {
		b.mu.Lock()
		b.v++
		b.mu.Unlock()
	}()
}

// Channel-semaphore-protected mutation.
type ChanBox struct {
	sem chan struct{}
	v   int
}

func NewChanBox() *ChanBox {
	return &ChanBox{sem: make(chan struct{}, 1)}
}

func (b *ChanBox) Inc() {
	b.sem <- struct{}{}
	b.v++
	<-b.sem
}

// Value receiver mutating a shared map field.
type ValBox struct {
	m map[int]int
}

func NewValBox() ValBox {
	return ValBox{m: make(map[int]int)}
}

func (b ValBox) Inc() {
	b.m[0]++
}

// Heap interface whose Swap is a no-op while Push/Pop mutate.
type noSwapHeap struct {
	items []int
}

func (h *noSwapHeap) Len() int           { return len(h.items) }
func (h *noSwapHeap) Less(i, j int) bool { return false }
func (h *noSwapHeap) Swap(i, j int)      {}
func (h *noSwapHeap) Push(x any)         { h.items = append(h.items, x.(int)) }
func (h *noSwapHeap) Pop() any           { v := h.items[len(h.items)-1]; h.items = h.items[:len(h.items)-1]; return v }

type FixOnlyHeap struct {
	d *noSwapHeap
}

func NewFixOnlyHeap() *FixOnlyHeap {
	return &FixOnlyHeap{d: &noSwapHeap{}}
}

func (h *FixOnlyHeap) FixOnly() {
	heap.Fix(h.d, 0)
}

// Handle is thread-safe during normal use (Metrics) and only mutates
// its state in Close() (modeled after pebble's DB.fileCache).
type Handle struct {
	closed bool
}

func (h *Handle) Close()       { h.closed = true }
func (h *Handle) Metrics() int { return 1 }

// MutChanHeap reassigns its NotifyCh channel field on Add (cross-package).
type MutChanHeap struct {
	NotifyCh chan struct{}
	FlagPtr  *atomic.Bool
}

func NewMutChanHeap() *MutChanHeap {
	return &MutChanHeap{NotifyCh: make(chan struct{}, 1), FlagPtr: &atomic.Bool{}}
}

func (h *MutChanHeap) Add() {
	h.NotifyCh = make(chan struct{}, 1)
	h.FlagPtr = &atomic.Bool{}
}
`,
		"p/p.go": `package p

import (
	"local/dep"
	"sync"
)

type localBox struct {
	v int
}

func (b *localBox) Inc()     { b.v++ }
func (b *localBox) Val() int { return b.v }

type Queue struct {
	mu       sync.RWMutex
	queue    *dep.Heap[int]
	safe     *dep.SafeBox
	chanBox  *dep.ChanBox
	valBox   dep.ValBox
	fixHeap  *dep.FixOnlyHeap
	localVal localBox
}

func NewQueue() *Queue {
	return &Queue{
		queue:   dep.NewHeap[int](),
		safe:    &dep.SafeBox{},
		chanBox: dep.NewChanBox(),
		valBox:  dep.NewValBox(),
		fixHeap: dep.NewFixOnlyHeap(),
	}
}

func (q *Queue) Add(v int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.queue.Add(v)
	q.valBox.Inc()
	q.localVal.Inc()
}

func (q *Queue) Pop() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.valBox.Inc()
	q.localVal.Inc()
	return q.queue.Pop()
}

func (q *Queue) AddAgain(v int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.queue.Add(v)
	q.valBox.Inc()
	q.localVal.Inc()
}

func (q *Queue) PeekLen() int {
	q.mu.RLock()
	defer q.mu.RUnlock()
	return q.queue.Len() + q.localVal.Val()
}

func (q *Queue) PeekLen2() int {
	q.mu.RLock()
	defer q.mu.RUnlock()
	return q.queue.Len()
}

func (q *Queue) PeekLen3() int {
	q.mu.RLock()
	defer q.mu.RUnlock()
	return q.queue.Len()
}

func (q *Queue) PeekLen4() int {
	q.mu.RLock()
	defer q.mu.RUnlock()
	return q.queue.Len()
}

func (q *Queue) PeekLen5() int {
	q.mu.RLock()
	defer q.mu.RUnlock()
	return q.queue.Len()
}

func (q *Queue) PeekLen6() int {
	q.mu.RLock()
	defer q.mu.RUnlock()
	return q.queue.Len()
}

// Safe: pointer nil check is safe when pointee is only mutated in place.
func (q *Queue) SafeNilCheck() bool {
	return q.queue != nil
}

// Bad: reading a non-sync data field on the pointee without Queue.mu.
func (q *Queue) BadDataFieldRead() int {
	return q.queue.Count // want "field Queue\\.queue is read without holding Queue\\.mu"
}

func (q *Queue) BadLen() int {
	return q.queue.Len() // want "field Queue\\.queue is read without holding Queue\\.mu"
}

type SyncFieldQueue struct {
	mu   sync.Mutex
	heap *dep.Heap[int]
}

func NewSyncFieldQueue() *SyncFieldQueue {
	return &SyncFieldQueue{heap: dep.NewHeap[int]()}
}

func (s *SyncFieldQueue) Op1() { s.mu.Lock(); defer s.mu.Unlock(); s.heap.Add(1) }
func (s *SyncFieldQueue) Op2() { s.mu.Lock(); defer s.mu.Unlock(); s.heap.Add(2) }
func (s *SyncFieldQueue) Op3() { s.mu.Lock(); defer s.mu.Unlock(); s.heap.Add(3) }
func (s *SyncFieldQueue) Op4() { s.mu.Lock(); defer s.mu.Unlock(); s.heap.Add(4) }
func (s *SyncFieldQueue) Op5() { s.mu.Lock(); defer s.mu.Unlock(); s.heap.Add(5) }
func (s *SyncFieldQueue) Op6() { s.mu.Lock(); defer s.mu.Unlock(); s.heap.Add(6) }
func (s *SyncFieldQueue) Op7() { s.mu.Lock(); defer s.mu.Unlock(); s.heap.Add(7) }

// Safe: reading a channel or atomic field on a non-reassigned pointee is safe.
func (s *SyncFieldQueue) SafeNotifySelect(stop <-chan struct{}) {
	select {
	case <-stop:
	case <-s.heap.NotifyCh:
	}
}

func (s *SyncFieldQueue) SafeFlagLoad() bool {
	return s.heap.Flag.Load()
}

func (q *Queue) BadLocalValUnlocked() int {
	return q.localVal.Val() // want "field Queue\\.localVal is read without holding Queue\\.mu"
}

func (q *Queue) BadAddUnderRLock(v int) {
	q.mu.RLock()
	defer q.mu.RUnlock()
	q.queue.Add(v) // want "field Queue\\.queue is written while holding only a read lock on Queue\\.mu"
}

func (q *Queue) BadLocalValUnderRLock() {
	q.mu.RLock()
	defer q.mu.RUnlock()
	q.localVal.Inc() // want "field Queue\\.localVal is written while holding only a read lock on Queue\\.mu"
}

func (q *Queue) BadValBoxUnderRLock() {
	q.mu.RLock()
	defer q.mu.RUnlock()
	q.valBox.Inc() // want "field Queue\\.valBox is written while holding only a read lock on Queue\\.mu"
}

func (q *Queue) WriteSafeLocked() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.safe.BadDeferAfterUnlock()
}

func (q *Queue) WriteSafeLocked2() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.safe.BadDeferAfterUnlock()
}

func (q *Queue) WriteSafeLocked3() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.safe.BadDeferAfterUnlock()
}

func (q *Queue) BadDeferAfterUnlockUnderRLock() {
	q.mu.RLock()
	defer q.mu.RUnlock()
	q.safe.BadDeferAfterUnlock() // want "field Queue\\.safe is written while holding only a read lock on Queue\\.mu"
}

func (q *Queue) BadDeferClosureUnderRLock() {
	q.mu.RLock()
	defer q.mu.RUnlock()
	q.safe.BadDeferClosure() // want "field Queue\\.safe is written while holding only a read lock on Queue\\.mu"
}

func (q *Queue) SafeBoxUnderRLock(v int) {
	q.mu.RLock()
	defer q.mu.RUnlock()
	q.safe.Set(v)
	q.safe.SafeDeferUnderLock()
	q.safe.SafeDeferLockedClosure()
	q.chanBox.Inc()
	q.fixHeap.FixOnly()
}

type DB struct {
	mu         sync.Mutex
	handle     *dep.Handle
	reassigned *dep.Handle
	mixed      *dep.Handle
}

func NewDB() *DB {
	return &DB{
		handle:     &dep.Handle{},
		reassigned: &dep.Handle{},
		mixed:      &dep.Handle{},
	}
}

func (d *DB) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.handle.Close()
	d.mixed.Close()
}

// Safe: d.handle is never reassigned under d.mu (only its pointee is closed);
// reading d.handle after d.mu.Unlock to call a thread-safe method is safe.
func (d *DB) SafeMetricsAfterUnlock() int {
	d.mu.Lock()
	d.mu.Unlock()
	return d.handle.Metrics()
}

func (d *DB) Replace(h *dep.Handle) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.reassigned = h
	d.mixed = h
}

// Bad: d.reassigned itself is reassigned under d.mu, so reading it after
// d.mu.Unlock is still reported.
func (d *DB) BadReassignedAfterUnlock() int {
	d.mu.Lock()
	d.mu.Unlock()
	return d.reassigned.Metrics() // want "field DB\\.reassigned is read after the function released DB\\.mu"
}

// Bad: d.mixed has both pointee writes (Close) and direct field writes (Replace)
// under d.mu, so reading it after d.mu.Unlock is still reported.
func (d *DB) BadMixedAfterUnlock() int {
	d.mu.Lock()
	d.mu.Unlock()
	return d.mixed.Metrics() // want "field DB\\.mixed is read after the function released DB\\.mu"
}

// NilMapAfterUnlock has a map that only gets new entries after the constructor.
type NilMapAfterUnlock struct {
	mu       sync.Mutex
	asked    map[string]bool
	replaced map[string]bool
}

func NewNilMapAfterUnlock() *NilMapAfterUnlock {
	return &NilMapAfterUnlock{asked: map[string]bool{}, replaced: map[string]bool{}}
}

// Safe: the nil check reads the field, and no write changes the field.
func (m *NilMapAfterUnlock) SafeNilCheck(key string) {
	m.mu.Lock()
	m.mu.Unlock()
	if m.asked != nil {
		m.mu.Lock()
		m.asked[key] = true
		m.mu.Unlock()
	}
}

// Bad: a read of the entries races with their changes.
func (m *NilMapAfterUnlock) BadLen() int {
	m.mu.Lock()
	m.mu.Unlock()
	return len(m.asked) // want "field NilMapAfterUnlock\\.asked is read after the function released NilMapAfterUnlock\\.mu"
}

func (m *NilMapAfterUnlock) Replace() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.replaced = map[string]bool{}
}

// Bad: Replace assigns the field.
func (m *NilMapAfterUnlock) BadReplacedNilCheck() bool {
	m.mu.Lock()
	m.mu.Unlock()
	return m.replaced != nil // want "field NilMapAfterUnlock\\.replaced is read after the function released NilMapAfterUnlock\\.mu"
}

// NilMapOutlier has enough accesses with the lock to infer the guard.
type NilMapOutlier struct {
	mu       sync.Mutex
	entries  map[string]int
	replaced map[string]int
}

func NewNilMapOutlier() *NilMapOutlier {
	return &NilMapOutlier{entries: map[string]int{}, replaced: map[string]int{}}
}

func (m *NilMapOutlier) Op1(k string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entries[k] = 1
	m.replaced = map[string]int{k: 1}
}

func (m *NilMapOutlier) Op2(k string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entries[k] = 2
	m.replaced = map[string]int{k: 2}
}

func (m *NilMapOutlier) Op3(k string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entries[k] = 3
	m.replaced = map[string]int{k: 3}
}

func (m *NilMapOutlier) Op4(k string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entries[k] = 4
	m.replaced = map[string]int{k: 4}
}

func (m *NilMapOutlier) Op5(k string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entries[k] = 5
	m.replaced = map[string]int{k: 5}
}

func (m *NilMapOutlier) Op6(k string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entries[k] = 6
	m.replaced = map[string]int{k: 6}
}

func (m *NilMapOutlier) Op7(k string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.entries, k)
	m.replaced = map[string]int{k: 7}
}

// Safe: the methods change only the entries.
func (m *NilMapOutlier) SafeNilCheck() bool {
	return m.entries != nil
}

// Bad: a read of the entries races with their changes.
func (m *NilMapOutlier) BadLen() int {
	return len(m.entries) // want "field NilMapOutlier\\.entries is read without holding NilMapOutlier\\.mu"
}

// Bad: the methods assign the field.
func (m *NilMapOutlier) BadReplacedNilCheck() bool {
	return m.replaced != nil // want "field NilMapOutlier\\.replaced is read without holding NilMapOutlier\\.mu"
}

type localChanBox struct {
	ch chan struct{}
	v  int
}

func (b *localChanBox) Reset() {
	b.v++
	b.ch = make(chan struct{})
}

type PtrOutlierCases struct {
	mu          sync.Mutex
	reassigned  *dep.Heap[int]
	Exported    *dep.Heap[int]
	localRechan *localChanBox
}

func NewPtrOutlierCases() *PtrOutlierCases {
	return &PtrOutlierCases{
		reassigned:  dep.NewHeap[int](),
		Exported:    dep.NewHeap[int](),
		localRechan: &localChanBox{ch: make(chan struct{})},
	}
}

func (p *PtrOutlierCases) Mut1() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reassigned = dep.NewHeap[int]()
	p.Exported.Add(1)
	p.localRechan.Reset()
}

func (p *PtrOutlierCases) Mut2() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reassigned.Add(2)
	p.Exported.Add(2)
	p.localRechan.Reset()
}

func (p *PtrOutlierCases) Mut3() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reassigned.Add(3)
	p.Exported.Add(3)
	p.localRechan.Reset()
}

func (p *PtrOutlierCases) Mut4() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reassigned.Add(4)
	p.Exported.Add(4)
	p.localRechan.Reset()
}

// Bad: p.reassigned is reassigned under p.mu, so even a nil check races.
func (p *PtrOutlierCases) BadReassignedNilCheck() bool {
	return p.reassigned != nil // want "field PtrOutlierCases\\.reassigned is read without holding PtrOutlierCases\\.mu"
}

// Bad: p.Exported is exported, so external packages may reassign it.
func (p *PtrOutlierCases) BadExportedNilCheck() bool {
	return p.Exported != nil // want "field PtrOutlierCases\\.Exported is read without holding PtrOutlierCases\\.mu"
}

// Bad: localChanBox.ch is reassigned by Reset(), so reading it unlocked races.
func (p *PtrOutlierCases) BadLocalReassignedChan(stop <-chan struct{}) {
	select {
	case <-stop:
	case <-p.localRechan.ch: // want "field PtrOutlierCases\\.localRechan is read without holding PtrOutlierCases\\.mu"
	}
}

type ForeignMutCases struct {
	mu   sync.Mutex
	heap *dep.MutChanHeap
}

func NewForeignMutCases() *ForeignMutCases {
	return &ForeignMutCases{heap: dep.NewMutChanHeap()}
}

func (f *ForeignMutCases) Mut1() { f.mu.Lock(); defer f.mu.Unlock(); f.heap.Add() }
func (f *ForeignMutCases) Mut2() { f.mu.Lock(); defer f.mu.Unlock(); f.heap.Add() }
func (f *ForeignMutCases) Mut3() { f.mu.Lock(); defer f.mu.Unlock(); f.heap.Add() }
func (f *ForeignMutCases) Mut4() { f.mu.Lock(); defer f.mu.Unlock(); f.heap.Add() }
func (f *ForeignMutCases) Mut5() { f.mu.Lock(); defer f.mu.Unlock(); f.heap.Add() }
func (f *ForeignMutCases) Mut6() { f.mu.Lock(); defer f.mu.Unlock(); f.heap.Add() }

// Bad: dep.MutChanHeap.Add reassigns NotifyCh, so unlocked select races.
func (f *ForeignMutCases) BadForeignReassignedChan(stop <-chan struct{}) {
	select {
	case <-stop:
	case <-f.heap.NotifyCh: // want "field ForeignMutCases\\.heap is read without holding ForeignMutCases\\.mu"
	}
}

// Bad: FlagPtr is a pointer (*atomic.Bool) reassigned by Add, so unlocked Load races.
func (f *ForeignMutCases) BadPtrAtomicField() bool {
	return f.heap.FlagPtr.Load() // want "field ForeignMutCases\\.heap is read without holding ForeignMutCases\\.mu"
}

type localWholeChanBox struct {
	ch chan struct{}
	v  int
}

func (b *localWholeChanBox) Overwrite() {
	*b = localWholeChanBox{ch: make(chan struct{}), v: b.v + 1}
}

type WholeOverwriteCases struct {
	mu    sync.Mutex
	queue *dep.Heap[int]
	box   *localWholeChanBox
}

func NewWholeOverwriteCases() *WholeOverwriteCases {
	return &WholeOverwriteCases{
		queue: dep.NewHeap[int](),
		box:   &localWholeChanBox{ch: make(chan struct{})},
	}
}

func (w *WholeOverwriteCases) Op1() { w.mu.Lock(); defer w.mu.Unlock(); w.queue.Add(1); w.box.Overwrite() }
func (w *WholeOverwriteCases) Op2() { w.mu.Lock(); defer w.mu.Unlock(); w.queue.Add(2); w.box.Overwrite() }
func (w *WholeOverwriteCases) Op3() { w.mu.Lock(); defer w.mu.Unlock(); w.queue.Add(3); w.box.Overwrite() }
func (w *WholeOverwriteCases) Op4() { w.mu.Lock(); defer w.mu.Unlock(); w.queue.Add(4); w.box.Overwrite() }
func (w *WholeOverwriteCases) ResetWhole() {
	w.mu.Lock()
	defer w.mu.Unlock()
	*w = WholeOverwriteCases{}
}

// Bad: ResetWhole overwrites *w, so even a nil check on w.queue races.
func (w *WholeOverwriteCases) BadNilCheckAfterWholeOverwrite() bool {
	return w.queue != nil // want "field WholeOverwriteCases\\.queue is read without holding WholeOverwriteCases\\.mu"
}

// Bad: box.Overwrite() overwrites *b, so selecting on w.box.ch races.
func (w *WholeOverwriteCases) BadChanAfterWholeOverwrite(stop <-chan struct{}) {
	select {
	case <-stop:
	case <-w.box.ch: // want "field WholeOverwriteCases\\.box is read without holding WholeOverwriteCases\\.mu"
	}
}

type localImmutableQueue struct {
	dir        string
	escapedDir string
	onceDir    string
	once       sync.Once
	mutable    int
}

func (q *localImmutableQueue) Push(v int) { q.mutable += v }
func (q *localImmutableQueue) EscapedDirPtr() *string {
	return &q.escapedDir
}
func (q *localImmutableQueue) LazyInitDir(s string) {
	q.once.Do(func() { q.onceDir = s })
}

type FastQ struct {
	mu sync.Mutex
	pq *localImmutableQueue
}

func NewFastQ(dir string) *FastQ {
	return &FastQ{pq: &localImmutableQueue{dir: dir}}
}

func (f *FastQ) Push1()  { f.mu.Lock(); defer f.mu.Unlock(); f.pq.Push(1) }
func (f *FastQ) Push2()  { f.mu.Lock(); defer f.mu.Unlock(); f.pq.Push(2) }
func (f *FastQ) Push3()  { f.mu.Lock(); defer f.mu.Unlock(); f.pq.Push(3) }
func (f *FastQ) Push4()  { f.mu.Lock(); defer f.mu.Unlock(); f.pq.Push(4) }
func (f *FastQ) Push5()  { f.mu.Lock(); defer f.mu.Unlock(); f.pq.Push(5) }
func (f *FastQ) Push6()  { f.mu.Lock(); defer f.mu.Unlock(); f.pq.Push(6) }
func (f *FastQ) Push7()  { f.mu.Lock(); defer f.mu.Unlock(); f.pq.Push(7) }
func (f *FastQ) Push8()  { f.mu.Lock(); defer f.mu.Unlock(); f.pq.Push(8) }
func (f *FastQ) Push9()  { f.mu.Lock(); defer f.mu.Unlock(); f.pq.Push(9) }
func (f *FastQ) Push10() { f.mu.Lock(); defer f.mu.Unlock(); f.pq.Push(10) }
func (f *FastQ) Push11() { f.mu.Lock(); defer f.mu.Unlock(); f.pq.Push(11) }
func (f *FastQ) Push12() { f.mu.Lock(); defer f.mu.Unlock(); f.pq.Push(12) }

// Safe: pq is never reassigned and pq.dir is an unexported immutable basic field.
func (f *FastQ) SafeDirname() string {
	return f.pq.dir
}

// Bad: pq.mutable is written by Push, so unlocked read races.
func (f *FastQ) BadMutableRead() int {
	return f.pq.mutable // want "field FastQ\\.pq is read without holding FastQ\\.mu"
}

// Bad: &pq.escapedDir escapes via EscapedDirPtr, so pq.escapedDir may mutate.
func (f *FastQ) BadEscapedDirRead() string {
	return f.pq.escapedDir // want "field FastQ\\.pq is read without holding FastQ\\.mu"
}

// Bad: pq.onceDir is lazily written in sync.Once, so an unlocked reader outside
// Once can race with it.
func (f *FastQ) BadOnceDirRead() string {
	return f.pq.onceDir // want "field FastQ\\.pq is read without holding FastQ\\.mu"
}

var pooledWriterPool sync.Pool

type PooledWriter struct {
	mu  sync.Mutex
	err error
}

func (w *PooledWriter) reset() {
	w.err = nil
}

func (w *PooledWriter) mixedReset() {
	w.err = nil // want "field PooledWriter\\.err is written without holding PooledWriter\\.mu"
}

func (w *PooledWriter) Write1(e error)  { w.mu.Lock(); defer w.mu.Unlock(); w.err = e }
func (w *PooledWriter) Write2(e error)  { w.mu.Lock(); defer w.mu.Unlock(); w.err = e }
func (w *PooledWriter) Write3(e error)  { w.mu.Lock(); defer w.mu.Unlock(); w.err = e }
func (w *PooledWriter) Write4(e error)  { w.mu.Lock(); defer w.mu.Unlock(); w.err = e }
func (w *PooledWriter) Write5(e error)  { w.mu.Lock(); defer w.mu.Unlock(); w.err = e }
func (w *PooledWriter) Write6(e error)  { w.mu.Lock(); defer w.mu.Unlock(); w.err = e }
func (w *PooledWriter) Write7(e error)  { w.mu.Lock(); defer w.mu.Unlock(); w.err = e }
func (w *PooledWriter) Write8(e error)  { w.mu.Lock(); defer w.mu.Unlock(); w.err = e }
func (w *PooledWriter) Write9(e error)  { w.mu.Lock(); defer w.mu.Unlock(); w.err = e }
func (w *PooledWriter) Write10(e error) { w.mu.Lock(); defer w.mu.Unlock(); w.err = e }
func (w *PooledWriter) Write11(e error) { w.mu.Lock(); defer w.mu.Unlock(); w.err = e }
func (w *PooledWriter) Write12(e error) { w.mu.Lock(); defer w.mu.Unlock(); w.err = e }
func (w *PooledWriter) Write13(e error) { w.mu.Lock(); defer w.mu.Unlock(); w.err = e }
func (w *PooledWriter) Write14(e error) { w.mu.Lock(); defer w.mu.Unlock(); w.err = e }
func (w *PooledWriter) Write15(e error) { w.mu.Lock(); defer w.mu.Unlock(); w.err = e }
func (w *PooledWriter) Write16(e error) { w.mu.Lock(); defer w.mu.Unlock(); w.err = e }
func (w *PooledWriter) Write17(e error) { w.mu.Lock(); defer w.mu.Unlock(); w.err = e }
func (w *PooledWriter) Write18(e error) { w.mu.Lock(); defer w.mu.Unlock(); w.err = e }
func (w *PooledWriter) Write19(e error) { w.mu.Lock(); defer w.mu.Unlock(); w.err = e }
func (w *PooledWriter) Write20(e error) { w.mu.Lock(); defer w.mu.Unlock(); w.err = e }
func (w *PooledWriter) Write21(e error) { w.mu.Lock(); defer w.mu.Unlock(); w.err = e }
func (w *PooledWriter) Write22(e error) { w.mu.Lock(); defer w.mu.Unlock(); w.err = e }
func (w *PooledWriter) Write23(e error) { w.mu.Lock(); defer w.mu.Unlock(); w.err = e }
func (w *PooledWriter) Write24(e error) { w.mu.Lock(); defer w.mu.Unlock(); w.err = e }

// Safe: Put resets w immediately before returning it to sync.Pool.
func PutPooledWriter(w *PooledWriter) {
	w.reset()
	pooledWriterPool.Put(w)
}

// Safe: direct reset immediately before sync.Pool.Put.
func PutPooledWriterDirect(w *PooledWriter) {
	w.err = nil
	pooledWriterPool.Put(w)
}

// Bad: unlocked write NOT followed by sync.Pool.Put.
func (w *PooledWriter) BadUnlockedReset() {
	w.err = nil // want "field PooledWriter\\.err is written without holding PooledWriter\\.mu"
}

// Bad: conditional Put does not prove exclusive ownership.
func BadConditionalPut(w *PooledWriter, cond bool) {
	w.err = nil // want "field PooledWriter\\.err is written without holding PooledWriter\\.mu"
	if cond {
		pooledWriterPool.Put(w)
	}
}

// Bad: Put on a different object.
func BadDifferentObjectPut(w, other *PooledWriter) {
	w.err = nil // want "field PooledWriter\\.err is written without holding PooledWriter\\.mu"
	pooledWriterPool.Put(other)
}

func publishPooled(w *PooledWriter) {
	go func() { w.Write1(nil) }()
}

// Bad: publishing w before Put can race with the reset.
func BadPublishBeforePut(w *PooledWriter) {
	w.err = nil // want "field PooledWriter\\.err is written without holding PooledWriter\\.mu"
	publishPooled(w)
	pooledWriterPool.Put(w)
}

// Bad: repeated Put (use-after-Put).
func BadRepeatedPut(w *PooledWriter) {
	pooledWriterPool.Put(w)
	w.err = nil // want "field PooledWriter\\.err is written without holding PooledWriter\\.mu"
	pooledWriterPool.Put(w)
}

// Bad: helper called from both Put and a non-Put caller.
func BadMixedResetHelper(w *PooledWriter) {
	w.mixedReset()
	pooledWriterPool.Put(w)
}

func BadNonPutResetCaller(w *PooledWriter) {
	w.mixedReset()
}
`,
	})
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{
		report.RuleWriteUnderRLock:     true,
		report.RuleUnlockedFieldAccess: true,
		report.RuleUnlockedOutlier:     true,
	}
	analyzertest.Run(t, dir, locks.NewAnalyzer(cfg), "p")
}

// TestOutlierOwnWrites checks that an unlocked read by the one run that does
// every write to the field needs a proof of the whole program, or is not
// reported if each object has its own run. Other outliers do not.
func TestOutlierOwnWrites(t *testing.T) {
	dir := analyzertest.WriteFiles(t, map[string]string{
		"p/p.go": `package p

import "sync"

// Loop is the only goroutine that writes cfg. It reads cfg after it releases
// mu. Other goroutines read cfg under mu.
type Loop struct {
	mu   sync.Mutex
	cfg  int
	upd  chan int
	stop chan struct{}
}

func NewLoop() *Loop {
	l := &Loop{upd: make(chan int), stop: make(chan struct{})}
	go l.run()
	return l
}

func (l *Loop) run() {
	for {
		select {
		case c := <-l.upd:
			l.mu.Lock()
			l.cfg = c
			l.mu.Unlock()
			_ = l.cfg // own write
		case <-l.stop:
			return
		}
	}
}

func (l *Loop) Get() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.cfg
}

func (l *Loop) Get2() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.cfg + 1
}

// Pool starts many workers. Each one writes n and then reads it without mu,
// so one worker can read while another writes.
type Pool struct {
	mu sync.Mutex
	n  int
}

func StartPool(k int) *Pool {
	p := &Pool{}
	for i := 0; i < k; i++ {
		go p.work()
	}
	return p
}

func (p *Pool) work() {
	p.mu.Lock()
	p.n++
	p.mu.Unlock()
	_ = p.n // other workers
}

func (p *Pool) Get() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.n
}

func (p *Pool) Get2() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.n + 1
}

// Tracker.Next writes and reads n. Other code can call Next twice at the same
// time, for example from two requests. Only the whole program shows that.
type Tracker struct {
	mu sync.Mutex
	n  int
}

func (t *Tracker) Next() int {
	t.mu.Lock()
	t.n++
	t.mu.Unlock()
	return t.n // own write, needs proof
}

func (t *Tracker) Get() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.n
}

func (t *Tracker) Get2() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.n + 1
}

// Feed is written by its goroutine. Peek reads it in another run.
type Feed struct {
	mu sync.Mutex
	v  int
}

func NewFeed(ch chan int) *Feed {
	f := &Feed{}
	go f.pump(ch)
	return f
}

func (f *Feed) pump(ch chan int) {
	for v := range ch {
		f.mu.Lock()
		f.v = v
		f.mu.Unlock()
	}
}

func (f *Feed) Peek() int {
	return f.v // another run
}

func (f *Feed) Get() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.v
}

func (f *Feed) Get2() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.v + 1
}

// Owner writes s without mu. The readers hold mu, so the write is a race
// even though the owner does every write.
type Owner struct {
	mu sync.Mutex
	s  int
}

func NewOwner(ch chan int) *Owner {
	o := &Owner{}
	go o.own(ch)
	return o
}

func (o *Owner) own(ch chan int) {
	for v := range ch {
		o.mu.Lock()
		o.s = v
		o.mu.Unlock()
		o.s = v + 1 // unlocked write
	}
}

func (o *Owner) Get() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.s
}

func (o *Owner) Get2() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.s + 1
}
`,
		"p/more.go": `package p

import (
	"iter"
	"sync"
)

type Other struct{ mu sync.Mutex }

// U: a second goroutine writes n while it holds a lock whose relation to U is
// not known.
type U struct {
	mu  sync.Mutex
	n   int
	upd chan int
}

func NewU(o *Other) *U {
	u := &U{upd: make(chan int)}
	go u.loop()
	go u.side(o)
	return u
}

func (x *U) loop() {
	for v := range x.upd {
		x.mu.Lock()
		x.n = v
		x.mu.Unlock()
		_ = x.n // unrelated writer
	}
}

func (x *U) side(o *Other) {
	for {
		o.mu.Lock()
		x.n = 7
		o.mu.Unlock()
	}
}

func (x *U) Get() int  { x.mu.Lock(); defer x.mu.Unlock(); return x.n }
func (x *U) Get2() int { x.mu.Lock(); defer x.mu.Unlock(); return x.n + 1 }
func (x *U) Get3() int { x.mu.Lock(); defer x.mu.Unlock(); return x.n + 2 }

// A: a callback writes n with a lock state that is not known.
type A struct {
	mu  sync.Mutex
	n   int
	upd chan int
}

func NewA(reg func(func())) *A {
	a := &A{upd: make(chan int)}
	go a.loop()
	reg(a.reset)
	return a
}

func (x *A) reset() { x.n = 0 }

func (x *A) loop() {
	for v := range x.upd {
		x.mu.Lock()
		x.n = v
		x.mu.Unlock()
		_ = x.n // ambiguous writer
	}
}

func (x *A) Get() int  { x.mu.Lock(); defer x.mu.Unlock(); return x.n }
func (x *A) Get2() int { x.mu.Lock(); defer x.mu.Unlock(); return x.n + 1 }
func (x *A) Get3() int { x.mu.Lock(); defer x.mu.Unlock(); return x.n + 2 }

// Bus: other code can call Subscribe many times on one Bus.
type Bus struct {
	mu sync.Mutex
	n  int
}

func (x *Bus) Subscribe() { go x.work() }

func (x *Bus) work() {
	x.mu.Lock()
	x.n++
	x.mu.Unlock()
	_ = x.n // outside starter
}

func (x *Bus) Get() int  { x.mu.Lock(); defer x.mu.Unlock(); return x.n }
func (x *Bus) Get2() int { x.mu.Lock(); defer x.mu.Unlock(); return x.n + 1 }
func (x *Bus) Get3() int { x.mu.Lock(); defer x.mu.Unlock(); return x.n + 2 }

// Rec: spawn starts a worker and calls itself.
type Rec struct {
	mu sync.Mutex
	n  int
}

func NewRec(k int) *Rec {
	r := &Rec{}
	r.spawn(k)
	return r
}

func (x *Rec) spawn(k int) {
	if k == 0 {
		return
	}
	go x.work()
	x.spawn(k - 1)
}

func (x *Rec) work() {
	x.mu.Lock()
	x.n++
	x.mu.Unlock()
	_ = x.n // recursive starter
}

func (x *Rec) Get() int  { x.mu.Lock(); defer x.mu.Unlock(); return x.n }
func (x *Rec) Get2() int { x.mu.Lock(); defer x.mu.Unlock(); return x.n + 1 }
func (x *Rec) Get3() int { x.mu.Lock(); defer x.mu.Unlock(); return x.n + 2 }

// Seq: the body of a range-over-func loop starts a worker for each element.
type Seq struct {
	mu sync.Mutex
	n  int
}

func NewSeq(seq iter.Seq[int]) *Seq {
	s := &Seq{}
	for range seq {
		go s.work()
	}
	return s
}

func (x *Seq) work() {
	x.mu.Lock()
	x.n++
	x.mu.Unlock()
	_ = x.n // range-over-func
}

func (x *Seq) Get() int  { x.mu.Lock(); defer x.mu.Unlock(); return x.n }
func (x *Seq) Get2() int { x.mu.Lock(); defer x.mu.Unlock(); return x.n + 1 }
func (x *Seq) Get3() int { x.mu.Lock(); defer x.mu.Unlock(); return x.n + 2 }

// Cb: a callback starts a worker each time unknown code calls it.
type Cb struct {
	mu sync.Mutex
	n  int
}

func NewCb(reg func(func())) *Cb {
	c := &Cb{}
	reg(func() { go c.work() })
	return c
}

func (x *Cb) work() {
	x.mu.Lock()
	x.n++
	x.mu.Unlock()
	_ = x.n // callback starter
}

func (x *Cb) Get() int  { x.mu.Lock(); defer x.mu.Unlock(); return x.n }
func (x *Cb) Get2() int { x.mu.Lock(); defer x.mu.Unlock(); return x.n + 1 }
func (x *Cb) Get3() int { x.mu.Lock(); defer x.mu.Unlock(); return x.n + 2 }

// Handler: a go statement in a loop starts Handle through the interface.
type Handler interface{ Handle() }

func Serve(hs []Handler) {
	for _, h := range hs {
		go h.Handle()
	}
}

// Iface implements Handler.
type Iface struct {
	mu sync.Mutex
	n  int
}

func (x *Iface) Handle() {
	x.mu.Lock()
	x.n++
	x.mu.Unlock()
	_ = x.n // interface start
}

func (x *Iface) Get() int  { x.mu.Lock(); defer x.mu.Unlock(); return x.n }
func (x *Iface) Get2() int { x.mu.Lock(); defer x.mu.Unlock(); return x.n + 1 }
func (x *Iface) Get3() int { x.mu.Lock(); defer x.mu.Unlock(); return x.n + 2 }
`,
	})
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{report.RuleUnlockedOutlier: true}
	got := make(map[string]bool) // the comment at the line: needs proof
	for _, r := range analyzertest.Run(discard{t}, dir, locks.NewAnalyzer(cfg), "p") {
		for _, f := range r.Result.(*locks.Result).Findings {
			line := strings.Split(readFile(t, f.File), "\n")[f.Line-1]
			_, comment, _ := strings.Cut(line, "// ")
			got[comment] = f.Claim != nil && f.Claim.Needs == claim.Proof
		}
	}
	want := map[string]bool{
		"own write, needs proof": true,
		"other workers":          false,
		"another run":            false,
		"unlocked write":         false,
		"unrelated writer":       false,
		"ambiguous writer":       false,
		"outside starter":        false,
		"recursive starter":      false,
		"range-over-func":        false,
		"callback starter":       false,
		"interface start":        false,
	}
	// The object has only one such goroutine for certain; see readsInWriter.
	if _, ok := got["own write"]; ok {
		t.Error("own write: want no finding")
	}
	for comment, required := range want {
		r, ok := got[comment]
		switch {
		case !ok:
			t.Errorf("%q: no finding", comment)
		case r != required:
			t.Errorf("%q: needs proof = %v, want %v", comment, r, required)
		}
	}
}

func readFile(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// TestOutlierGenerated checks that unlocked-access-outlier does not report
// code that a program wrote, and still counts its accesses.
func TestOutlierGenerated(t *testing.T) {
	runFiles(t, report.RuleUnlockedOutlier, map[string]string{
		"p/mock.go": `// Code generated by counterfeiter. DO NOT EDIT.
package p

import "sync"

type Fake struct {
	mu   sync.Mutex
	Stub func() int
}

func (f *Fake) Call() int {
	f.mu.Lock()
	stub := f.Stub
	f.mu.Unlock()
	if stub != nil {
		return f.Stub()
	}
	return 0
}

func (f *Fake) Returns(fn func() int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Stub = fn
}

func (f *Fake) Has() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.Stub != nil
}

func (f *Fake) Reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Stub = nil
}
`,
		"p/p.go": `package p

func (f *Fake) Peek() int {
	f.mu.Lock()
	stub := f.Stub
	f.mu.Unlock()
	if stub != nil {
		return f.Stub() // want "Fake.Stub is read after the function released Fake.mu"
	}
	return 0
}
`,
	}, "p")
}
