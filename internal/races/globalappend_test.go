package races_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestAppendToPackageSlice(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"pkgappend/pkgappend.go": `package pkgappend

import (
	"slices"
	"strings"
	"sync"
)

var (
	defaultRoot = []string{"a", "b"}
	root        = defaultRoot
	sized       = make([]string, 0, 8)
	grown       []string
	mu          sync.Mutex
	array       = [4]string{}
	whole       = array[:]
	part        = array[:2]
	exactMake   = make([]string, 4, 4)
	allOf       = array[:4]
	sameLen     = defaultRoot[:len(defaultRoot)]
	max         = array[:2:2]
	noElements  = append(defaultRoot)
	oneMore     = append(defaultRoot, "c")
	current     []string
	numbers     = [4]int32{1, 2, 3, 4}
	partCopy    = append([]int32(nil), numbers[:3]...)
	limited     = numbers[:2:4]
)

func SetRoot(name string) { root = append([]string{name}, defaultRoot...) }

func Key(parts ...string) string {
	chain := append(root, parts...) // want "append can write to the array of the package variable root, .* the assignment at pkgappend.go:30 can give root spare capacity"
	return strings.Join(chain, "/")
}

func join(base []string, part string) []string { return append(base, part) }

func ByHelper(part string) []string {
	return join(root, part) // want "append can write to the array of the package variable root"
}

func Sized(part string) []string {
	return append(sized, part) // want "append can write to the array of the package variable sized"
}

func Part(p string) []string {
	return append(part, p) // want "append can write to the array of the package variable part"
}

// The literal and the complete array have no spare capacity.
func Exact(part string) ([]string, []string) {
	return append(defaultRoot, part), append(whole, part)
}

func AlsoExact(part string) {
	print(append(exactMake, part), append(allOf, part), append(sameLen, part), append(max, part), append(noElements, part))
}

func OneMore(part string) []string {
	return append(oneMore, part) // want "append can write to the array of the package variable oneMore"
}

// Each call sets the variable.
func SetsFirst(part string) []string {
	setCurrent()
	return append(current, part)
}

func setCurrent() { current = append([]string{part[0]}, defaultRoot...) }

func SetsLater(part string) []string {
	out := append(current, part) // want "append can write to the array of the package variable current"
	if len(out) > 100 {
		current = nil
	}
	return out
}

func SetsElsewhere(reset bool, part string) []string {
	if reset {
		setCurrent()
		return nil
	}
	return append(current, part) // want "append can write to the array of the package variable current"
}

func setIf(reset bool) {
	if reset {
		setCurrent()
	}
}

func SetsSometimes(reset bool, part string) []string {
	setIf(reset)
	return append(current, part) // want "append can write to the array of the package variable current"
}

func Limits(x int32) ([]int32, []int32) {
	return append(partCopy, x), // want "append can write to the array of the package variable partCopy"
		append(limited, x) // want "append can write to the array of the package variable limited"
}

// The function clips or copies the slice.
func Clipped(part string) ([]string, []string, []string) {
	return append(slices.Clip(root), part), append(root[:len(root):len(root)], part), append([]string(nil), root...)
}

// The variable itself grows. Other rules find a missing lock.
func Grow(part string) {
	mu.Lock()
	defer mu.Unlock()
	grown = append(grown, part)
}

func GrowIf(part string) {
	next := append(grown, part)
	if len(next) > 4 {
		next = next[1:]
	}
	grown = next
}

// Only one call at a time appends.
func Locked(parts ...string) string {
	mu.Lock()
	defer mu.Unlock()
	return strings.Join(append(root, parts...), "/")
}

func LockedAfterLoad(part string) []string {
	base := root
	mu.Lock()
	defer mu.Unlock()
	return slices.Clone(append(base, part))
}

func LockedLoadOnly(part string) []string {
	mu.Lock()
	base := root
	mu.Unlock()
	return append(base, part) // want "append can write to the array of the package variable root"
}

func pair(a, b []string, part string) ([]string, []string) {
	return append(a, part), append(b, part)
}

func SecondOfPair(part string) ([]string, []string) {
	return pair(nil, root, part) // want "append can write to the array of the package variable root"
}

func deep(base []string, n int) []string {
	if n > 0 {
		return deep(base, n-1)
	}
	return join(base, "x")
}

func ByTwoHelpers() []string {
	return deep(root, 3) // want "append can write to the array of the package variable root"
}

var handlers []func(string) []string

func init() {
	handlers = append(handlers, func(part string) []string {
		return append(root, part) // want "append can write to the array of the package variable root"
	})
}

var once []string

func init() {
	once = append(root, "c")
	initHelper()
}

var fromHelper []string

func initHelper() { fromHelper = append(root, "d") }

var (
	initOnce sync.Once
	derived  []string
)

func InitDerived() {
	initOnce.Do(func() {
		derived = append(root, "e")
	})
}
`})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RulePackageAppend: true}})
	analyzertest.Run(t, dir, a, "pkgappend")
}
