package growth

import (
	"bufio"
	"cmp"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// factor is the ratio of the two sizes of each program. Linear work grows by this factor, and quadratic work by its square.
const factor = 4

// The permitted parts of the usual results. The counts are almost the same in each run.
const maxGrowth, maxWork = 1.15, 1.5

// program is a generated program with a part that occurs n times.
type program struct {
	name string
	n    int // the small size
	// growth and work are the usual results: the growth of the work from the small to the large size, and the work for the large size in
	// thousands of statements. If a change needs more, examine first if all of it is necessary.
	growth float64
	work   int64
	source func(n int) string // without the package clause and the imports
}

// each returns a line for each number below n. In line, # is the number, and @ is the next one.
func each(n int, line string) string {
	var out strings.Builder
	for i := range n {
		strings.NewReplacer("#", strconv.Itoa(i), "@", strconv.Itoa(i+1)).WriteString(&out, line+"\n")
	}
	return out.String()
}

const store = "type store struct {\n\tmu sync.Mutex\n\tn, m int\n\tlast string\n}\n"

// The programs for the analysis of one package: each has one large function.
var functions = []program{
	{name: "goroutines", n: 50, growth: 13.0, work: 200600, source: func(n int) string {
		return "type store struct {\nmu sync.Mutex\nn int\n" + each(8, "f# int") + "}\nfunc (s *store) inc(k int) {\ns.mu.Lock()\n" + each(8, "s.f# += k") + "s.mu.Unlock()\n}\n" +
			each(n, "func (s *store) work#() { s.inc(#); s.inc(2); s.mu.Lock(); s.n--; s.mu.Unlock() }") +
			"func run(s *store) {\n" + each(n, "go s.work#()") + "}\n"
	}},
	{name: "wait group", n: 50, growth: 15.9, work: 54000, source: func(n int) string {
		return "func run(r []int) {\nvar wg sync.WaitGroup\n" + each(n, "wg.Add(1); go func() { defer wg.Done(); r[#] = 1 }()") + "wg.Wait()\nprintln(r[0])\n}\n"
	}},
	{name: "channel", n: 50, growth: 13.4, work: 40000, source: func(n int) string {
		return "func run() {\nc := make(chan int)\n" + each(n, "go func() { c <- # }()") + each(n, "<-c") + "}\n"
	}},
	{name: "channels", n: 50, growth: 13.7, work: 34300, source: func(n int) string {
		return "func run() {\n" + each(n, "c# := make(chan int); go func() { c# <- 1 }(); <-c#") + "}\n"
	}},
	{name: "contexts", n: 50, growth: 36.3, work: 270200, source: func(n int) string {
		return "func run(ctx context.Context) {\n" + each(n, "c#, cancel# := context.WithCancel(ctx); defer cancel#(); go func() { <-c#.Done() }()") + "}\n"
	}},
	{name: "deferred calls", n: 50, growth: 29.6, work: 182600, source: func(n int) string {
		return "func run(name string) error {\n" + each(n, "f#, err := os.Open(name); if err != nil { return err }; defer f#.Close()") + "return nil\n}\n"
	}},
	{name: "locks", n: 75, growth: 10.0, work: 45400, source: func(n int) string {
		return store + "func (s *store) run(k int) {\n" + each(n, "s.mu.Lock(); if k == # { s.mu.Unlock(); return }; s.n++; s.mu.Unlock()") + "}\n"
	}},
	{name: "nested locks", n: 20, growth: 11.9, work: 3600, source: func(n int) string {
		return "type locks struct {\n" + each(n, "mu# sync.Mutex") + "}\nfunc (l *locks) run() {\n" + each(n, "l.mu#.Lock(); defer l.mu#.Unlock()") + "}\n"
	}},
	// Each call adds a condition to the way to all later calls, and a search examines all conditions before an instruction. Thus the growth is about
	// the same as for checks by hand, as in if err := os.Remove(name); err != nil { os.Exit(1) }, which need 59,500 thousand statements.
	{name: "checks", n: 75, growth: 11.6, work: 43300, source: func(n int) string {
		return "func noError(err error) { if err != nil { fmt.Println(err); os.Exit(1) } }\nfunc run(name string) {\n" + each(n, "noError(os.Remove(name + \"#\"))") + "}\n"
	}},
}

// The programs for the search over the whole program.
var services = []program{
	{name: "handlers of a helper", n: 200, growth: 2.3, work: 7530, source: func(n int) string {
		return store + "func (s *store) note(k string) { if k != \"\" { s.n++ }; s.last = k; s.log() }\nfunc (s *store) log() { s.mu.Lock(); s.m++; s.mu.Unlock() }\n" +
			"type api struct{ s *store }\n" +
			each(n, "func (a *api) h#(w http.ResponseWriter, r *http.Request) { a.s.note(r.Host); a.step#(r.Host) }\nfunc (a *api) step#(k string) { a.s.note(k) }") +
			"func main() {\na := &api{new(store)}\n" + each(n, "a.register#()") + "http.ListenAndServe(\":80\", nil)\n}\n" + each(n, "func (a *api) register#() { http.HandleFunc(\"/#\", a.h#) }")
	}},
	{name: "runs of a write", n: 15, growth: 5.0, work: 362, source: func(n int) string {
		// A search stops at a race without an assumption, so the write has a condition.
		return "type server struct{ m int }\nfunc (s *server) note(k string) { if k == \"a\" { s.m = len(k) } }\n" +
			each(n, "type api# struct{ s *server }\nfunc (a *api#) serve(w http.ResponseWriter, r *http.Request) { a.s.note(r.URL.Path) }") +
			"func main() {\ns := &server{}\n" + each(n, "http.HandleFunc(\"/#\", (&api#{s}).serve)") + "http.ListenAndServe(\":80\", nil)\n}\n"
	}},
	{name: "chain of starters", n: 75, growth: 5.2, work: 3110, source: func(n int) string {
		// The way from the handler to each go statement has many more calls than go statements.
		return store + "func (s *store) note() { s.n++ }\n" + each(8, "func (s *store) set#() { s.mu.Lock(); s.n = #; s.mu.Unlock() }") +
			each(n, "func (s *store) f#() { go s.note(); s.f#a() }\nfunc (s *store) f#a() { s.f#b() }\nfunc (s *store) f#b() { s.f#c() }\n"+
				"func (s *store) f#c() { s.f#d() }\nfunc (s *store) f#d() { s.f#e() }\nfunc (s *store) f#e() { s.f@() }") +
			fmt.Sprintf("func (s *store) f%d() {}\n", n) +
			"func main() {\ns := new(store)\nhttp.HandleFunc(\"/\", func(w http.ResponseWriter, r *http.Request) { s.f0(); s.set1() })\nhttp.ListenAndServe(\":80\", nil)\n}\n"
	}},
}

func TestGrowth(t *testing.T) {
	dir := t.TempDir()
	scanner := filepath.Join(dir, "gotcha")
	build := exec.Command("go", "build", "-buildvcs=false", "-cover", "-covermode=count", "-coverpkg=github.com/ryanfowler/gotcha/...,slices", "-o", scanner, "github.com/ryanfowler/gotcha")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	s := &scan{scanner: scanner, cache: filepath.Join(dir, "cache")}
	// The first scan puts the results for the standard library in the cache.
	s.work(t, "func main() { http.ListenAndServe(os.Args[0], nil); fmt.Println(new(sync.Mutex), context.Background()) }", "")
	for i, p := range slices.Concat(functions, services) {
		part := ""
		if i >= len(functions) {
			part = "internal/reach/"
		}
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			base, small, large := s.work(t, p.source(1), part), s.work(t, p.source(p.n), part), s.work(t, p.source(factor*p.n), part)
			if small.total() <= base.total() {
				t.Fatalf("the work does not depend on the size: %d and %d statements", base.total(), small.total())
			}
			got := float64(large.total()-base.total()) / float64(small.total()-base.total())
			t.Logf("%d, %d, %d statements; growth %.1f", base.total(), small.total(), large.total(), got)
			if work := large.total() / 1000; got > maxGrowth*p.growth || float64(work) > maxWork*float64(p.work) {
				t.Errorf("a program of %d times the size needs %.1f times the work, usually %.1f times. The work is %d thousand statements, usually %d. These statements grow the most:\n%s",
					factor, got, p.growth, work, p.work, large.largest(small))
			}
		})
	}
}

// scan runs gotcha with counters for its statements.
type scan struct{ scanner, cache string }

// counts has the number of the executed statements for each block of the code of gotcha.
type counts map[string]int64

// work scans a program, and returns what gotcha did.
func (s *scan) work(t *testing.T, source, part string) counts {
	t.Helper()
	dir, data := t.TempDir(), t.TempDir()
	file := "package main\n\nimport (\n"
	for _, path := range []string{"context", "fmt", "net/http", "os", "sync"} {
		if strings.Contains(source, filepath.Base(path)+".") {
			file += strconv.Quote(path) + "\n"
		}
	}
	file += ")\n\n" + source
	if !strings.Contains(source, "func main()") {
		file += "\nfunc main() {}\n"
	}
	for name, text := range map[string]string{"go.mod": "module example.com/p\n\ngo 1.25\n", "main.go": file} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o666); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(s.scanner, "--cache-dir", s.cache, "--config", "", "--confidence=unsupported", "-f", "json", ".")
	cmd.Dir = dir
	// The counters are not atomic, so only one thread runs.
	cmd.Env = append(os.Environ(), "GOCOVERDIR="+data, "GOMAXPROCS=1", "GOWORK=off", "GOTCHA_RACES_STATS=") // with statistics, gotcha does not use the cache
	var stderr strings.Builder
	cmd.Stderr = &stderr
	var exit *exec.ExitError
	if err := cmd.Run(); err != nil && !(errors.As(err, &exit) && exit.ExitCode() == 1) { // 1 tells that there are findings
		t.Fatalf("%v\n%s", err, &stderr)
	}
	profile := filepath.Join(data, "profile")
	if out, err := exec.Command("go", "tool", "covdata", "textfmt", "-i="+data, "-o="+profile).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return readCounts(t, profile, part)
}

// readCounts reads a coverage profile. Each line has a block, the number of its statements, and how often it ran.
func readCounts(t *testing.T, profile, part string) counts {
	t.Helper()
	f, err := os.Open(profile)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out := make(counts)
	for lines := bufio.NewScanner(f); lines.Scan(); {
		fields := strings.Fields(lines.Text())
		if len(fields) != 3 || !strings.Contains(fields[0], part) {
			continue // the first line has the mode
		}
		statements, err1 := strconv.ParseInt(fields[1], 10, 64)
		runs, err2 := strconv.ParseInt(fields[2], 10, 64)
		if err := errors.Join(err1, err2); err != nil {
			t.Fatal(err)
		}
		out[fields[0]] += statements * runs
	}
	if out.total() == 0 {
		t.Fatal("the scan has no counts")
	}
	return out
}

func (c counts) total() (sum int64) {
	for _, n := range c {
		sum += n
	}
	return sum
}

// largest returns the blocks of c with the most work above linear growth from small.
func (c counts) largest(small counts) string {
	excess := func(block string) int64 { return c[block] - factor*small[block] }
	blocks := slices.SortedFunc(maps.Keys(c), func(a, b string) int { return cmp.Or(cmp.Compare(excess(b), excess(a)), strings.Compare(a, b)) })
	var out strings.Builder
	for _, block := range blocks[:min(10, len(blocks))] {
		fmt.Fprintf(&out, "\t%s: %d, and %d for the small program\n", block, c[block], small[block])
	}
	return out.String()
}
