// Package measure writes how long the parts of a run take, for a user who cannot share the code that gotcha analyzes. The report has only
// times, counts, and sizes. The profiles have only the names of functions of gotcha, its libraries, and Go. No text of the analyzed code, and
// no name of a package or a file, gets into the results: this package accepts only constant texts and numbers.
//
// The environment variable GOTCHA_MEASURE has the name of the directory for the results. Without it, this package does nothing.
package measure

import (
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/metrics"
	"runtime/pprof"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// label is a text that only a constant of the code can have.
type label string

type phase struct {
	name                  label
	start                 time.Time
	seconds               float64
	own, children, gc     float64 // CPU seconds
	total, done, cached   int
	withDeps, hasPackages bool
	heapMax               uint64
	file                  *os.File
}

type packageTime struct {
	phase   int
	seconds float64
	isRoot  bool
	files   int
	bytes   int64
}

type recorder struct {
	mu       sync.Mutex
	dir      string
	start    time.Time
	phases   []*phase
	notes    []string
	timeline []string
	packages []packageTime
	quit     chan struct{}
	stopped  chan struct{}
}

var active *recorder // nil without GOTCHA_MEASURE

// Start starts the measurement, if the user wants it.
func Start() error {
	dir := os.Getenv("GOTCHA_MEASURE")
	if dir == "" {
		return nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	runtime.SetMutexProfileFraction(100)
	active = &recorder{dir: dir, start: time.Now(), quit: make(chan struct{}), stopped: make(chan struct{})}
	go active.sample()
	return nil
}

func cpu(who int) float64 {
	var u syscall.Rusage
	if syscall.Getrusage(who, &u) != nil {
		return 0
	}
	return float64(u.Utime.Nano()+u.Stime.Nano()) / 1e9
}

// gauges returns the bytes of the objects in the heap, and the CPU seconds of the garbage collection.
func gauges() (heap uint64, gc float64) {
	s := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}, {Name: "/cpu/classes/gc/total:cpu-seconds"}}
	metrics.Read(s)
	return s[0].Value.Uint64(), s[1].Value.Float64()
}

// Phase ends the current phase, and starts the next one with its own CPU profile.
func Phase(name label) {
	if r := active; r != nil {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.next(name)
	}
}

// Packages starts a phase that analyzes packages.
func Packages(total int, withDeps bool) {
	if r := active; r != nil {
		r.mu.Lock()
		defer r.mu.Unlock()
		p := r.next("analyze-packages")
		p.total, p.withDeps, p.hasPackages = total, withDeps, true
	}
}

// Done counts a complete package of the current phase.
func Done(cached bool) {
	if r := active; r != nil {
		r.mu.Lock()
		defer r.mu.Unlock()
		if p := r.current(); p != nil {
			p.done++
			if cached {
				p.cached++
			}
		}
	}
}

func (r *recorder) current() *phase {
	if len(r.phases) == 0 {
		return nil
	}
	return r.phases[len(r.phases)-1]
}

func (r *recorder) end() {
	p := r.current()
	if p == nil {
		return
	}
	pprof.StopCPUProfile()
	p.file.Close()
	_, gc := gauges()
	p.seconds = time.Since(p.start).Seconds()
	p.own, p.children, p.gc = cpu(syscall.RUSAGE_SELF)-p.own, cpu(syscall.RUSAGE_CHILDREN)-p.children, gc-p.gc
}

func (r *recorder) next(name label) *phase {
	r.end()
	_, gc := gauges()
	p := &phase{name: name, start: time.Now(), own: cpu(syscall.RUSAGE_SELF), children: cpu(syscall.RUSAGE_CHILDREN), gc: gc}
	r.phases = append(r.phases, p)
	p.file, _ = os.Create(filepath.Join(r.dir, fmt.Sprintf("cpu-%02d-%s.pprof", len(r.phases), name)))
	_ = pprof.StartCPUProfile(p.file)
	return p
}

// Note writes a count that belongs to the current phase.
func Note(name label, n int) { note(string(name), fmt.Sprint(n)) }

// Timer returns a function that writes the time since the call of Timer.
func Timer(name label) func() {
	if active == nil {
		return func() {}
	}
	start := time.Now()
	return func() { note(string(name), fmt.Sprintf("%.2f s", time.Since(start).Seconds())) }
}

func note(name, value string) {
	if r := active; r != nil {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.notes = append(r.notes, fmt.Sprintf("%8.1f s  phase %-2d  %s: %s", time.Since(r.start).Seconds(), len(r.phases), name, value))
	}
}

// Package returns a function that records the time of one package since the call of Package.
func Package(isRoot bool, files int) func(bytes int64) {
	r := active
	if r == nil {
		return func(int64) {}
	}
	start := time.Now()
	return func(bytes int64) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.packages = append(r.packages, packageTime{len(r.phases), time.Since(start).Seconds(), isRoot, files, bytes})
	}
}

// sample writes the use of the CPU and the memory in each interval. The interval doubles for a long run, so that the report stays short.
func (r *recorder) sample() {
	defer close(r.stopped)
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	last, lastCPU, interval := time.Now(), cpu(syscall.RUSAGE_SELF), 2*time.Second
	for {
		select {
		case <-r.quit:
			return
		case <-tick.C:
		}
		heap, _ := gauges()
		r.mu.Lock()
		p := r.current()
		if p != nil {
			p.heapMax = max(p.heapMax, heap)
		}
		if d := time.Since(last); d >= interval && p != nil {
			now := cpu(syscall.RUSAGE_SELF)
			r.timeline = append(r.timeline, fmt.Sprintf("%8.1f s  phase %-2d  %5.1f cores  heap %6d MB  %d of %d packages",
				time.Since(r.start).Seconds(), len(r.phases), (now-lastCPU)/d.Seconds(), heap>>20, p.done, p.total))
			last, lastCPU = time.Now(), now
			if len(r.timeline)%60 == 0 {
				interval *= 2
			}
		}
		r.mu.Unlock()
	}
}

// Stop ends the measurement, and writes the results.
func Stop() error {
	r := active
	if r == nil {
		return nil
	}
	active = nil
	close(r.quit)
	<-r.stopped
	r.mu.Lock()
	defer r.mu.Unlock()
	r.end()
	var rusage syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &rusage)
	maxRSS := int64(rusage.Maxrss)
	if runtime.GOOS != "darwin" {
		maxRSS <<= 10 // the other systems use kilobytes
	}
	var b strings.Builder
	fmt.Fprintf(&b, "system: %s/%s, %s, %d CPUs, GOMAXPROCS %d, GOGC set: %t, GOMEMLIMIT set: %t\n", runtime.GOOS, runtime.GOARCH, runtime.Version(),
		runtime.NumCPU(), runtime.GOMAXPROCS(0), os.Getenv("GOGC") != "", os.Getenv("GOMEMLIMIT") != "")
	fmt.Fprintf(&b, "total: %.1f s, largest memory of the process: %d MB\n\nPHASES\n", time.Since(r.start).Seconds(), maxRSS>>20)
	fmt.Fprintln(&b, "no  name                  wall s    cpu s  child-cpu s  gc-cpu s  heap MB  packages  cached  with-deps")
	for i, p := range r.phases {
		fmt.Fprintf(&b, "%-2d  %-18s %9.1f %8.1f %12.1f %9.1f %8d", i+1, p.name, p.seconds, p.own, p.children, p.gc, p.heapMax>>20)
		if p.hasPackages {
			fmt.Fprintf(&b, " %9d %7d  %t", p.total, p.cached, p.withDeps)
		}
		fmt.Fprintln(&b)
	}
	fmt.Fprintf(&b, "\nNOTES\n%s\n\nSLOWEST PACKAGES (without names)\n", strings.Join(r.notes, "\n"))
	slices.SortFunc(r.packages, func(a, b packageTime) int { return cmp.Compare(b.seconds, a.seconds) })
	sums := make(map[int][2]float64) // by phase: count and seconds
	for i, p := range r.packages {
		sums[p.phase] = [2]float64{sums[p.phase][0] + 1, sums[p.phase][1] + p.seconds}
		if i < 25 {
			fmt.Fprintf(&b, "%7.2f s  phase %-2d  root: %-5t  %4d files  %6d KB\n", p.seconds, p.phase, p.isRoot, p.files, p.bytes>>10)
		}
	}
	fmt.Fprintln(&b, "\nTIMES OF ALL PACKAGES (sum over the workers)")
	for i := range r.phases {
		if s, ok := sums[i+1]; ok {
			fmt.Fprintf(&b, "phase %-2d  %6.0f packages  %9.1f s\n", i+1, s[0], s[1])
		}
	}
	fmt.Fprintf(&b, "\nTIMELINE\n%s\n", strings.Join(r.timeline, "\n"))
	for _, name := range []string{"allocs", "mutex"} {
		f, err := os.Create(filepath.Join(r.dir, name+".pprof"))
		if err != nil {
			return err
		}
		_ = pprof.Lookup(name).WriteTo(f, 0)
		f.Close()
	}
	return os.WriteFile(filepath.Join(r.dir, "report.txt"), []byte(b.String()), 0o644)
}
