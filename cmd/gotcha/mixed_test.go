package main

import (
	"encoding/json"
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestMixedAtomicSupport tells which mixed-atomic-access findings a default run
// reports: the plain access must run in a request or in a goroutine.
func TestMixedAtomicSupport(t *testing.T) {
	module(t, map[string]string{
		"stats/stats.go": `package stats

import "sync/atomic"

var total, events int64

// No code of the program calls Event.
func Event() { atomic.AddInt64(&events, 1) }

func Watch() {
	for {
		println(events)
	}
}

type Job struct{ state int64 }

func (j *Job) Set()       { atomic.StoreInt64(&j.state, 1) }
func (j *Job) Get() int64 { return j.state }

type Stats struct{ hits, resets, own, ready, limit, seen int64 }

func New() *Stats {
	s := &Stats{}
	s.prepare()
	return s
}

func (s *Stats) prepare() { s.limit = 5 }

func (s *Stats) Hit() {
	atomic.AddInt64(&s.hits, 1)
	atomic.AddInt64(&total, 1)
	atomic.AddInt64(&s.limit, -1)
}

func (s *Stats) Hits() int64   { return s.hits }
func (s *Stats) Total() int64  { return total }
func (s *Stats) Resets() int64 { return s.resets }
func (s *Stats) Reset()        { atomic.AddInt64(&s.resets, 1) }

// Only this goroutine writes the field.
func (s *Stats) Loop() {
	for {
		s.add()
		println(s.own)
	}
}

func (s *Stats) add() { atomic.AddInt64(&s.own, 1) }

// The function waits for the goroutine that writes the field.
func (s *Stats) After(done chan bool) int64 {
	<-done
	return s.ready
}

// No code of the program calls See. The atomic operation tells that other code can.
func (s *Stats) See()        { atomic.AddInt64(&s.seen, 1) }
func (s *Stats) Seen() int64 { return s.seen }

func (s *Stats) SetReady() { atomic.StoreInt64(&s.ready, 1) }
`,
		"main.go": `package main

import (
	"net/http"
	"sync"

	"example.com/demo/stats"
)

type server struct {
	s    *stats.Stats
	done chan bool
}

func main() {
	sv := &server{s: stats.New(), done: make(chan bool)}
	println(sv.s.Resets()) // before the server starts
	go sv.s.Loop()
	go stats.Watch()
	http.HandleFunc("/job", sv.job)
	http.HandleFunc("/hit", sv.hit)
	http.HandleFunc("/show", sv.show)
	http.ListenAndServe("localhost:0", nil)
}

func (sv *server) hit(w http.ResponseWriter, r *http.Request) {
	sv.s.Hit()
	sv.s.Reset()
	sv.s.SetReady()
}

// The handler waits for the goroutine that reads the state.
func (sv *server) job(w http.ResponseWriter, r *http.Request) {
	j := &stats.Job{}
	j.Set()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		println(j.Get())
	}()
	wg.Wait()
}

func (sv *server) show(w http.ResponseWriter, r *http.Request) {
	println(sv.s.Hits(), sv.s.Seen(), sv.s.Total(), sv.s.After(sv.done))
}
`,
	})
	run := func(args ...string) map[string]string {
		_, out, errOut := gotcha(t, append([]string{"-format=json"}, args...)...)
		var rep report.Report
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatalf("%v\n%s%s", err, out, errOut)
		}
		got := make(map[string]string)
		for _, f := range rep.Findings {
			if f.Rule == report.RuleMixedAtomic {
				got[f.Symbol] = f.Trigger
			}
		}
		return got
	}
	const (
		show    = "A request for the handler (*demo.server).show runs the marked code while "
		hit     = show + "a request for the handler (*demo.server).hit changes the data."
		unknown = show + "other code changes the data with sync/atomic."
	)
	got := run("./...")
	for symbol, trigger := range map[string]string{"(*Stats).Hits:Stats.hits": hit, "(*Stats).Total:total": hit, "(*Stats).Seen:Stats.seen": unknown,
		"Watch:events": "The goroutine stats.Watch runs the marked code while other code changes the data with sync/atomic."} {
		if got[symbol] != trigger {
			t.Errorf("%s has the trigger %q, want %q", symbol, got[symbol], trigger)
		}
		delete(got, symbol)
	}
	for symbol, trigger := range got {
		t.Errorf("a default run reports %s: %s", symbol, trigger)
	}
	if n := len(run("-enable="+report.RuleMixedAtomic, "./...")); n < 4 {
		t.Errorf("the rule by its name gives %d findings, want at least 4", n)
	}
}
