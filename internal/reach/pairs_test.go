package reach

import (
	"fmt"
	"iter"
	"maps"
	"math/rand"
	"slices"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestPairsLeavesOutEqualMeetings compares pairs with a simple search through all the meetings, for programs with random code. Both must
// give the same best meeting and the same doubts.
func TestPairsLeavesOutEqualMeetings(t *testing.T) {
	examined, all := 0, 0
	for seed := range int64(40) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			sum := analyzeSummary(t, map[string]string{"main/main.go": meetingProgram(rand.New(rand.NewSource(seed)))}, "main")
			sum.Examine(nil, nil, func(*Program) {}) // each condition is then a doubt
			p := Join([]*Summary{sum})
			for _, d := range p.data {
				for _, a := range d.Uses {
					for _, b := range d.Uses {
						ones, others := p.arrivals(a.Place), p.arrivals(b.Place)
						every := func(yield func(meeting) bool) {
							for _, x := range ones {
								for _, y := range others {
									if x.sameObject(y) && p.together(x, y) {
										if !yield(meeting{x, y}) {
											return
										}
									}
								}
							}
						}
						p.questions = nil
						want := p.searched(every, a, b)
						got := p.searched(p.pairs(a.Access, b.Access, ones, others), a, b)
						if got.best != want.best {
							t.Errorf("%s and %s: the best meeting is %s, want %s", a.Func, b.Func, got.best, want.best)
						}
						for range every {
							all++
						}
						for range p.pairs(a.Access, b.Access, ones, others) {
							examined++
						}
						p.questions = &questions{byDoubt: make(map[string]map[askedAccess]bool)}
						got = p.searched(p.pairs(a.Access, b.Access, ones, others), a, b)
						if got.best != want.best || !maps.Equal(got.doubts, want.doubts) {
							t.Errorf("%s and %s, with questions: %s and %v, want %s and %v", a.Func, b.Func, got.best, got.doubts, want.best, want.doubts)
						}
					}
				}
			}
		})
	}
	if examined == 0 || examined*2 > all {
		t.Errorf("pairs has %d of %d meetings", examined, all)
	}
}

// searched is the result of a search like the one of race.
type searched struct {
	best   string
	doubts map[string]bool // of the meetings before the end of the search
}

func (p *Program) searched(meetings iter.Seq[meeting], a, b use) searched {
	s, least := searched{doubts: make(map[string]bool)}, -1
	for m := range meetings {
		for _, text := range p.doubts(m, a.Access, b.Access) {
			s.doubts[text] = true
		}
		assumed := p.assumed(m, a, b)
		if least < 0 || len(assumed) < least {
			least = len(assumed)
			s.best = fmt.Sprint(p.path(m.a), p.path(m.b), m.a.object, m.b.object, assumed)
		}
		if least == 0 {
			break
		}
	}
	return s
}

// meetingProgram returns a program with many ways to the fields of a server: through handlers of several types, locks, goroutines,
// conditions, tests of fields and sync.Once. Some programs have more than one server.
func meetingProgram(r *rand.Rand) string {
	const methods, types, handlers = 7, 5, 30
	isOne := r.Intn(3) > 0
	var b strings.Builder
	b.WriteString("package main\n\nimport (\n\"net/http\"\n\"sync\"\n\"os\"\n)\n\n" +
		"type server struct { mu, other sync.Mutex; once sync.Once; mode, n, m int; items map[string]int; next *server }\n\n")
	call := func(from int) string {
		to := fmt.Sprintf("s.m%d(k)", r.Intn(methods))
		switch kind := r.Intn(12); {
		case kind == 0:
			return "s.mu.Lock(); " + to + "; s.mu.Unlock()"
		case kind == 1:
			return "go " + to
		case kind == 2:
			return "for { " + to + " }"
		case kind == 3:
			return fmt.Sprintf("if s.mode == %d { %s }", r.Intn(3), to)
		case kind == 4:
			return "s.once.Do(func() { " + to + " })"
		case kind == 5:
			return "if k != \"\" { s.n++; " + to + " }" // one doubt for the two
		case kind == 6 && !isOne:
			return fmt.Sprintf("if s.next != nil { s.next.m%d(k) }", r.Intn(methods))
		case kind == 7 && !isOne:
			return "{ other := &server{}; other." + to[2:] + " }"
		}
		return fmt.Sprintf("if len(k) > %d { %s }", from, to)
	}
	changes := []string{"s.n++", "if k == \"a\" { s.m = len(k) }", "if s.mode == 1 { s.m++ }", "s.items[k] = s.n", "s.mu.Lock(); s.n = s.m; s.mu.Unlock()", "println(s.m)"}
	for i := range methods {
		fmt.Fprintf(&b, "func (s *server) m%d(k string) {\n%s\n%s\n%s\n}\n\n", i, call(i), call(i), changes[r.Intn(len(changes))])
	}
	starts := []string{"s := &server{items: map[string]int{}}"}
	if !isOne {
		starts = append(starts, "s2 := &server{next: s}")
	}
	for i := range types {
		fmt.Fprintf(&b, "type api%d struct { s *server }\n\n", i)
		server := "s"
		if !isOne && i%2 == 0 {
			server = "s2"
		}
		starts = append(starts, fmt.Sprintf("a%d := &api%d{%s}", i, i, server))
	}
	for i := range handlers {
		fmt.Fprintf(&b, "func (a *api%d) h%d(w http.ResponseWriter, r *http.Request) { s, k := a.s, r.URL.Path; _ = s\n%s\n%s }\n\n", i%types, i, call(i), call(i+1))
		start := fmt.Sprintf("http.HandleFunc(\"/%d\", a%d.h%d)", i, i%types, i)
		switch r.Intn(12) {
		case 0:
			start = "if len(os.Args) > 1 { " + start + " }"
		case 1:
			start = "if len(os.Args) > 1 { println() } else { " + start + " }"
		case 2:
			start += fmt.Sprintf("; go func() { for { s.m%d(\"\") } }()", r.Intn(methods))
		}
		starts = append(starts, start)
	}
	return b.String() + "func main() {\n" + strings.Join(starts, "\n") + "\nhttp.ListenAndServe(os.Args[0], nil)\n}\n"
}

// TestPairsKeepsDoubtOfAccess checks that a run with the doubt of the access is not equal to a run with a different doubt: the finding has one
// assumption less.
func TestPairsKeepsDoubtOfAccess(t *testing.T) {
	a := claim.Access{Doubt: "b"}
	p := Join(nil)
	arrivals := []arrival{{from: origin{doubt: p.syms.id("a")}}, {from: origin{doubt: p.syms.id("b")}}, {from: origin{doubt: p.syms.id("c")}}}
	if got := p.groups(a, a, arrivals); !slices.Equal(got, []int{0, 1, 0}) {
		t.Errorf("the groups are %v", got)
	}
}

// TestQuestionsOfRaces checks that the search for a request race asks about the doubt of each run, also of a run that it does not examine
// because it is equal to others.
func TestQuestionsOfRaces(t *testing.T) {
	sum := analyzeSummary(t, map[string]string{"main/main.go": `package main

import (
	"math/rand"
	"net/http"
)

type counter struct{ n int }

func (c *counter) add() { c.n++ }

type a struct{ c *counter }
type b struct{ c *counter }
type d struct{ c *counter }

func (x *a) get(w http.ResponseWriter, r *http.Request) {
	if rand.Int() == 1 {
		x.c.add()
	}
}

func (x *b) get(w http.ResponseWriter, r *http.Request) {
	if rand.Int() == 2 {
		x.c.add()
	}
}

func (x *d) get(w http.ResponseWriter, r *http.Request) {
	if rand.Int() == 3 {
		x.c.add()
	}
}

func main() {
	c := &counter{}
	http.HandleFunc("/a", (&a{c}).get)
	http.HandleFunc("/b", (&b{c}).get)
	http.HandleFunc("/d", (&d{c}).get)
	http.ListenAndServe("", nil)
}
`}, "main")
	sum.Examine(nil, nil, func(*Program) {})
	p := Join([]*Summary{sum})
	p.RecordDoubts()
	if got := p.Races(map[string]bool{report.RuleRequestRace: true}); len(got) != 1 {
		t.Fatalf("got %d findings, want 1", len(got))
	}
	for _, line := range []int{18, 24, 30} {
		doubt := fmt.Sprintf("%smain.go:%d.", openDoubt, line)
		if !p.questions.byDoubt[doubt][askedAccess{fn: "(*main.counter).add"}] {
			t.Errorf("no question about the doubt %q", doubt)
		}
	}
}
