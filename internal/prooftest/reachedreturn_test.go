package prooftest

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
)

// TestReachedReturn checks that a finding names the return statement of its proof, and that an assumption is about a condition that the way to
// this statement needs. No run gets to the first return after flip, but gotcha does not know this.
func TestReachedReturn(t *testing.T) {
	t.Parallel()
	const start = `package demo

import "sync"

type S struct {
	mu   sync.Mutex
	on   bool
	n    int
	list []int
}

func New(list []int) *S { return &S{list: list} }

func (s *S) flip() { s.on = !s.on }

func (s *S) isBusy() bool { return len(s.list) > 0 }

func (s *S) add() { s.n++ }

func (s *S) Run(ok bool) int {
`
	for _, tc := range []struct {
		name, rule, code string
		want             []string // for each finding, the lines of its returns or its second access, and its assumptions
	}{
		{"lock on the two sides", "missing-unlock", `	s.mu.Lock()
	if s.on {
		s.flip()
		if s.on {
			return 0
		}
	} else {
		s.flip()
		if !s.on {
			return 1
		}
	}
	s.mu.Unlock()
	return 2
}
`, []string{
			"25: The condition at demo.go:24 can be true at this time.",
			"30: The condition at demo.go:29 can be true at this time.",
		}},
		{"lock with a sure return", "missing-unlock", `	s.mu.Lock()
	if s.on {
		s.flip()
		if s.on {
			return 0
		}
	}
	if ok {
		return 1
	}
	s.mu.Unlock()
	return 2
}
`, []string{"25: The condition at demo.go:24 can be true at this time.", "29: "}},
		{"goroutine and one of two returns", "goroutine-leak", `	ch := make(chan int)
	go func() { ch <- 1 }()
	if s.on {
		s.flip()
		if s.on {
			return 0
		}
	}
	if ok {
		return 1
	}
	return <-ch
}
`, []string{"26 30: "}},
		{"goroutine with a sure return", "goroutine-leak", `	ch := make(chan int)
	go func() { ch <- 1 }()
	if ok {
		if s.on {
			s.flip()
			if s.on {
				return 0
			}
		}
		return <-ch
	}
	return 1
}
`, []string{"32: "}},
		{"counted sends", "goroutine-leak", `	ch := make(chan int, 1)
	go func() { ch <- 1; ch <- 2 }()
	if ok {
		if s.on {
			s.flip()
			if s.on {
				return 0
			}
		}
		return <-ch + <-ch
	}
	return 1
}
`, []string{"32: "}},
		{"race after a condition with two ways", "goroutine-race", `	if s.isBusy() {
		println("before")
	}
	go s.add()
	if s.isBusy() {
		println("after")
	}
	s.n++
	return 0
}
`, []string{"28: "}},
		{"race after a condition with one way", "goroutine-race", `	if s.isBusy() {
		println("before")
	}
	go s.add()
	if s.isBusy() {
		return 1
	}
	s.n++
	return 0
}
`, []string{"28: The condition at demo.go:25 can be false at this time."}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := clitest.WriteModule(t, map[string]string{"demo.go": start + tc.code})
			var got []string
			for _, f := range clitest.JSONReportIn(t, dir, "--enable="+tc.rule, "./...").Findings {
				var lines []string
				for _, e := range f.Evidence {
					if strings.Contains(e.Label, "return") || strings.Contains(e.Label, "after the goroutine starts") {
						lines = append(lines, fmt.Sprint(e.Line))
					}
				}
				got = append(got, strings.Join(lines, " ")+": "+strings.Join(f.Assumptions, " "))
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}
