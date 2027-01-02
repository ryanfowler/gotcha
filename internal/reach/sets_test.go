package reach

import (
	"slices"
	"testing"
)

// TestSetsOfLiteral checks that the places that a function sets include those of its literals, in each run of gotcha.
func TestSetsOfLiteral(t *testing.T) {
	t.Parallel()
	for range 10 { // the order of a map is different in each run
		sum := analyzeSummary(t, map[string]string{"main/main.go": `package main

type state struct{ on, off, late bool }

func work(s *state) {}

func outer(s *state) {
	s.on = true
	func() {
		s.off = true
		go work(s)
	}()
	go func() { s.late = true }()
}

func main() { outer(&state{}) }
`}, "main")
		if got, want := sum.Sets["main.outer"], []string{"main.state.off", "main.state.on"}; !slices.Equal(got, want) {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
}
