package inspect

import "testing"

func TestLoopsThatStart(t *testing.T) {
	t.Parallel()
	c := newTestChecker(t, `
func start()
func outside()

func workers(n int) { outside(); for range n { start() } }
func nested(n int) { outside(); for range n { for range n { start() } } }
func sometimes(n int) { outside(); for i := range n { if i > 1 { start() } } }
func within(n int) { for range n { outside(); start() } }
`)
	for name, want := range map[string]int{"workers": 1, "nested": 1, "sometimes": 0, "within": 0} {
		fn := c.function(t, name)
		if got := loopsThatStart(callOf(t, fn, "start"), callOf(t, fn, "outside")); len(got) != want {
			t.Errorf("%s: got %d loops, want %d", name, len(got), want)
		}
	}
}
