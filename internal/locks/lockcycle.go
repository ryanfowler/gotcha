package locks

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/ryanfowler/gotcha/internal/report"
)

// This file finds deadlocks of three or more goroutines. In
//
//	A before B, B before C, C before A
//
// no two places take the same two locks in opposite orders, but three goroutines
// can wait for each other.

const (
	// maxLockCycle is the largest number of locks in a cycle. The locks have the
	// names of their types, so a longer cycle is more often one of different
	// objects.
	maxLockCycle = 5
	// maxCycleSteps bounds the search in one package. The number of cycles can
	// grow exponentially with the number of locks.
	maxCycleSteps = 100_000
)

// checkLockCycles reports the cycles of three or more locks. byPair has the orders
// of each two locks. reported has the locks of the findings so far: a cycle with
// all the locks of one of them adds nothing to that finding.
func (ds *deadlockState) checkLockCycles(byPair map[lockPair][]*lockOrder, reported [][]string) {
	s := cycleSearch{next: make(map[string][]string), prev: make(map[string][]string), steps: maxCycleSteps}
	for k := range byPair {
		s.next[k.from] = append(s.next[k.from], k.to)
		s.prev[k.to] = append(s.prev[k.to], k.from)
	}
	for _, to := range s.next {
		slices.Sort(to)
	}
	starts := slices.Sorted(maps.Keys(s.next))
	for length := 3; length <= maxLockCycle; length++ {
		for _, start := range starts {
			s.cycles(start, length, func(locks []string) {
				if slices.ContainsFunc(reported, func(known []string) bool {
					return !slices.ContainsFunc(known, func(id string) bool { return !slices.Contains(locks, id) })
				}) {
					return
				}
				if orders := ds.blockingOrders(byPair, locks, nil, &s.steps); orders != nil {
					ds.reportCycle(orders)
					reported = append(reported, slices.Clone(locks))
				}
			})
		}
	}
}

// cycleSearch finds the cycles in the graph of the lock orders.
type cycleSearch struct {
	next, prev map[string][]string
	steps      int // the steps that are left
}

// cycles calls found for each cycle with length different locks. start is the
// smallest lock of these cycles and the first one of the list, so each cycle is
// found from one lock only. found must not keep the list.
func (s *cycleSearch) cycles(start string, length int, found func(locks []string)) {
	// back holds the number of orders from a lock to start. The search follows only
	// the locks from which it can get back in time.
	back := map[string]int{start: 0}
	for work := []string{start}; len(work) > 0; work = work[1:] {
		for _, from := range s.prev[work[0]] {
			if _, seen := back[from]; !seen && from > start && back[work[0]] < length-1 {
				back[from] = back[work[0]] + 1
				work = append(work, from)
			}
		}
	}
	path := []string{start}
	var visit func()
	visit = func() {
		for _, to := range s.next[path[len(path)-1]] {
			if s.steps--; s.steps < 0 {
				return
			}
			if to == start && len(path) == length {
				found(path)
			}
			if n, ok := back[to]; !ok || len(path)+n > length || slices.Contains(path, to) {
				continue
			}
			path = append(path, to)
			visit()
			path = path[:len(path)-1]
		}
	}
	visit()
}

// blockingOrders completes the list chosen with one order for each of the other
// locks, such that one goroutine at each order can wait for the next one, and the
// last one for the first. It returns nil if there is no such list.
func (ds *deadlockState) blockingOrders(byPair map[lockPair][]*lockOrder, locks []string, chosen []*lockOrder, steps *int) []*lockOrder {
	i, sched := len(chosen), ds.r.sched
	if i == len(locks) {
		return chosen
	}
	for _, o := range byPair[lockPair{locks[i], locks[(i+1)%len(locks)]}] {
		if *steps--; *steps < 0 {
			return nil
		}
		if i > 0 && !canWaitFor(sched, chosen[i-1], o) || i == len(locks)-1 && !canWaitFor(sched, o, chosen[0]) ||
			slices.ContainsFunc(chosen, func(other *lockOrder) bool { return !canRunTogether(sched, o, other) || ds.takeTurns(o, other) }) {
			continue
		}
		if all := ds.blockingOrders(byPair, locks, append(chosen[:i:i], o), steps); all != nil {
			return all
		}
	}
	return nil
}

// reportCycle reports the orders of a cycle at the last one of them.
func (ds *deadlockState) reportCycle(orders []*lockOrder) {
	last := orders[len(orders)-1]
	var names, steps []string
	var evidence []report.Evidence
	for _, o := range orders {
		names = append(names, o.from.name)
		if o != last {
			steps = append(steps, fmt.Sprintf("%s before %s at %s", o.from.name, o.to.name, ds.r.atPos(o.instr.Pos())))
		}
		evidence = append(evidence, o.evidence()...)
	}
	msg := fmt.Sprintf("lock %s is acquired %swhile holding %s, which completes a cycle of lock orders (%s); this can cause a deadlock",
		last.to.name, last.by(), last.from.name, strings.Join(steps, ", "))
	title := fmt.Sprintf("%s and %s are locked in a cycle of orders", strings.Join(names[:len(names)-1], ", "), names[len(names)-1])
	ds.emit(last.fn, report.RuleLockOrder, last.instr.Pos(), strings.Join(append(names, names[0]), "->"), title, msg, evidence)
}
