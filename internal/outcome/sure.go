package outcome

import "slices"

// Kind tells who selects the next step of a path.
type Kind int

const (
	// Any: a run exists for each of the next steps.
	Any Kind = iota
	// All: the values of the program select the next step, and possibly they always select the same one.
	All
	// First: a run exists for the first step, but possibly not for the second one.
	First
	// Loop: the first step starts an iteration of a loop, and the second one ends the loop. A run exists that starts an
	// iteration, and each run ends the loop. Possibly, no run ends the loop without an iteration.
	Loop
	// Ends is Loop for a loop that possibly never has an iteration, because the code examined the elements before it.
	Ends
)

// Node is a place on a path. End is true if the defect occurs there. A node without a next step and with End == false is a
// place where the defect cannot occur anymore.
type Node[N comparable] struct {
	Kind Kind
	End  bool
	Next []N
}

// Add appends a next step. isFirst tells that it is the first step of the kinds First, Loop, and Ends.
func (n *Node[N]) Add(next N, isFirst bool) {
	n.Next = append(n.Next, next)
	if isFirst && (n.Kind == First || n.Kind == Loop || n.Kind == Ends) {
		slices.Reverse(n.Next)
	}
}

// Sure returns the nodes from which a run surely gets to an end.
func Sure[N comparable](nodes map[N]*Node[N]) map[N]bool {
	before := make(map[N][]N)
	for n, node := range nodes {
		for _, next := range node.Next {
			before[next] = append(before[next], n)
		}
	}
	// solve finds the least set of nodes for which holds is true.
	solve := func(holds func(node *Node[N], n N, sure map[N]bool) bool) map[N]bool {
		sure := make(map[N]bool)
		var work []N
		for n := range nodes {
			work = append(work, n)
		}
		for len(work) > 0 {
			n := work[len(work)-1]
			work = work[:len(work)-1]
			if !sure[n] && nodes[n] != nil && holds(nodes[n], n, sure) {
				sure[n] = true
				work = append(work, before[n]...)
			}
		}
		return sure
	}
	step := func(node *Node[N], sure map[N]bool) bool {
		if node.End || (node.Kind == Loop || node.Kind == First) && len(node.Next) == 2 {
			return node.End || sure[node.Next[0]]
		}
		for _, next := range node.Next {
			if sure[next] != (node.Kind == All || node.Kind == Ends) {
				return sure[next]
			}
		}
		return (node.Kind == All || node.Kind == Ends) && len(node.Next) > 0
	}
	// A loop can end after some iterations if no iteration prevents the defect: from the start of an iteration, a run gets
	// to an end, or back to a loop for which the same is true. This set starts with all the loops, and becomes smaller.
	loops := make(map[N]bool)
	for n, node := range nodes {
		if (node.Kind == Loop || node.Kind == Ends) && len(node.Next) == 2 {
			loops[n] = true
		}
	}
	for {
		iteration := solve(func(node *Node[N], n N, sure map[N]bool) bool { return loops[n] || step(node, sure) })
		sure := solve(func(node *Node[N], n N, sure map[N]bool) bool {
			if !loops[n] {
				return step(node, sure)
			}
			return node.End || node.Kind == Loop && sure[node.Next[0]] || sure[node.Next[1]] && iteration[node.Next[0]]
		})
		stable := true
		for n := range loops {
			if !sure[n] {
				delete(loops, n)
				stable = false
			}
		}
		if stable {
			return sure
		}
	}
}
