package outcome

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
// place where the defect cannot occur anymore. Next has the numbers of the next nodes.
type Node struct {
	Kind Kind
	End  bool
	Next []int
}

// Add appends a next step. isFirst tells that it is the first step of the kinds First, Loop, and Ends.
func (n *Node) Add(next int, isFirst bool) {
	if n.Next == nil {
		n.Next = make([]int, 0, 2)
	}
	n.Next = append(n.Next, next)
	if last := len(n.Next) - 1; isFirst && last > 0 && n.Kind != Any && n.Kind != All {
		n.Next[0], n.Next[last] = n.Next[last], n.Next[0]
	}
}

// isLoop reports whether the node has both steps of a loop.
func (n *Node) isLoop() bool { return (n.Kind == Loop || n.Kind == Ends) && len(n.Next) == 2 }

// Sure tells for each node if a run surely gets from it to an end.
func Sure(nodes []Node) []bool {
	// The nodes before n are befores[first[n]:first[n+1]].
	first := make([]int, len(nodes)+2)
	for i := range nodes {
		for _, next := range nodes[i].Next {
			first[next+2]++
		}
	}
	for n := 2; n < len(first); n++ {
		first[n] += first[n-1]
	}
	befores := make([]int, first[len(nodes)+1])
	for i := range nodes {
		for _, next := range nodes[i].Next {
			befores[first[next+1]] = i
			first[next+1]++
		}
	}
	work := make([]int, 0, len(nodes))
	// solve finds the least set of nodes for which holds is true.
	solve := func(holds func(n int, sure []bool) bool) []bool {
		sure := make([]bool, len(nodes))
		for n := range nodes {
			for work = append(work[:0], n); len(work) > 0; {
				n := work[len(work)-1]
				work = work[:len(work)-1]
				if !sure[n] && holds(n, sure) {
					sure[n] = true
					work = append(work, befores[first[n]:first[n+1]]...)
				}
			}
		}
		return sure
	}
	step := func(n int, sure []bool) bool {
		node := &nodes[n]
		if node.End || (node.Kind == Loop || node.Kind == First) && len(node.Next) == 2 {
			return node.End || sure[node.Next[0]]
		}
		all := node.Kind == All || node.Kind == Ends
		for _, next := range node.Next {
			if sure[next] != all {
				return sure[next]
			}
		}
		return all && len(node.Next) > 0
	}
	// A loop can end after some iterations if no iteration prevents the defect: from the start of an iteration, a run gets
	// to an end, or back to a loop for which the same is true. This set starts with all the loops, and becomes smaller.
	var loops []bool
	for n := range nodes {
		if nodes[n].isLoop() {
			if loops == nil {
				loops = make([]bool, len(nodes))
			}
			loops[n] = true
		}
	}
	if loops == nil {
		return solve(step)
	}
	for {
		iteration := solve(func(n int, sure []bool) bool { return loops[n] || step(n, sure) })
		sure := solve(func(n int, sure []bool) bool {
			if !loops[n] {
				return step(n, sure)
			}
			node := &nodes[n]
			return node.End || node.Kind == Loop && sure[node.Next[0]] || sure[node.Next[1]] && iteration[node.Next[0]]
		})
		stable := true
		for n, isLoop := range loops {
			if isLoop && !sure[n] {
				loops[n], stable = false, false
			}
		}
		if stable {
			return sure
		}
	}
}
