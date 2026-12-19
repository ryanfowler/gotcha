package leaks

import (
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// edge is a step from one block of a function to the next.
type edge = [2]*ssa.BasicBlock

// acquisition is a call that gives its caller something to release, such as
// an open file.
type acquisition struct {
	call  *ssa.Call
	value ssa.Value    // the thing to release
	err   *ssa.Extract // the error of the call, or nil if the code ignores it
	// unused is true if the code does not use the value.
	unused   bool
	releases []ssa.Instruction
	// nothing holds the edges after which there is nothing to release.
	nothing []edge
}

// leakingReturn returns a return of fn that the code can reach after the call
// succeeds, without a release. It returns nil if there is none, or if the code
// does not show that the call can succeed.
func (a acquisition) leakingReturn(fn *ssa.Function) (*ssa.Return, token.Pos) {
	// A deferred function that captures the variable also releases a value that
	// the variable gets later:
	//
	//	var f *os.File
	//	defer func() { if f != nil { f.Close() } }()
	//	f, err = os.Open(name)
	for _, r := range a.releases {
		if _, ok := r.(*ssa.Defer); ok && engine.MayPrecede(r, a.call, nil) {
			return nil, token.NoPos
		}
	}
	nothing := slices.Concat(a.nothing, nilCheckEdges(a.value, true), endlessEdges(fn))
	if a.err != nil {
		nothing = append(nothing, nilCheckEdges(a.err, false)...)
	}
	blocked := func(from, to *ssa.BasicBlock) bool { return slices.Contains(nothing, edge{from, to}) }
	stop := func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		return ok && isNoReturnCall(call) || slices.Contains(a.releases, instr)
	}

	// The path must start where the call succeeded for certain: the code
	// ignores the error, or it examined the error or the value.
	var starts []ssa.Instruction
	if a.err == nil || a.unused {
		starts = []ssa.Instruction{a.call}
	} else {
		for _, e := range append(nilCheckEdges(a.err, true), nilCheckEdges(a.value, false)...) {
			if len(e[1].Instrs) == 0 || unreachableBlock(e[1]) || slices.Contains(starts, e[1].Instrs[0]) {
				continue
			}
			// The search does not examine its first instruction, which can be
			// the release.
			if stop(e[1].Instrs[0]) {
				continue
			}
			if engine.Reaches(a.call, e[1].Instrs[0], stop, blocked) {
				starts = append(starts, e[1].Instrs[0])
			}
		}
	}
	for _, b := range fn.Blocks {
		if unreachableBlock(b) {
			continue
		}
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if ok && slices.ContainsFunc(starts, func(s ssa.Instruction) bool { return engine.Reaches(s, ret, stop, blocked) }) {
			return ret, ret.Pos()
		}
	}
	return nil, token.NoPos
}

// endlessEdges returns the edges that end a loop over the channel of a ticker.
// No code closes such a channel, so the program does not take these edges.
func endlessEdges(fn *ssa.Function) []edge {
	var edges []edge
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			receive, ok := instr.(*ssa.UnOp)
			if !ok || receive.Op != token.ARROW || !receive.CommaOk {
				continue
			}
			switch ch := receive.X.(type) {
			case *ssa.Call:
				if callee := ch.Call.StaticCallee(); callee != nil && callee.RelString(nil) == "time.Tick" {
					edges = append(edges, closedEdges(receive)...)
				}
			case *ssa.UnOp:
				if field, ok := ch.X.(*ssa.FieldAddr); ok && types.TypeString(field.X.Type(), nil) == "*time.Ticker" {
					edges = append(edges, closedEdges(receive)...)
				}
			}
		}
	}
	return edges
}
