package engine

import (
	"sync/atomic"

	"golang.org/x/tools/go/ssa"
)

// The number of blocks of a function for which the results of blocksFrom are kept. In a smaller function, a new search is as fast. In a
// larger one, the results need too much memory.
const minKeptPaths, maxKeptPaths = 32, 1 << 13

// blockSet has one bit for the index of each block of a function.
type blockSet []uint64

func (s blockSet) has(b *ssa.BasicBlock) bool { return s[b.Index>>6]&(1<<(uint(b.Index)&63)) != 0 }

func (s blockSet) add(b *ssa.BasicBlock) { s[b.Index>>6] |= 1 << (uint(b.Index) & 63) }

// keptPaths has the results of blocksFrom for the blocks of one function. A result is nil before its first use.
type keptPaths []atomic.Pointer[blockSet]

type pathsKey struct {
	fn       *ssa.Function
	backward bool
}

// pathsOf returns the kept results for a function, or nil if its results are not kept. The analyzers ask for the paths between very many
// pairs of blocks. Thus the results stay until the end of the analysis of the package.
func pathsOf(fn *ssa.Function, backward bool) keptPaths {
	m := meterOf(fn)
	if m == nil || len(fn.Blocks) < minKeptPaths || len(fn.Blocks) > maxKeptPaths {
		return nil
	}
	key := pathsKey{fn, backward}
	kept, ok := m.paths.Load(key)
	if !ok {
		kept, _ = m.paths.LoadOrStore(key, make(keptPaths, len(fn.Blocks)))
	}
	return kept.(keptPaths)
}

// blocksFrom returns the blocks to which at least one control-flow edge leads from b. If backward is true, it returns the blocks from which
// at least one edge leads to b. The caller must not change the result.
func blocksFrom(b *ssa.BasicBlock, backward bool) blockSet {
	kept := pathsOf(b.Parent(), backward)
	if kept != nil {
		if known := kept[b.Index].Load(); known != nil {
			return *known
		}
	}
	found := make(blockSet, (len(b.Parent().Blocks)+63)/64)
	for work := []*ssa.BasicBlock{b}; len(work) > 0; {
		next := work[len(work)-1].Succs
		if backward {
			next = work[len(work)-1].Preds
		}
		work = work[:len(work)-1]
		for _, other := range next {
			if !found.has(other) {
				found.add(other)
				work = append(work, other)
			}
		}
	}
	if kept != nil {
		kept[b.Index].Store(&found)
	}
	return found
}

// leadsTo reports whether at least one control-flow edge leads from block from to block to.
func leadsTo(from, to *ssa.BasicBlock) bool {
	if pathsOf(from.Parent(), false) == nil {
		return BlockReaches(from, func(b *ssa.BasicBlock) bool { return b == to }) // can stop early
	}
	return blocksFrom(from, false).has(to)
}
