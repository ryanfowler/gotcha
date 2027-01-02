package engine

import (
	"fmt"
	"go/types"
	"runtime"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/tools/go/ssa"
)

// maxDepth is the number of function calls in progress at which a search has no end. The searches of real packages stay below 2000. Go
// stops the program at a stack of 1 GB, and no code can prevent that.
const maxDepth = 50_000

// depthInterval is the number of units of work between two examinations of the depth.
const depthInterval = 1 << 14

// A meter counts the work of all analyzers for one package.
type meter struct {
	prog       atomic.Pointer[ssa.Program] // atomic, because the packages that share an entry of quickMeters read it
	max, done  atomic.Int64
	stoppedIn  atomic.Pointer[ssa.Function] // nil if the work is below the limit
	soleStores sync.Map                     // ssa.Value to *ssa.Store (nil if none)
	paths      sync.Map                     // pathsKey to keptPaths
	instrOrder sync.Map                     // *ssa.BasicBlock to map[ssa.Instruction]int
	fieldsIDs  sync.Map                     // *types.Struct to string
	conds      sync.Map                     // *ssa.Function to []blockCond
}

var (
	meters sync.Map // *types.Package or *ssa.Program to *meter
	// quickMeters has most meters of meters, by the address of the program. The sync.Map alone makes a scan 2 % slower.
	quickMeters [1024]atomic.Pointer[meter]
)

func quickMeter(prog *ssa.Program) *atomic.Pointer[meter] {
	return &quickMeters[uintptr(unsafe.Pointer(prog))/unsafe.Sizeof(*prog)%uintptr(len(quickMeters))]
}

// LimitWork gives a limit to the analysis of pkg, before the analyzers start. A search that gets to the limit panics, and then also each other
// search of the package that continues its work. The caller must call end after the last search. end returns an error if the analysis got to
// the limit: no result of the package is then complete.
func LimitWork(pkg *types.Package, units int64) (end func() error) {
	m := new(meter)
	m.max.Store(units)
	meters.Store(pkg, m)
	return func() error {
		meters.Delete(pkg)
		m.forgetProgram()
		if fn := m.stoppedIn.Load(); fn != nil {
			return fmt.Errorf("the analysis needed too much work, and gotcha stopped it in the function %s. "+
				"This is not an error in your code, but the findings of this package are missing", fn)
		}
		return nil
	}
}

// forgetProgram ends the connection of m with its program. Without this, the program and all types that it uses stay in memory.
func (m *meter) forgetProgram() {
	if prog := m.prog.Load(); prog != nil {
		meters.Delete(prog)
		quickMeter(prog).CompareAndSwap(m, nil)
	}
}

// startMeter connects the program of pkg with the limit of LimitWork. If pkg has an earlier program, no search uses it any more; see
// noReturnResult.built.
func startMeter(prog *ssa.Program, pkg *types.Package) {
	if m, ok := meters.Load(pkg); ok {
		m := m.(*meter)
		m.forgetProgram()
		m.prog.Store(prog)
		meters.Store(prog, m)
		quickMeter(prog).Store(m)
	}
}

func meterOf(fn *ssa.Function) *meter {
	if fn == nil || fn.Prog == nil {
		return nil
	}
	m := quickMeter(fn.Prog).Load()
	if m != nil && m.prog.Load() == fn.Prog {
		return m
	}
	slow, ok := meters.Load(fn.Prog)
	if !ok {
		return nil
	}
	return slow.(*meter)
}

// Work counts units of work of a search in fn. It panics if the package of fn gets to the limit of LimitWork, or if the search has too many
// calls in progress. A search calls it, directly or with a helper such as [AnyInstr], in each part that possibly occurs again without an end.
// The count does not depend on the speed of the computer. It can differ a little between two runs, because analyzers work at the same time.
func Work(fn *ssa.Function, units int) {
	m := meterOf(fn)
	if m == nil {
		return
	}
	done := m.done.Add(int64(units))
	before := done - int64(units)
	if done > m.max.Load() || done/depthInterval != before/depthInterval && isTooDeep() {
		m.stoppedIn.CompareAndSwap(nil, fn)
		m.max.Store(0) // stops the other analyzers
		panic("the analysis needs too much work")
	}
}

// Repeat calls update for each function, in the given order, again and again until no call changes a result. update reports whether it changed
// the result about fn. It is for results about functions that depend on each other: a function can use one that comes later, or itself. The
// results must have an order in which each change goes in the same direction, or the search has no end. Each call counts as work.
func Repeat(funcs []*ssa.Function, update func(fn *ssa.Function) (changed bool)) {
	for changed := true; changed; {
		changed = false
		for _, fn := range funcs {
			Work(fn, 1+len(fn.Blocks))
			changed = update(fn) || changed
		}
	}
}

func isTooDeep() bool {
	var caller [1]uintptr
	return runtime.Callers(maxDepth, caller[:]) > 0
}
