package races

import (
	"fmt"
	"go/token"
	"go/types"
	"maps"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

type globalAccess struct {
	fn      *ssa.Function
	instr   ssa.Instruction
	pos     token.Pos
	write   bool
	mayLock bool
}

// checkAtomicGlobals implements mixed-atomic-access for package-level
// variables of atomic word types.
func (c *checker) checkAtomicGlobals() {
	atomics := make(map[*ssa.Global][]globalAccess)
	plain := make(map[*ssa.Global][]globalAccess)
	for _, fn := range c.prog.Funcs {
		if fn.Signature.Recv() == nil && (fn.Name() == "init" || strings.HasPrefix(fn.Name(), "init#")) {
			continue
		}
		fi := c.locks[fn]
		if fi != nil && fi.Entry.Once {
			continue
		}
		info := c.infos[fn]
		var held map[ssa.Instruction]heldLocks
		entryLock := fi != nil && (len(fi.Entry.Locks) > 0 || len(fi.Entry.Maybe) > 0 || fi.Entry.Unknown || fi.Opaque)
		mayLockAt := func(instr ssa.Instruction) bool {
			if entryLock {
				return true
			}
			if held == nil {
				held = c.heldIn(fn)
			}
			return len(held[instr]) > 0
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if c.skip(engine.PosOf(instr)) {
					continue
				}
				switch x := instr.(type) {
				case *ssa.Call:
					callee := x.Call.StaticCallee()
					if callee == nil || callee.Signature.Recv() != nil || len(x.Call.Args) == 0 ||
						callee.Object() == nil || callee.Object().Pkg() == nil || callee.Object().Pkg().Path() != "sync/atomic" {
						continue
					}
					arg := x.Call.Args[0]
					if ct, ok := arg.(*ssa.ChangeType); ok {
						arg = ct.X
					}
					g, ok := arg.(*ssa.Global)
					if !ok || g.Pkg != c.prog.SSA.Pkg {
						continue
					}
					ptr, ok := g.Type().Underlying().(*types.Pointer)
					if !ok || !isWord(ptr.Elem()) {
						continue
					}
					atomics[g] = append(atomics[g], globalAccess{
						fn: fn, instr: instr, pos: engine.PosOf(instr),
						write:   !strings.HasPrefix(callee.Name(), "Load"),
						mayLock: mayLockAt(instr),
					})
				case *ssa.Store:
					g, ok := x.Addr.(*ssa.Global)
					if !ok || g.Pkg != c.prog.SSA.Pkg || (info != nil && info.PrivateAt(g, instr)) {
						continue
					}
					ptr, ok := g.Type().Underlying().(*types.Pointer)
					if !ok || !isWord(ptr.Elem()) {
						continue
					}
					plain[g] = append(plain[g], globalAccess{
						fn: fn, instr: instr, pos: engine.PosOf(instr),
						write:   true,
						mayLock: mayLockAt(instr),
					})
				case *ssa.UnOp:
					if x.Op != token.MUL {
						continue
					}
					g, ok := x.X.(*ssa.Global)
					if !ok || g.Pkg != c.prog.SSA.Pkg || (info != nil && info.PrivateAt(g, instr)) {
						continue
					}
					ptr, ok := g.Type().Underlying().(*types.Pointer)
					if !ok || !isWord(ptr.Elem()) {
						continue
					}
					plain[g] = append(plain[g], globalAccess{
						fn: fn, instr: instr, pos: engine.PosOf(instr),
						write:   false,
						mayLock: mayLockAt(instr),
					})
				}
			}
		}
	}
	globals := slices.SortedFunc(maps.Keys(atomics), func(a, b *ssa.Global) int {
		return c.before(atomics[a][0].pos, atomics[b][0].pos)
	})
	verb := func(write bool) string {
		if write {
			return "written"
		}
		return "read"
	}
	for _, g := range globals {
		if len(plain[g]) == 0 {
			continue
		}
		sortBy(c, atomics[g], func(a globalAccess) token.Pos { return a.pos })
		// When a load and a store share one position (e.g. g++), process
		// the write first so the finding reports the write and can be fixed.
		slices.SortStableFunc(plain[g], func(a, b globalAccess) int {
			if cmpPos := c.before(a.pos, b.pos); cmpPos != 0 {
				return cmpPos
			}
			if a.write != b.write {
				if a.write {
					return -1
				}
				return 1
			}
			return 0
		})
		elemType := g.Type().Underlying().(*types.Pointer).Elem()
		for _, p := range plain[g] {
			if c.hasPrecedingSignal(p.fn, p.instr) {
				c.traceAt(p.pos, "mixed-atomic-access: %s silent (preceding signal)", g.Name())
				continue
			}
			reported := false
			hasWrite := p.write
			for _, a := range atomics[g] {
				if a.write {
					hasWrite = true
				}
				if (!p.write && !a.write) || (p.mayLock && a.mayLock) {
					continue
				}
				fixes := c.mixedAtomicFix(p.pos, g.Object(), elemType, p.write)
				c.emitClaim(p.fn, report.RuleMixedAtomic, p.pos, g.Name(), fmt.Sprintf("%s is accessed with and without sync/atomic", g.Name()),
					fmt.Sprintf("variable %s is %s without sync/atomic, but it is %s atomically at %s; use sync/atomic for every access, or the type atomic.%s",
						g.Name(), verb(p.write), verb(a.write), c.at(a.pos), atomicType(elemType)),
					[]report.Evidence{
						{Pos: a.pos, Label: fmt.Sprintf("%s %s atomically", g.Name(), verb(a.write)), Kind: report.StepConflict},
						{Pos: p.pos, Label: fmt.Sprintf("%s %s without sync/atomic", g.Name(), verb(p.write)), Kind: report.StepConflict},
					}, fixes, c.globalClaim(g, p, atomics[g], plain[g]))
				reported = true
				break
			}
			if !reported {
				if !hasWrite {
					c.traceAt(p.pos, "mixed-atomic-access: %s silent (read-only)", g.Name())
				} else {
					c.traceAt(p.pos, "mixed-atomic-access: %s silent (possible common lock)", g.Name())
				}
			}
		}
	}
}

// globalClaim is like mixedClaim, for the package variable g.
func (c *checker) globalClaim(g *ssa.Global, p globalAccess, atomics, plain []globalAccess) *claim.Claim {
	object := claim.Object{Global: g.RelString(nil)}
	about := &claim.Claim{Use: claim.Access{Place: claim.Place{Func: claim.FuncID(p.fn), Object: object}, Write: p.write, Ordered: c.prog.WaitsBefore(p.instr)}}
	for _, a := range slices.Concat(atomics, plain) {
		if a.write {
			about.Writers = append(about.Writers, claim.FuncID(a.fn))
		}
	}
	for _, a := range atomics {
		if a.write && !(p.mayLock && a.mayLock) {
			about.Changes = append(about.Changes, claim.Access{Place: claim.Place{Func: claim.FuncID(a.fn), Object: object}, Write: true, Atomic: true})
		}
	}
	if len(about.Changes) == 0 {
		return nil
	}
	return about
}
