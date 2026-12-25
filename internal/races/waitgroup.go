package races

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// wgDoneRacesWithAddAfterGo reports whether wg.Done (x) inside goroutine g
// can run before wg.Add (y) in the starter function s.fn, causing a negative
// WaitGroup counter panic.
func (c *checker) wgDoneRacesWithAddAfterGo(s *summary, g spawn, x, y access) bool {
	if !y.write || x.maybe || engine.Excluded(y.at.Block()) {
		return false
	}
	if _, isGo := g.at.(*ssa.Go); !isGo {
		return false
	}
	if x.loc.Path == "" {
		alloc, ok := x.loc.Root.(*ssa.Alloc)
		if !ok || alloc.Parent() != s.fn {
			return false
		}
		info := c.inspectLocalWG(s.fn, alloc)
		if !info.ok || info.hasGoAdd || info.hasNonStarterSyncAdd {
			return false
		}
		if !info.noAddBeforeGo(s.fn, g.at) {
			return false
		}
		if !info.isFirstAdd(s.fn, y.at) {
			return false
		}
		return c.racesWithStarter(s, g, x, y) == racy
	}
	return c.fieldWGDoneRacesWithAddAfterGo(s, g, x, y)
}

// noAddBeforeGo reports whether none of info.starterAdds can execute on any
// path from starter's entry block to goInstr without passing through goInstr.
func (info *localWGInfo) noAddBeforeGo(starter *ssa.Function, goInstr ssa.Instruction) bool {
	if info.noAddBefore == nil {
		info.noAddBefore = make(map[ssa.Instruction]bool)
	}
	if res, cached := info.noAddBefore[goInstr]; cached {
		return res
	}
	res := computeNoAddBeforeGo(starter, info.starterAdds, goInstr)
	info.noAddBefore[goInstr] = res
	return res
}

func computeNoAddBeforeGo(starter *ssa.Function, starterAdds []ssa.Instruction, goInstr ssa.Instruction) bool {
	if len(starter.Blocks) == 0 {
		return false
	}
	addSet := make(map[ssa.Instruction]bool, len(starterAdds))
	for _, a := range starterAdds {
		addSet[a] = true
	}
	goBlock := goInstr.Block()
	seen := make([]bool, len(starter.Blocks))
	work := []*ssa.BasicBlock{starter.Blocks[0]}
	seen[starter.Blocks[0].Index] = true
	for len(work) > 0 {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		for _, instr := range b.Instrs {
			if instr == goInstr {
				break
			}
			if addSet[instr] {
				return false
			}
		}
		if b == goBlock {
			continue
		}
		for _, succ := range b.Succs {
			if !seen[succ.Index] {
				seen[succ.Index] = true
				work = append(work, succ)
			}
		}
	}
	return true
}

// isFirstAdd reports whether y is a starter Add that no other starter Add can
// precede on any path in starter.
func (info *localWGInfo) isFirstAdd(starter *ssa.Function, y ssa.Instruction) bool {
	if info.firstAdds == nil {
		info.firstAdds = computeFirstAdds(starter, info.starterAdds)
	}
	return info.firstAdds[y]
}

// computeFirstAdds returns the subset of starterAdds that no other Add in
// starterAdds can precede. Uses an O(V+E) forward propagation over starter's CFG.
func computeFirstAdds(starter *ssa.Function, starterAdds []ssa.Instruction) map[ssa.Instruction]bool {
	res := make(map[ssa.Instruction]bool, len(starterAdds))
	if len(starterAdds) == 0 {
		return res
	}
	if len(starterAdds) == 1 {
		res[starterAdds[0]] = true
		return res
	}
	addSet := make(map[ssa.Instruction]bool, len(starterAdds))
	for _, a := range starterAdds {
		addSet[a] = true
	}
	n := len(starter.Blocks)
	firstInBlock := make([]ssa.Instruction, n)
	countInBlock := make([]int, n)
	for _, b := range starter.Blocks {
		for _, instr := range b.Instrs {
			if addSet[instr] {
				if countInBlock[b.Index] == 0 {
					firstInBlock[b.Index] = instr
				}
				countInBlock[b.Index]++
			}
		}
	}

	// Propagate which distinct Add(s) can reach each block's entry.
	// nil = none, multi = >=2 distinct Adds, otherwise the single reaching Add.
	var multi = new(ssa.Alloc) // unique sentinel ssa.Instruction
	inSrc := make([]ssa.Instruction, n)
	work := make([]*ssa.BasicBlock, 0, len(starterAdds))
	push := func(succ *ssa.BasicBlock, src ssa.Instruction) {
		cur := inSrc[succ.Index]
		if cur == multi || cur == src {
			return
		}
		if cur == nil {
			inSrc[succ.Index] = src
		} else {
			inSrc[succ.Index] = multi
		}
		work = append(work, succ)
	}
	for _, b := range starter.Blocks {
		if countInBlock[b.Index] == 0 {
			continue
		}
		src := firstInBlock[b.Index]
		if countInBlock[b.Index] > 1 {
			src = multi
		}
		for _, succ := range b.Succs {
			push(succ, src)
		}
	}
	for len(work) > 0 {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		src := inSrc[b.Index]
		for _, succ := range b.Succs {
			push(succ, src)
		}
	}
	for _, a := range starterAdds {
		idx := a.Block().Index
		if firstInBlock[idx] == a && (inSrc[idx] == nil || inSrc[idx] == a) {
			res[a] = true
		}
	}
	return res
}

// wgAddRacesWithWait reports whether wg.Add (x) inside goroutine g can race
// with wg.Wait (y) in the starter function s.fn. To guarantee zero false
// positives, g.at must be a direct go statement in s.fn, and wg must be a
// closed-world local WaitGroup (or closed-world unexported struct-field
// WaitGroup) with no wg.Go and no synchronous wg.Add outside the goroutines.
func (c *checker) wgAddRacesWithWait(s *summary, g spawn, x, y access) bool {
	if !x.write || y.write || x.maybe {
		return false
	}
	if _, isGo := g.at.(*ssa.Go); !isGo {
		return false
	}
	if x.loc.Path == "" {
		alloc, ok := x.loc.Root.(*ssa.Alloc)
		if !ok || alloc.Parent() != s.fn {
			return false
		}
		info := c.inspectLocalWG(s.fn, alloc)
		if !info.ok || len(info.starterAdds) > 0 || info.hasNonStarterSyncAdd {
			return false
		}
		return c.racesWithStarter(s, g, x, y) == racy
	}
	return c.fieldWGAddRacesWithWait(s, g, x, y)
}

type fieldWGInfo struct {
	escaped     bool
	hasSyncAdd  bool
	addsByFunc  map[*ssa.Function][]ssa.Instruction
	noAddBefore map[ssa.Instruction]bool
	firstAdds   map[ssa.Instruction]bool
}

func (c *checker) fieldWGAddRacesWithWait(s *summary, g spawn, x, y access) bool {
	if len(y.calls) != 0 || strings.ContainsRune(x.loc.Path, '[') {
		return false
	}
	fk, ok := waitGroupFieldKey(y.at)
	if !ok {
		return false
	}
	info := c.inspectFieldWGs()[fk]
	if info == nil || info.escaped || info.hasSyncAdd {
		return false
	}
	return c.racesWithStarter(s, g, x, y) == racy
}

func (c *checker) fieldWGDoneRacesWithAddAfterGo(s *summary, g spawn, x, y access) bool {
	if len(y.calls) != 0 || strings.ContainsRune(x.loc.Path, '[') {
		return false
	}
	fk, ok := waitGroupFieldKey(y.at)
	if !ok {
		return false
	}
	info := c.inspectFieldWGs()[fk]
	if info == nil || info.escaped || len(info.addsByFunc) != 1 {
		return false
	}
	starterAdds := info.addsByFunc[s.fn]
	if len(starterAdds) == 0 {
		return false
	}
	if info.noAddBefore == nil {
		info.noAddBefore = make(map[ssa.Instruction]bool)
	}
	noBefore, cached := info.noAddBefore[g.at]
	if !cached {
		noBefore = computeNoAddBeforeGo(s.fn, starterAdds, g.at)
		if noBefore {
			// A struct field retains its counter across calls, so an earlier
			// call to s.fn could have taken a different branch to prime s.wg.
			// Require every Add in s.fn to be reachable from g.at.
			for _, a := range starterAdds {
				if !engine.MayPrecede(g.at, a, nil) {
					noBefore = false
					break
				}
			}
		}
		info.noAddBefore[g.at] = noBefore
	}
	if !noBefore {
		return false
	}
	if info.firstAdds == nil {
		info.firstAdds = computeFirstAdds(s.fn, starterAdds)
	}
	if !info.firstAdds[y.at] {
		return false
	}
	return c.racesWithStarter(s, g, x, y) == racy
}

// waitGroupFieldKey returns the FieldKey of an unexported non-pointer
// sync.WaitGroup struct field accessed by a WaitGroup method call/defer.
func waitGroupFieldKey(instr ssa.Instruction) (engine.FieldKey, bool) {
	call, ok := instr.(ssa.CallInstruction)
	if !ok || call.Common().IsInvoke() || len(call.Common().Args) == 0 {
		return engine.FieldKey{}, false
	}
	v := call.Common().Args[0]
	for {
		ct, ok := v.(*ssa.ChangeType)
		if !ok {
			break
		}
		v = ct.X
	}
	fa, ok := v.(*ssa.FieldAddr)
	if !ok || !isWaitGroupPtrType(fa.Type()) {
		return engine.FieldKey{}, false
	}
	fk, ok := engine.ResolveFieldKey(fa)
	if !ok || token.IsExported(fk.FieldName) || strings.ContainsRune(fk.FieldName, '.') {
		return engine.FieldKey{}, false
	}
	return fk, true
}

func isWaitGroupPtrType(t types.Type) bool {
	ptr, ok := t.Underlying().(*types.Pointer)
	if !ok {
		return false
	}
	named, ok := types.Unalias(ptr.Elem()).(*types.Named)
	return ok && named.Obj() != nil && named.Obj().Pkg() != nil &&
		named.Obj().Pkg().Path() == "sync" && named.Obj().Name() == "WaitGroup"
}

// inspectFieldWGs lazily builds closed-world usage summaries for all
// unexported non-pointer sync.WaitGroup struct fields in the package.
func (c *checker) inspectFieldWGs() map[engine.FieldKey]*fieldWGInfo {
	if c.fieldWGs != nil {
		return c.fieldWGs
	}
	c.fieldWGs = make(map[engine.FieldKey]*fieldWGInfo)
	get := func(fk engine.FieldKey) *fieldWGInfo {
		info := c.fieldWGs[fk]
		if info == nil {
			info = &fieldWGInfo{}
			c.fieldWGs[fk] = info
		}
		return info
	}
	onlyGoNamed := c.computeOnlyGoNamedFuncs()
	for _, fn := range c.prog.Funcs {
		if len(fn.Blocks) == 0 {
			continue
		}
		onlyGo := isOnlyGoClosure(fn) || onlyGoNamed[fn]
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				fa, ok := instr.(*ssa.FieldAddr)
				if !ok || !isWaitGroupPtrType(fa.Type()) {
					continue
				}
				fk, ok := engine.ResolveFieldKey(fa)
				if !ok || token.IsExported(fk.FieldName) || strings.ContainsRune(fk.FieldName, '.') {
					continue
				}
				info := get(fk)
				if info.escaped {
					continue
				}
				if fa.Referrers() == nil {
					continue
				}
				for _, ref := range *fa.Referrers() {
					switch r := ref.(type) {
					case *ssa.DebugRef:
					case *ssa.Call, *ssa.Defer:
						common := r.(ssa.CallInstruction).Common()
						if common.IsInvoke() || len(common.Args) == 0 || common.Args[0] != fa {
							info.escaped = true
							continue
						}
						callee := common.StaticCallee()
						if callee == nil {
							info.escaped = true
							continue
						}
						m, ok := callee.Object().(*types.Func)
						if !ok || !isWaitGroupMethod(m) {
							info.escaped = true
							continue
						}
						switch m.Name() {
						case "Wait", "Done":
						case "Add":
							if !isNegativeConstAdd(common) {
								if info.addsByFunc == nil {
									info.addsByFunc = make(map[*ssa.Function][]ssa.Instruction)
								}
								info.addsByFunc[fn] = append(info.addsByFunc[fn], r)
								if !onlyGo {
									info.hasSyncAdd = true
								}
							}
						default: // including "Go"
							info.escaped = true
						}
					default:
						info.escaped = true
					}
				}
			}
		}
	}
	return c.fieldWGs
}

// computeOnlyGoNamedFuncs returns the set of unexported package-level
// functions and methods whose every source reference in the package is the
// callee of a go statement (never called synchronously, deferred, taken as a
// function/method value or expression, referenced in a global initializer,
// matching any interface method in the package, or marked with //go:linkname
// or //export).
func (c *checker) computeOnlyGoNamedFuncs() map[*ssa.Function]bool {
	goCalleeIdents := make(map[*ast.Ident]bool)
	directiveNames := make(map[string]bool)
	for _, file := range c.pass.Files {
		for _, cg := range file.Comments {
			for _, cm := range cg.List {
				text := cm.Text
				if strings.HasPrefix(text, "//go:linkname ") || strings.HasPrefix(text, "//export ") {
					fields := strings.Fields(text)
					if len(fields) >= 2 {
						directiveNames[fields[1]] = true
					}
				}
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			gs, ok := n.(*ast.GoStmt)
			if !ok {
				return true
			}
			switch fun := ast.Unparen(gs.Call.Fun).(type) {
			case *ast.Ident:
				goCalleeIdents[fun] = true
			case *ast.SelectorExpr:
				goCalleeIdents[fun.Sel] = true
			}
			return true
		})
	}

	ifaceMethods := make(map[string]bool)
	recordIface := func(t types.Type) {
		if t == nil {
			return
		}
		if iface, ok := t.Underlying().(*types.Interface); ok {
			for i := range iface.NumMethods() {
				ifaceMethods[iface.Method(i).Name()] = true
			}
		}
	}
	for _, tv := range c.pass.TypesInfo.Types {
		recordIface(tv.Type)
	}
	for _, obj := range c.pass.TypesInfo.Defs {
		if tn, ok := obj.(*types.TypeName); ok {
			recordIface(tn.Type())
		}
	}

	goUsed := make(map[*types.Func]bool)
	nonGoUsed := make(map[*types.Func]bool)
	for id, obj := range c.pass.TypesInfo.Uses {
		fnObj, ok := obj.(*types.Func)
		if !ok || fnObj.Pkg() != c.pass.Pkg {
			continue
		}
		orig := fnObj.Origin()
		if orig.Exported() {
			continue
		}
		if goCalleeIdents[id] {
			goUsed[orig] = true
		} else {
			nonGoUsed[orig] = true
		}
	}

	res := make(map[*ssa.Function]bool)
	for _, fn := range c.prog.Funcs {
		if fn.Parent() != nil || fn.Synthetic != "" || fn.Origin() != nil {
			continue
		}
		obj, ok := fn.Object().(*types.Func)
		if !ok || obj == nil || obj.Exported() {
			continue
		}
		orig := obj.Origin()
		if !goUsed[orig] || nonGoUsed[orig] || directiveNames[orig.Name()] {
			continue
		}
		if fn.Signature.Recv() != nil && ifaceMethods[orig.Name()] {
			continue
		}
		res[fn] = true
	}
	return res
}

// isOnlyGoClosure reports whether closure fn is only ever launched via a go
// statement (never called synchronously, deferred, stored, or passed as an arg).
func isOnlyGoClosure(fn *ssa.Function) bool {
	if fn.Parent() == nil || fn.Referrers() == nil {
		return false
	}
	foundGo := false
	checkRefs := func(v ssa.Value) bool {
		if v.Referrers() == nil {
			return false
		}
		for _, ref := range *v.Referrers() {
			switch r := ref.(type) {
			case *ssa.DebugRef:
			case *ssa.Go:
				if r.Call.Value == v {
					foundGo = true
					continue
				}
				return false
			default:
				return false
			}
		}
		return true
	}
	for _, ref := range *fn.Referrers() {
		switch r := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.MakeClosure:
			if !checkRefs(r) {
				return false
			}
		case *ssa.Go:
			if r.Call.Value == fn {
				foundGo = true
				continue
			}
			return false
		default:
			return false
		}
	}
	return foundGo
}

type localWGInfo struct {
	ok                   bool
	starterAdds          []ssa.Instruction        // non-negative Add calls in starter
	hasNonStarterSyncAdd bool                     // non-negative Add in a synchronous closure or helper
	hasGoAdd             bool                     // non-negative Add inside a spawned goroutine
	noAddBefore          map[ssa.Instruction]bool // cached noAddBeforeGo per go instruction
	firstAdds            map[ssa.Instruction]bool // cached starterAdds with no other preceding Add
}

// inspectLocalWG verifies that every use of the local WaitGroup alloc is a
// direct Add/Done/Wait (or capture/go-arg/local-helper call leading only to
// those), with no wg.Go anywhere, and classifies every non-negative Add by
// whether it runs synchronously or inside a spawned goroutine.
func (c *checker) inspectLocalWG(starter *ssa.Function, alloc *ssa.Alloc) *localWGInfo {
	if c.localWGs == nil {
		c.localWGs = make(map[*ssa.Alloc]*localWGInfo)
	}
	if cached, ok := c.localWGs[alloc]; ok {
		return cached
	}
	info := &localWGInfo{}
	c.localWGs[alloc] = info
	type visitKey struct {
		v    ssa.Value
		inGo bool
	}
	seen := make(map[visitKey]bool)
	var visit func(v ssa.Value, inGo bool) bool
	visit = func(v ssa.Value, inGo bool) bool {
		k := visitKey{v: v, inGo: inGo}
		if seen[k] {
			return true
		}
		seen[k] = true
		if v.Referrers() == nil {
			return false
		}
		for _, ref := range *v.Referrers() {
			switch r := ref.(type) {
			case *ssa.DebugRef, *ssa.BinOp:
			case *ssa.ChangeType:
				if !visit(r, inGo) {
					return false
				}
			case *ssa.UnOp:
				if !isLoad(r) || !visit(r, inGo) {
					return false
				}
			case *ssa.Store:
				if r.Addr == v {
					continue
				}
				if val, sole := engine.SoleValue(r.Addr); sole && val == v {
					if !visit(r.Addr, inGo) {
						return false
					}
					continue
				}
				return false
			case *ssa.MakeClosure:
				fn, ok := r.Fn.(*ssa.Function)
				if !ok || !c.isLocal(fn) || r.Referrers() == nil {
					return false
				}
				var modes []bool
				for _, cref := range *r.Referrers() {
					switch cr := cref.(type) {
					case *ssa.DebugRef:
					case *ssa.Go:
						if cr.Call.Value != r {
							return false
						}
						modes = append(modes, true)
					case *ssa.Call, *ssa.Defer:
						if cr.(ssa.CallInstruction).Common().Value != r {
							return false
						}
						modes = append(modes, inGo)
					default:
						return false
					}
				}
				for i, b := range r.Bindings {
					if b != v {
						continue
					}
					if i >= len(fn.FreeVars) {
						return false
					}
					for _, childInGo := range modes {
						if !visit(fn.FreeVars[i], childInGo) {
							return false
						}
					}
				}
			case *ssa.Go:
				callee := r.Call.StaticCallee()
				if callee == nil || r.Call.IsInvoke() || !c.isLocal(callee) || len(r.Call.Args) != len(callee.Params) {
					return false
				}
				for i, arg := range r.Call.Args {
					if arg == v && !visit(callee.Params[i], true) {
						return false
					}
				}
			case *ssa.Call, *ssa.Defer:
				common := r.(ssa.CallInstruction).Common()
				callee := common.StaticCallee()
				if callee == nil || common.IsInvoke() {
					return false
				}
				if len(common.Args) > 0 && common.Args[0] == v {
					if m, ok := callee.Object().(*types.Func); ok && isWaitGroupMethod(m) {
						switch m.Name() {
						case "Wait", "Done":
							continue
						case "Add":
							if isNegativeConstAdd(common) {
								continue
							}
							if inGo {
								info.hasGoAdd = true
							} else if r.Parent() == starter {
								info.starterAdds = append(info.starterAdds, r)
							} else {
								info.hasNonStarterSyncAdd = true
							}
							continue
						default: // including "Go"
							return false
						}
					}
				}
				if !c.isLocal(callee) || len(common.Args) != len(callee.Params) {
					return false
				}
				for i, arg := range common.Args {
					if arg == v && !visit(callee.Params[i], inGo) {
						return false
					}
				}
			default:
				return false
			}
		}
		return true
	}
	info.ok = visit(alloc, false)
	return info
}

func isNegativeConstAdd(common *ssa.CallCommon) bool {
	if len(common.Args) != 2 {
		return false
	}
	k, ok := common.Args[1].(*ssa.Const)
	if !ok || k.Value == nil {
		return false
	}
	n, exact := constant.Int64Val(k.Value)
	return exact && n < 0
}
