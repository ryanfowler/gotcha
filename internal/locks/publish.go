package locks

import (
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/report"
)

// pubUse records an access to a field or map of an object that was sent on or
// received from a shared channel.
type pubUse struct {
	fi      *lockset.FuncInfo
	instr   ssa.Instruction
	pos     token.Pos
	sendPos token.Pos // valid for producer accesses after a send
	write   bool
	point   lockset.Point
}

// checkPublished reports accesses to an object after sending a reference to it
// on a shared (struct-field or package-global) channel, when another function
// receives from the same channel and accesses the same field or map without a
// common lock, and at least one of the two accesses is a write.
//
// Like checkSnapshots, at most one producer access is reported per
// (channel, object type, field/map) key. Both direct *ssa.Send instructions
// and SendOnly *ssa.Select cases are tracked.
func (p *protection) checkPublished() {
	sent := make(map[string][]pubUse)
	recvd := make(map[string][]pubUse)

	for _, fi := range p.locks.Funcs {
		if p.generated[p.pass.Fset.File(fi.Fn.Pos())] {
			continue
		}
		if !p.cfg.IncludeTests && (p.inTestFile(fi.Fn.Pos()) || p.inTestHelper(fi.Fn.Pos())) {
			continue
		}
		// Collect sends of references on shared channels in fi.
		type sentObj struct {
			instr     ssa.Instruction
			pos       token.Pos
			caseBlock *ssa.BasicBlock // non-nil for *ssa.Select send cases
			ch        datum
			val       ssa.Value
		}
		var sends []sentObj
		for _, b := range fi.Fn.Blocks {
			for _, instr := range b.Instrs {
				switch s := instr.(type) {
				case *ssa.Send:
					val := unwrapSentRef(s.X)
					if val == nil || !isReference(val.Type()) {
						continue
					}
					if ch, ok := p.chanDatum(s.Chan); ok {
						sends = append(sends, sentObj{instr: s, pos: s.Pos(), ch: ch, val: val})
					}
				case *ssa.Select:
					for i, st := range s.States {
						if st.Dir != types.SendOnly || st.Send == nil {
							continue
						}
						val := unwrapSentRef(st.Send)
						if val == nil || !isReference(val.Type()) {
							continue
						}
						ch, ok := p.chanDatum(st.Chan)
						if !ok {
							continue
						}
						cb := selectCaseBlock(s, i)
						if cb == nil {
							continue
						}
						pos := st.Pos
						if !pos.IsValid() {
							pos = s.Pos()
						}
						sends = append(sends, sentObj{instr: s, pos: pos, caseBlock: cb, ch: ch, val: val})
					}
				}
			}
		}

		for _, b := range fi.Fn.Blocks {
			for _, instr := range b.Instrs {
				targets, write, pos := p.pubAccessOf(instr)
				if len(targets) == 0 {
					continue
				}
				point, ok := fi.PointAt(instr)
				if !ok {
					continue
				}
				for _, tgt := range targets {
					// Producer side: access to a sent reference (or inline nested
					// field of it) dominated by the send, with no intervening wait.
					if len(sends) > 0 {
						uBase, prefix := peelSentBase(tgt.base)
						for _, s := range sends {
							if uBase != s.val {
								continue
							}
							if s.caseBlock != nil {
								if !s.caseBlock.Dominates(instr.Block()) {
									continue
								}
								if tgt.loadInstr != nil && !s.caseBlock.Dominates(tgt.loadInstr.Block()) {
									continue
								}
							} else {
								if !engine.Dominates(s.instr, instr) {
									continue
								}
								if tgt.loadInstr != nil && !engine.Dominates(s.instr, tgt.loadInstr) {
									continue
								}
							}
							if tgt.fieldVar != nil && fieldStoredBetween(s.instr, instr, tgt.fieldVar) {
								continue
							}
							if p.waitsStrictlyBetween(s.instr, instr) {
								continue
							}
							key := pubKey(s.ch, s.val.Type(), prefix+tgt.part)
							sent[key] = append(sent[key], pubUse{
								fi: fi, instr: instr, pos: pos, sendPos: s.pos,
								write: write, point: point,
							})
						}
					}
					// Consumer side: access to an object received from a shared
					// channel, with no intervening wait between receive and access.
					if ch, recvInstr, recvType, prefix, ok := p.receivedFromChan(tgt.base, 0); ok {
						if recvInstr != nil && p.waitsStrictlyBetween(recvInstr, instr) {
							continue
						}
						if tgt.fieldVar != nil && fieldStoredBetween(recvInstr, instr, tgt.fieldVar) {
							continue
						}
						key := pubKey(ch, recvType, prefix+tgt.part)
						recvd[key] = append(recvd[key], pubUse{
							fi: fi, instr: instr, pos: pos,
							write: write, point: point,
						})
					}
				}
			}
		}
	}

	for _, key := range slices.Sorted(maps.Keys(sent)) {
		consumers := recvd[key]
		if len(consumers) == 0 {
			continue
		}
		for _, prod := range sent[key] {
			if p.reported[prod.pos] {
				continue
			}
			idx := slices.IndexFunc(consumers, func(cons pubUse) bool {
				return (prod.write || cons.write) &&
					engine.Frame(prod.fi.Fn) != engine.Frame(cons.fi.Fn) &&
					(p.pubHoldsNone(prod) || p.pubHoldsNone(cons))
			})
			if idx < 0 {
				continue
			}
			cons := consumers[idx]
			chName, _, _ := strings.Cut(key, "!")
			prodVerb := "read"
			if prod.write {
				prodVerb = "written"
			}
			consVerb := "reads"
			if cons.write {
				consVerb = "writes"
			}
			consAt := p.pass.Fset.Position(cons.pos)
			p.emitShared(prod.fi.Fn, prod.pos, chName,
				fmt.Sprintf("an object sent on %s is %s after the send, while %s receives from %s and %s the same part at %s:%d without a common lock; copy before sending or synchronize access",
					chName, prodVerb, engine.Frame(cons.fi.Fn).Name(), chName, consVerb, filepath.Base(consAt.Filename), consAt.Line),
				fmt.Sprintf("object %s after being sent on %s", prodVerb, chName),
				[]report.Evidence{
					{Pos: prod.sendPos, Label: fmt.Sprintf("object is sent on %s here", chName), Kind: report.StepConflict},
					{Pos: prod.pos, Label: fmt.Sprintf("object is %s here after the send", prodVerb), Kind: report.StepConflict},
					{Pos: cons.pos, Label: fmt.Sprintf("%s %s the received object here", engine.Frame(cons.fi.Fn).Name(), consVerb), Kind: report.StepConflict},
				})
			break
		}
	}
}

func pubKey(ch datum, objType types.Type, path string) string {
	return string(ch) + "!" + types.TypeString(objType, nil) + path
}

func (p *protection) pubHoldsNone(u pubUse) bool {
	return len(u.point.Locks) == 0 && len(u.point.Maybe) == 0 && !u.point.LocalUnknown &&
		(!u.point.Unknown || p.startsWithoutLock(u.fi.Fn, "", nil))
}

// waitsStrictlyBetween reports whether a wait (other than a itself) can run
// after a and before b without looping back through a.
func (p *protection) waitsStrictlyBetween(a, b ssa.Instruction) bool {
	if a.Parent() == nil || a.Parent() != b.Parent() {
		return false
	}
	for _, block := range a.Parent().Blocks {
		for _, instr := range block.Instrs {
			if instr == a || instr == b {
				continue
			}
			if p.waits.CanWait(instr) && engine.MayPrecede(a, instr, a) && engine.MayPrecede(instr, b, a) {
				return true
			}
		}
	}
	return false
}

// peelSentBase unwraps inline FieldAddr steps on base to match a sent reference
// root, returning the unwrapped root and the peeled field path prefix.
func peelSentBase(v ssa.Value) (ssa.Value, string) {
	var parts []string
	for range 8 {
		v = unwrapSentRef(v)
		fa, ok := v.(*ssa.FieldAddr)
		if !ok {
			break
		}
		fv := fieldVarOf(fa)
		if fv == nil {
			break
		}
		parts = append(parts, "."+fv.Name())
		v = fa.X
	}
	if len(parts) == 0 {
		return unwrapSentRef(v), ""
	}
	slices.Reverse(parts)
	return unwrapSentRef(v), strings.Join(parts, "")
}

func unwrapSentRef(v ssa.Value) ssa.Value {
	for range 8 {
		switch x := v.(type) {
		case *ssa.MakeInterface:
			v = x.X
		case *ssa.ChangeInterface:
			v = x.X
		case *ssa.ChangeType:
			v = x.X
		case *ssa.TypeAssert:
			v = x.X
		case *ssa.UnOp:
			if x.Op == token.MUL {
				if alloc, ok := x.X.(*ssa.Alloc); ok {
					if val, ok := engine.SoleValue(alloc); ok {
						v = val
						continue
					}
				}
			}
			return v
		default:
			return v
		}
	}
	return v
}

func (p *protection) chanDatum(v ssa.Value) (datum, bool) {
	for range 6 {
		switch x := v.(type) {
		case *ssa.ChangeType:
			v = x.X
		case *ssa.UnOp:
			if x.Op != token.MUL {
				return "", false
			}
			switch a := x.X.(type) {
			case *ssa.FieldAddr:
				return fieldDatum(a)
			case *ssa.Global:
				if a.Pkg == p.locks.Package {
					return globalDatum(a), true
				}
				return "", false
			case *ssa.Alloc:
				if val, ok := engine.SoleValue(a); ok {
					v = val
					continue
				}
				return "", false
			}
			return "", false
		default:
			return "", false
		}
	}
	return "", false
}

// receivedFromChan traces v back to a receive from a shared channel, returning
// the channel datum, the receive instruction, the concrete received object
// type (after any TypeAssert), and any inline field path peeled along the way.
func (p *protection) receivedFromChan(v ssa.Value, depth int) (datum, ssa.Instruction, types.Type, string, bool) {
	if depth > maxSnapshotDepth {
		return "", nil, nil, "", false
	}
	switch x := v.(type) {
	case *ssa.UnOp:
		if x.Op == token.ARROW {
			ch, ok := p.chanDatum(x.X)
			return ch, x, x.Type(), "", ok
		}
		if x.Op == token.MUL {
			if alloc, ok := x.X.(*ssa.Alloc); ok {
				if val, ok := engine.SoleValue(alloc); ok {
					return p.receivedFromChan(val, depth+1)
				}
			}
		}
	case *ssa.Extract:
		switch t := x.Tuple.(type) {
		case *ssa.UnOp:
			if t.Op == token.ARROW && x.Index == 0 {
				ch, ok := p.chanDatum(t.X)
				return ch, t, x.Type(), "", ok
			}
		case *ssa.Select:
			if x.Index >= 2 {
				recvIdx := 0
				for _, st := range t.States {
					if st.Dir == types.RecvOnly {
						if recvIdx == x.Index-2 {
							ch, ok := p.chanDatum(st.Chan)
							return ch, t, x.Type(), "", ok
						}
						recvIdx++
					}
				}
			}
		case *ssa.TypeAssert:
			if x.Index == 0 {
				ch, recv, _, prefix, ok := p.receivedFromChan(t.X, depth+1)
				return ch, recv, x.Type(), prefix, ok
			}
		}
	case *ssa.TypeAssert:
		ch, recv, _, prefix, ok := p.receivedFromChan(x.X, depth+1)
		return ch, recv, x.Type(), prefix, ok
	case *ssa.ChangeType:
		return p.receivedFromChan(x.X, depth+1)
	case *ssa.MakeInterface:
		return p.receivedFromChan(x.X, depth+1)
	case *ssa.ChangeInterface:
		return p.receivedFromChan(x.X, depth+1)
	case *ssa.FieldAddr:
		fv := fieldVarOf(x)
		if fv == nil {
			return "", nil, nil, "", false
		}
		ch, recv, typ, prefix, ok := p.receivedFromChan(x.X, depth+1)
		return ch, recv, typ, prefix + "." + fv.Name(), ok
	}
	return "", nil, nil, "", false
}

// selectCaseBlock returns the unique entry block for caseIdx of sel, if any.
func selectCaseBlock(sel *ssa.Select, caseIdx int) *ssa.BasicBlock {
	refs := sel.Referrers()
	if refs == nil {
		return nil
	}
	for _, r := range *refs {
		ext, ok := r.(*ssa.Extract)
		if !ok || ext.Index != 0 || ext.Referrers() == nil {
			continue
		}
		for _, er := range *ext.Referrers() {
			cmp, ok := er.(*ssa.BinOp)
			if !ok || (cmp.Op != token.EQL && cmp.Op != token.NEQ) || cmp.Referrers() == nil {
				continue
			}
			var other ssa.Value
			if cmp.X == ext {
				other = cmp.Y
			} else if cmp.Y == ext {
				other = cmp.X
			} else {
				continue
			}
			kc, ok := other.(*ssa.Const)
			if !ok || kc.Value == nil {
				continue
			}
			n, ok := constant.Int64Val(kc.Value)
			if !ok || int(n) != caseIdx {
				continue
			}
			for _, cr := range *cmp.Referrers() {
				ifInstr, ok := cr.(*ssa.If)
				if !ok || ifInstr.Cond != cmp || len(ifInstr.Block().Succs) != 2 {
					continue
				}
				var succ *ssa.BasicBlock
				if cmp.Op == token.EQL {
					succ = ifInstr.Block().Succs[0]
				} else {
					succ = ifInstr.Block().Succs[1]
				}
				if ifInstr.Block().Succs[0] != ifInstr.Block().Succs[1] && len(succ.Preds) == 1 {
					return succ
				}
			}
		}
	}
	return nil
}

// fieldStoredBetween reports whether a store to field fv can run strictly
// after a and before b in the same function without looping back through a.
func fieldStoredBetween(a, b ssa.Instruction, fv *types.Var) bool {
	if a == nil || b == nil || fv == nil || a.Parent() == nil || a.Parent() != b.Parent() {
		return false
	}
	for _, block := range a.Parent().Blocks {
		for _, instr := range block.Instrs {
			st, ok := instr.(*ssa.Store)
			if !ok {
				continue
			}
			fa, ok := st.Addr.(*ssa.FieldAddr)
			if !ok || fieldVarOf(fa) != fv {
				continue
			}
			if engine.MayPrecede(a, st, a) && engine.MayPrecede(st, b, a) {
				return true
			}
		}
	}
	return false
}

type pubTarget struct {
	base      ssa.Value
	part      string
	loadInstr ssa.Instruction // non-nil when unwrapped from a map-field load
	fieldVar  *types.Var      // non-nil when unwrapped from a map-field load
}

func (p *protection) pubAccessOf(instr ssa.Instruction) (targets []pubTarget, write bool, pos token.Pos) {
	pos = instr.Pos()
	field := func(addr ssa.Value) {
		if fa, ok := addr.(*ssa.FieldAddr); ok {
			if fv := fieldVarOf(fa); fv != nil && !engine.IsSyncPrimitive(fv.Type()) {
				targets = append(targets, pubTarget{base: fa.X, part: "." + fv.Name()})
			}
		}
	}
	element := func(m ssa.Value) {
		if !isMap(m.Type()) {
			return
		}
		targets = append(targets, pubTarget{base: m, part: "[*]"})
		if ld, ok := m.(*ssa.UnOp); ok && ld.Op == token.MUL {
			if fa, ok := ld.X.(*ssa.FieldAddr); ok {
				if fv := fieldVarOf(fa); fv != nil && !engine.IsSyncPrimitive(fv.Type()) {
					targets = append(targets, pubTarget{
						base: fa.X, part: "." + fv.Name() + "[*]",
						loadInstr: ld, fieldVar: fv,
					})
				}
			}
		}
	}
	switch x := instr.(type) {
	case *ssa.Store:
		write = true
		field(x.Addr)
	case *ssa.UnOp:
		if x.Op == token.MUL {
			field(x.X)
		}
	case *ssa.MapUpdate:
		write = true
		element(x.Map)
	case *ssa.Lookup:
		element(x.X)
	case *ssa.Next:
		if rng, ok := x.Iter.(*ssa.Range); ok {
			element(rng.X)
			pos = rng.Pos()
		}
	case *ssa.Call:
		if b, ok := x.Call.Value.(*ssa.Builtin); ok && len(x.Call.Args) > 0 {
			switch b.Name() {
			case "delete":
				write = true
				element(x.Call.Args[0])
			case "len":
				element(x.Call.Args[0])
			}
		}
	}
	return targets, write, pos
}
