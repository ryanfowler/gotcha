package locks

import (
	"fmt"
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
	fi    *lockset.FuncInfo
	instr ssa.Instruction
	pos   token.Pos
	send  ssa.Instruction // non-nil for producer accesses after a send
	write bool
	point lockset.Point
}

// checkPublished reports accesses to an object after sending a reference to it
// on a shared (struct-field or package-global) channel, when another function
// receives from the same channel and accesses the same field or map without a
// common lock, and at least one of the two accesses is a write.
//
// Like checkSnapshots, at most one producer access is reported per
// (channel, object type, field/map) key. Only direct *ssa.Send instructions
// are tracked (sends inside select cases are not tracked).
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
			instr ssa.Instruction
			ch    datum
			val   ssa.Value
		}
		var sends []sentObj
		for _, b := range fi.Fn.Blocks {
			for _, instr := range b.Instrs {
				s, ok := instr.(*ssa.Send)
				if !ok {
					continue
				}
				val := unwrapSentRef(s.X)
				if val == nil || !isReference(val.Type()) {
					continue
				}
				if ch, ok := p.chanDatum(s.Chan); ok {
					sends = append(sends, sentObj{instr: s, ch: ch, val: val})
				}
			}
		}

		for _, b := range fi.Fn.Blocks {
			for _, instr := range b.Instrs {
				base, part, write, pos := p.pubAccessOf(instr)
				if base == nil {
					continue
				}
				point, ok := fi.PointAt(instr)
				if !ok {
					continue
				}
				// Producer side: access to a sent reference (or inline nested
				// field of it) dominated by the send, with no intervening wait.
				if len(sends) > 0 {
					uBase, prefix := peelSentBase(base)
					for _, s := range sends {
						if uBase != s.val || !engine.Dominates(s.instr, instr) || p.waitsBetween(s.instr, instr) {
							continue
						}
						key := pubKey(s.ch, s.val.Type(), prefix+part)
						sent[key] = append(sent[key], pubUse{
							fi: fi, instr: instr, pos: pos, send: s.instr,
							write: write, point: point,
						})
					}
				}
				// Consumer side: access to an object received from a shared
				// channel, with no intervening wait between receive and access.
				if ch, recvInstr, recvType, prefix, ok := p.receivedFromChan(base, 0); ok {
					if recvInstr != nil && p.waitsStrictlyBetween(recvInstr, instr) {
						continue
					}
					key := pubKey(ch, recvType, prefix+part)
					recvd[key] = append(recvd[key], pubUse{
						fi: fi, instr: instr, pos: pos,
						write: write, point: point,
					})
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
					{Pos: prod.send.Pos(), Label: fmt.Sprintf("object is sent on %s here", chName), Kind: report.StepConflict},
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

func (p *protection) pubAccessOf(instr ssa.Instruction) (base ssa.Value, part string, write bool, pos token.Pos) {
	pos = instr.Pos()
	field := func(addr ssa.Value) {
		if fa, ok := addr.(*ssa.FieldAddr); ok {
			if fv := fieldVarOf(fa); fv != nil && !engine.IsSyncPrimitive(fv.Type()) {
				base, part = fa.X, "."+fv.Name()
			}
		}
	}
	element := func(m ssa.Value) {
		if isMap(m.Type()) {
			base, part = m, "[*]"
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
		if b, ok := x.Call.Value.(*ssa.Builtin); ok && b.Name() == "delete" && len(x.Call.Args) > 0 {
			write = true
			element(x.Call.Args[0])
		}
	}
	return base, part, write, pos
}
