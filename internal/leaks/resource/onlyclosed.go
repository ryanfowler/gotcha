package resource

import (
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
)

// isOnlyClosed reports whether functions of the package close the channel ch, and no code can send to it. Then the only purpose
// of the channel is to tell that something ended.
func isOnlyClosed(c *inspect.Checker, ch ssa.Value) bool {
	uses := &channelUses{c: c}
	return uses.add(ch, false) && uses.follow() && uses.closed
}

// maxChannelPlaces is the largest number of places through which channelUses follows a channel.
const maxChannelPlaces = 8

// channelUses follows a channel through the package. The channel in one field of a type is one channel for all the
// objects.
type channelUses struct {
	c      *inspect.Checker
	values []ssa.Value // the calls of make, and the parameters
	places []ssa.Value // the addresses of the fields and of the package variables
	closed bool        // the code closes the channel
}

// add also follows the channel v. It returns false if unknown code can send to v. given is true if v is a parameter, and the
// caller gives it a known channel.
func (u *channelUses) add(v ssa.Value, given bool) bool {
	v = inspect.ContextValue(v)
	if u.has(v) || engine.IsNilConst(v) {
		return true
	}
	switch x := v.(type) {
	case *ssa.MakeChan:
		u.values = append(u.values, x)
	case *ssa.Parameter:
		u.values = append(u.values, x)
		return given
	case *ssa.UnOp:
		return u.addPlace(x.X)
	default:
		return false
	}
	return true
}

func (u *channelUses) addPlace(addr ssa.Value) bool {
	switch x := addr.(type) {
	case *ssa.FieldAddr:
		field, ok := engine.FieldVar(x)
		if !ok || !u.isPrivate(field) {
			return false
		}
	case *ssa.Global:
		if x.Object() == nil || !u.isPrivate(x.Object()) {
			return false
		}
	default:
		return false
	}
	if !u.hasPlace(addr) {
		u.places = append(u.places, addr)
	}
	return true
}

// isPrivate reports whether only this package can use the field or the variable obj.
func (u *channelUses) isPrivate(obj types.Object) bool {
	return obj.Pkg() == u.c.Pass.Pkg && (!obj.Exported() || obj.Pkg().Name() == "main")
}

func (u *channelUses) has(v ssa.Value) bool {
	v = inspect.ContextValue(v)
	load, ok := v.(*ssa.UnOp)
	return slices.Contains(u.values, v) || ok && u.hasPlace(load.X)
}

func (u *channelUses) hasPlace(addr ssa.Value) bool {
	return slices.ContainsFunc(u.places, func(place ssa.Value) bool { return inspect.SameStorage(place, addr) })
}

// follow examines the code until it finds no new place with the channel. It returns false if some code possibly sends to the
// channel.
func (u *channelUses) follow() bool {
	for known := 0; known < len(u.values)+len(u.places); {
		known = len(u.values) + len(u.places)
		if known > maxChannelPlaces || slices.ContainsFunc(u.c.FuncsAndInit(), func(fn *ssa.Function) bool {
			return engine.AnyInstr(fn, func(instr ssa.Instruction) bool { return !u.examine(instr) })
		}) {
			return false
		}
	}
	return true
}

// examine returns false if instr sends to the channel, or gives it to code that can do this.
func (u *channelUses) examine(instr ssa.Instruction) bool {
	// gives reports whether v is the channel, and the code that gets v can send to it.
	gives := func(v ssa.Value) bool {
		ch, ok := v.Type().Underlying().(*types.Chan)
		return ok && ch.Dir() != types.RecvOnly && u.has(v)
	}
	switch x := instr.(type) {
	case *ssa.Send:
		return !u.has(x.Chan) && !gives(x.X)
	case *ssa.Select:
		return !slices.ContainsFunc(x.States, func(st *ssa.SelectState) bool {
			return st.Dir == types.SendOnly && (u.has(st.Chan) || gives(st.Send))
		})
	case ssa.CallInstruction:
		call := x.Common()
		if builtin, ok := call.Value.(*ssa.Builtin); ok {
			u.closed = u.closed || builtin.Name() == "close" && u.has(call.Args[0])
			return true
		}
		callee := call.StaticCallee()
		for i, arg := range call.Args {
			if gives(arg) && (callee == nil || len(callee.Blocks) == 0 || !u.add(callee.Params[i], true)) {
				return false
			}
		}
	case *ssa.Store:
		if u.hasPlace(x.Addr) {
			return u.add(x.Val, false)
		}
		if variable, ok := x.Addr.(*ssa.Alloc); ok && gives(x.Val) {
			_, ok := engine.SoleValue(variable) // the code that loads it then gets the channel; see inspect.ContextValue
			return ok
		}
		return !gives(x.Val) || u.addPlace(x.Addr)
	case *ssa.MakeInterface:
		return !gives(x.X)
	case *ssa.MapUpdate:
		return !gives(x.Value)
	case *ssa.Phi:
		return !slices.ContainsFunc(x.Edges, gives)
	case *ssa.Return:
		return !slices.ContainsFunc(x.Results, gives)
	}
	return true
}
