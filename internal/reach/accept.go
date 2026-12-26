package reach

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// connTypes are the types of the connections that a server accepts.
var connTypes = map[string]bool{"net.Conn": true, "*net.TCPConn": true, "*net.UnixConn": true}

// startsForConn reports whether start starts a goroutine for each connection that a server accepts:
//
//	for {
//		conn, err := listener.Accept()
//		...
//		go s.handle(conn)
//
// Two clients can connect at the same time, so the function of the goroutine is similar to a request handler. The result is
// false if the loop possibly permits only one such goroutine.
func (s *summarizer) startsForConn(start ssa.Instruction) bool {
	loops := s.prog.LoopBlocks(start.Parent())
	if !loops[start.Block()] || startsOne(start) {
		return false
	}
	accepts := false
	for block := range loops {
		for _, instr := range block.Instrs {
			switch x := instr.(type) {
			case *ssa.Call:
				accepts = accepts || acceptsConn(x) && engine.Dominates(x, start)
			case *ssa.UnOp:
				if x.Op == token.ARROW {
					return false // possibly a wait for the end of the goroutine
				}
			case *ssa.Send:
				if ch, ok := engine.Origin(x.Chan).(*ssa.MakeChan); ok && isAtMostOne(ch.Size) {
					return false // a semaphore for one goroutine
				}
			}
		}
	}
	return accepts
}

// acceptsConn reports whether call is a call of a method such as net.Listener.Accept.
func acceptsConn(call *ssa.Call) bool {
	results := call.Call.Signature().Results()
	return strings.HasPrefix(calledName(&call.Call), "Accept") && results.Len() == 2 &&
		connTypes[types.TypeString(results.At(0).Type(), nil)] && types.Identical(results.At(1).Type(), types.Universe.Lookup("error").Type())
}

func isAtMostOne(size ssa.Value) bool {
	number, ok := size.(*ssa.Const)
	return ok && number.Value != nil && constant.Compare(number.Value, token.LEQ, constant.MakeInt64(1))
}

// startsOne reports whether start runs only for a value that the function changes, such as a flag that tells that the
// server has a client.
func startsOne(start ssa.Instruction) bool {
	found := false
	engine.Conditions(start, func(branch *ssa.If, _ bool) {
		for work := []ssa.Value{branch.Cond}; len(work) > 0 && !found; {
			v := work[len(work)-1]
			work = work[:len(work)-1]
			switch x := v.(type) {
			case *ssa.BinOp:
				work = append(work, x.X, x.Y)
			case *ssa.UnOp:
				if x.Op == token.NOT {
					work = append(work, x.X)
				} else if x.Op == token.MUL {
					found = changesVariable(start.Parent(), x.X)
				}
			case *ssa.Call:
				found = strings.HasPrefix(calledName(&x.Call), "CompareAndSwap")
			}
		}
	})
	return found
}

// changesVariable reports whether fn stores a value in the field or the variable at addr.
func changesVariable(fn *ssa.Function, addr ssa.Value) bool {
	field, isField := fieldAt(addr)
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		store, ok := instr.(*ssa.Store)
		if !ok {
			return false
		}
		other, ok := fieldAt(store.Addr)
		return store.Addr == addr || isField && ok && other == field
	})
}

func fieldAt(addr ssa.Value) (*types.Var, bool) {
	field, ok := addr.(*ssa.FieldAddr)
	if !ok {
		return nil, false
	}
	return engine.FieldVar(field)
}

// sharedFrame returns frame, the frame of the goroutine fn that start starts, without the objects that the server makes for
// each connection.
func (s *summarizer) sharedFrame(start ssa.CallInstruction, fn *ssa.Function, frame []root) []root {
	if fn.Parent() != nil {
		return frame // it has the parameters of the function around the literal, which runs before the loop
	}
	shared := slices.Clone(frame)
	loops := s.prog.LoopBlocks(start.Parent())
	for i, arg := range start.Common().Args {
		if i < len(shared) && madeIn(loops, arg) {
			shared[i] = root{}
		}
	}
	return shared
}

// madeIn reports whether v is possibly an object that the code in blocks makes, or that it gets from such an object, as in
// client.buffer.
func madeIn(blocks map[*ssa.BasicBlock]bool, v ssa.Value) bool {
	for range engine.MaxSteps {
		v = engine.Origin(v)
		switch x := v.(type) {
		case *ssa.UnOp:
			if x.Op != token.MUL {
				return blocks[x.Block()]
			}
			if changesVariable(x.Parent(), x.X) {
				return true
			}
			v = x.X
		case *ssa.FieldAddr:
			v = x.X
		case *ssa.IndexAddr:
			v = x.X
		case *ssa.MakeInterface:
			v = x.X
		case *ssa.ChangeInterface:
			v = x.X
		case ssa.Instruction:
			return blocks[x.Block()]
		default:
			return false // a parameter or a package variable
		}
	}
	return true
}
