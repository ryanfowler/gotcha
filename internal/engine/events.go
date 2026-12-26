package engine

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// This file finds the goroutines that a server starts: one for each event, or one that waits for events in a loop.

// connTypes are the types of the connections that a server accepts.
var connTypes = map[string]bool{"net.Conn": true, "*net.TCPConn": true, "*net.UnixConn": true}

// messagePrefixes start the names of the methods that wait for the next message.
var messagePrefixes = []string{"ReadFrom", "ReadMsg", "ReadUDP", "ReadPacket", "Recv", "Receive"}

// StartsForEvent reports whether start starts a goroutine for each event that a server gets, such as a connection or a
// message:
//
//	for {
//		conn, err := listener.Accept()
//		...
//		go s.handle(conn)
//
// Two events can come at the same time, so the function of the goroutine is similar to a request handler. The result is
// false if the loop possibly permits only one such goroutine.
func (p *Program) StartsForEvent(start ssa.CallInstruction) bool {
	loop := LoopAround(start)
	if len(loop) == 0 || startsOne(start) {
		return false
	}
	accepts := false
	var received []ssa.Value // the messages of the loop
	for block := range loop {
		for _, instr := range block.Instrs {
			switch x := instr.(type) {
			case *ssa.Call:
				switch name := CalledName(&x.Call); {
				case name == "Wait" || StartsWithWord(name, "acquire"):
					return false // possibly a wait for the end of the goroutine
				case acceptsConn(x) && Dominates(x, start):
					accepts = true
				case readsMessage(x):
					received = append(received, x)
				}
			case *ssa.UnOp:
				if x.Op == token.ARROW {
					return false // possibly a wait for the end of the goroutine
				}
			case *ssa.Send:
				if p.permitsOne(x.Chan) {
					return false
				}
			case *ssa.Select:
				if slices.ContainsFunc(x.States, func(s *ssa.SelectState) bool { return s.Dir == types.SendOnly && p.permitsOne(s.Chan) }) {
					return false
				}
			}
		}
	}
	return accepts || len(received) > 0 && slices.ContainsFunc(goroutineValues(start), func(v ssa.Value) bool { return comesFrom(v, received) })
}

// goroutineValues returns the values that the goroutine of start gets.
func goroutineValues(start ssa.CallInstruction) []ssa.Value {
	common := start.Common()
	if closure, ok := common.Value.(*ssa.MakeClosure); ok {
		return slices.Concat(common.Args, closure.Bindings)
	}
	return common.Args
}

// comesFrom reports whether v is possibly a part of one of the values in sources.
func comesFrom(v ssa.Value, sources []ssa.Value) bool {
	seen := map[ssa.Value]bool{v: true}
	work := []ssa.Value{v}
	add := func(v ssa.Value) {
		if !seen[v] && len(seen) < MaxSteps {
			seen[v] = true
			work = append(work, v)
		}
	}
	for i := 0; i < len(work); i++ {
		if slices.Contains(sources, work[i]) {
			return true
		}
		switch x := work[i].(type) {
		case *ssa.Phi:
			for _, edge := range x.Edges {
				add(edge)
			}
		case *ssa.Alloc: // a variable, with the values that the code stores there
			for _, ref := range *x.Referrers() {
				if store, ok := ref.(*ssa.Store); ok && store.Addr == x {
					add(store.Val)
				}
			}
		case *ssa.Extract:
			add(x.Tuple)
		case *ssa.UnOp:
			add(x.X)
		case *ssa.Slice:
			add(x.X)
		case *ssa.ChangeType:
			add(x.X)
		case *ssa.ChangeInterface:
			add(x.X)
		case *ssa.MakeInterface:
			add(x.X)
		case *ssa.TypeAssert:
			add(x.X)
		}
	}
	return false
}

// CalledName returns the name of the function or the method that a call names,
// or "" if the call uses a function value.
func CalledName(common *ssa.CallCommon) string {
	if common.IsInvoke() {
		return common.Method.Name()
	}
	if callee := common.StaticCallee(); callee != nil {
		return callee.Name()
	}
	return ""
}

// acceptsConn reports whether call is a call of a method such as net.Listener.Accept.
func acceptsConn(call *ssa.Call) bool {
	results := call.Call.Signature().Results()
	return strings.HasPrefix(CalledName(&call.Call), "Accept") && results.Len() == 2 &&
		connTypes[types.TypeString(results.At(0).Type(), nil)] && isErrorType(results.At(1).Type())
}

// readsMessage reports whether call is a call of a method such as net.PacketConn.ReadFrom.
func readsMessage(call *ssa.Call) bool {
	sig := call.Call.Signature()
	results := sig.Results()
	return (call.Call.IsInvoke() || sig.Recv() != nil) && results.Len() >= 2 && isErrorType(results.At(results.Len()-1).Type()) &&
		slices.ContainsFunc(messagePrefixes, func(prefix string) bool { return strings.HasPrefix(CalledName(&call.Call), prefix) })
}

func isErrorType(t types.Type) bool { return types.Identical(t, types.Universe.Lookup("error").Type()) }

// permitsOne reports whether a loop that sends to the channel ch before each goroutine possibly permits only one goroutine at a
// time: the channel is a semaphore, and the package does not show that it has room for more values.
func (p *Program) permitsOne(ch ssa.Value) bool {
	ch = Origin(ch)
	made, ok := ch.(*ssa.MakeChan)
	if ok {
		return isAtMostOne(made.Size)
	}
	load, ok := ch.(*ssa.UnOp)
	if !ok {
		return true
	}
	field, ok := load.X.(*ssa.FieldAddr)
	if !ok {
		return true
	}
	key, ok := ResolveFieldKey(field)
	p.originOnce.Do(p.indexOrigins)
	stored := p.origins.fields[key]
	return !ok || p.origins.exposedFields[key] || len(stored) == 0 || slices.ContainsFunc(stored, func(v ssa.Value) bool {
		made, ok := Origin(v).(*ssa.MakeChan)
		return !ok || isAtMostOne(made.Size)
	})
}

func isAtMostOne(size ssa.Value) bool {
	number, ok := size.(*ssa.Const)
	return ok && number.Value != nil && constant.Compare(number.Value, token.LEQ, constant.MakeInt64(1))
}

// startsOne reports whether start runs only for a value that the function changes, such as a flag that tells that the
// server has a client.
func startsOne(start ssa.Instruction) bool {
	found := false
	Conditions(start, func(branch *ssa.If, _ bool) {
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
				found = strings.HasPrefix(CalledName(&x.Call), "CompareAndSwap")
			}
		}
	})
	return found
}

// changesVariable reports whether fn stores a value in the field or the variable at addr.
func changesVariable(fn *ssa.Function, addr ssa.Value) bool {
	field, isField := fieldVarAt(addr)
	return AnyInstr(fn, func(instr ssa.Instruction) bool {
		store, ok := instr.(*ssa.Store)
		if !ok {
			return false
		}
		other, ok := fieldVarAt(store.Addr)
		return store.Addr == addr || isField && ok && other == field
	})
}

func fieldVarAt(addr ssa.Value) (*types.Var, bool) {
	field, ok := addr.(*ssa.FieldAddr)
	if !ok {
		return nil, false
	}
	return FieldVar(field)
}

// MadeIn reports whether v is possibly an object that the code in blocks makes, or that it gets from such an object, as in
// client.buffer.
func MadeIn(blocks map[*ssa.BasicBlock]bool, v ssa.Value) bool {
	for range MaxSteps {
		v = Origin(v)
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

// WaitsInLoop reports whether fn waits for an event again and again: the usual form of a goroutine that runs as long as the
// program.
func (p *Program) WaitsInLoop(fn *ssa.Function) bool { return WaitsIn(p.LoopBlocks(fn)) }

// WaitsIn reports whether the code in blocks waits for an event.
func WaitsIn(blocks map[*ssa.BasicBlock]bool) bool {
	for block := range blocks {
		for _, instr := range block.Instrs {
			switch x := instr.(type) {
			case *ssa.Select:
				if x.Blocking {
					return true
				}
			case *ssa.UnOp:
				if x.Op == token.ARROW {
					return true
				}
			case *ssa.Call:
				if SSAFuncIs(x.Call.StaticCallee(), "time.Sleep", "(*sync.Cond).Wait") || acceptsConn(x) || readsMessage(x) {
					return true
				}
			}
		}
	}
	return false
}

// LoopAround returns the blocks of the outermost loop that has instr, or nil if there is no such loop.
func LoopAround(instr ssa.Instruction) map[*ssa.BasicBlock]bool {
	after := reachableBlocks(instr.Block(), func(b *ssa.BasicBlock) []*ssa.BasicBlock { return b.Succs })
	if !after[instr.Block()] {
		return nil
	}
	before := reachableBlocks(instr.Block(), func(b *ssa.BasicBlock) []*ssa.BasicBlock { return b.Preds })
	for b := range after {
		if !before[b] {
			delete(after, b)
		}
	}
	return after
}

// reachableBlocks returns the blocks that one or more steps of next lead to.
func reachableBlocks(from *ssa.BasicBlock, next func(*ssa.BasicBlock) []*ssa.BasicBlock) map[*ssa.BasicBlock]bool {
	seen := make(map[*ssa.BasicBlock]bool)
	for work := []*ssa.BasicBlock{from}; len(work) > 0; {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		for _, to := range next(b) {
			if !seen[to] {
				seen[to] = true
				work = append(work, to)
			}
		}
	}
	return seen
}

// StartsArgument reports whether fn runs its last argument in a new goroutine. It knows only common packages: a method named
// Go of other code can call the function directly.
func StartsArgument(fn *ssa.Function) bool {
	return SSAFuncIs(fn, "time.AfterFunc", "(*sync.WaitGroup).Go", "(*golang.org/x/sync/errgroup.Group).Go", "(*golang.org/x/sync/errgroup.Group).TryGo")
}

// FunctionOf returns the function that the value v names, or nil. The function of a method value is a wrapper that calls the
// method.
func FunctionOf(v ssa.Value) *ssa.Function {
	switch f := v.(type) {
	case *ssa.Function:
		return f
	case *ssa.MakeClosure:
		return f.Fn.(*ssa.Function)
	}
	return nil
}

// Joins reports whether the function that starts a goroutine at start later calls
// a method such as WaitGroup.Wait or errgroup.Group.Wait. A method Wait that waits for
// a process or for a rate limit does not wait for a goroutine.
func Joins(start ssa.Instruction) bool {
	return AnyInstr(start.Parent(), func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		return ok && CalledName(call.Common()) == "Wait" &&
			!SSAFuncIs(call.Call.StaticCallee(), "(*os/exec.Cmd).Wait", "(*os.Process).Wait", "(*golang.org/x/time/rate.Limiter).Wait") &&
			MayPrecede(start, call, nil)
	})
}
