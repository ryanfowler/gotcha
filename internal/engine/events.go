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
	if len(loop) == 0 || startsOne(start) || p.limitsGroup(start) || slices.ContainsFunc(p.turnsOf(start.Parent()), func(turn ssa.Instruction) bool { return loop[turn.Block()] }) {
		return false
	}
	accepts := false
	var received []ssa.Value // the messages of the loop
	for block := range loop {
		for _, instr := range block.Instrs {
			switch x := instr.(type) {
			case *ssa.Call:
				switch {
				case acceptsConn(x) && Dominates(x, start):
					accepts = true
				case readsMessage(x):
					received = append(received, x)
				}
			case *ssa.UnOp:
				if x.Op == token.ARROW {
					return false // possibly a wait for the end of the goroutine
				}
			}
		}
	}
	return accepts || len(received) > 0 && slices.ContainsFunc(goroutineValues(start), func(v ssa.Value) bool { return comesFrom(v, received) })
}

// limitsGroup reports whether start uses an errgroup.Group, and the package limits the goroutines of such a group.
func (p *Program) limitsGroup(start ssa.CallInstruction) bool {
	return SSAFuncIs(start.Common().StaticCallee(), "(*golang.org/x/sync/errgroup.Group).Go", "(*golang.org/x/sync/errgroup.Group).TryGo") &&
		slices.ContainsFunc(p.Funcs, func(fn *ssa.Function) bool {
			return AnyInstr(fn, func(instr ssa.Instruction) bool {
				call, ok := instr.(*ssa.Call)
				return ok && SSAFuncIs(call.Call.StaticCallee(), "(*golang.org/x/sync/errgroup.Group).SetLimit")
			})
		})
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

// PossiblyAlone reports whether the function of call possibly waits before the call until the goroutines that make the same call
// end it, such as with a channel that has room for one value.
func (p *Program) PossiblyAlone(call ssa.CallInstruction) bool {
	never := func(ssa.Instruction) bool { return false }
	return slices.ContainsFunc(p.turnsOf(call.Parent()), func(turn ssa.Instruction) bool { return turn != call && Reaches(turn, call, never, nil) })
}

// turnsOf returns the instructions of fn that possibly wait until a different goroutine ends its work, or that permit only one
// goroutine to continue.
func (p *Program) turnsOf(fn *ssa.Function) []ssa.Instruction {
	p.turnOnce.Do(p.indexTurns)
	return p.turns[fn]
}

func (p *Program) indexTurns() {
	p.indexSends()
	p.turns = make(map[*ssa.Function][]ssa.Instruction)
	calls := make(map[*ssa.Function][]*ssa.Call) // the calls of each function
	var found []*ssa.Function
	add := func(instr ssa.Instruction) {
		fn := instr.Parent()
		if len(p.turns[fn]) == 0 {
			found = append(found, Declared(fn))
		}
		p.turns[fn] = append(p.turns[fn], instr)
	}
	for _, fn := range p.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if p.takesTurn(instr) {
					add(instr)
				} else if call, ok := instr.(*ssa.Call); ok && !acceptsConn(call) && !readsMessage(call) {
					if callee := Declared(call.Call.StaticCallee()); callee != nil && callee.Pkg == p.SSA.Pkg {
						calls[callee] = append(calls[callee], call)
					}
				}
			}
		}
	}
	for len(found) > 0 {
		callees := found
		found = nil
		for _, fn := range callees {
			for _, call := range calls[fn] {
				add(call)
			}
		}
	}
}

// takesTurn reports whether instr itself is such an instruction; see turnsOf.
func (p *Program) takesTurn(instr ssa.Instruction) bool {
	switch x := instr.(type) {
	case *ssa.Send:
		return p.PermitsOne(x.Chan)
	case *ssa.Select:
		return slices.ContainsFunc(x.States, func(s *ssa.SelectState) bool {
			if s.Dir == types.SendOnly {
				return p.PermitsOne(s.Chan)
			}
			return !p.endsWait(s.Chan)
		})
	case *ssa.UnOp:
		return x.Op == token.ARROW && !p.endsWait(x.X) // the value can be a token
	case *ssa.Call:
		name := CalledName(&x.Call)
		return name == "Wait" || StartsWithWord(name, "acquire") || strings.HasPrefix(name, "CompareAndSwap")
	}
	return false
}

// endsWait reports whether ch is a channel that only ends a wait, such as ctx.Done(), timer.C, or a channel that the package closes
// but to which it never sends. A channel with tokens is different: the code that gets a token also sends it back.
func (p *Program) endsWait(ch ssa.Value) bool {
	elem := elementOf(ch)
	if name := channelName(ch); name != nil {
		return !p.sent[name] && !p.sent[sendType{elem, false}]
	}
	return !p.sent[sendType{elem, false}] && !p.sent[sendType{elem, true}]
}

// channelName returns the field or the package variable that has the channel ch, or nil.
func channelName(ch ssa.Value) any {
	load, ok := Origin(ch).(*ssa.UnOp)
	if !ok {
		return nil
	}
	switch x := load.X.(type) {
	case *ssa.Global:
		return x
	case *ssa.FieldAddr:
		if key, ok := ResolveFieldKey(x); ok {
			return key
		}
	}
	return nil
}

// elementOf returns the type of the elements of the channel ch. It is "" for a type parameter.
func elementOf(ch ssa.Value) string {
	if t, ok := ch.Type().Underlying().(*types.Chan); ok {
		return t.Elem().String()
	}
	return ""
}

// sendType is a send to a channel with elements of the type elem. The channel has a name or not; see channelName.
type sendType struct {
	elem  string
	named bool
}

// indexSends finds the channels to which the package sends.
func (p *Program) indexSends() {
	p.sent = make(map[any]bool)
	send := func(ch ssa.Value) {
		name := channelName(ch)
		if name != nil {
			p.sent[name] = true
		}
		p.sent[sendType{elementOf(ch), name != nil}] = true
	}
	for _, fn := range p.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				switch x := instr.(type) {
				case *ssa.Send:
					send(x.Chan)
				case *ssa.Select:
					for _, state := range x.States {
						if state.Dir == types.SendOnly {
							send(state.Chan)
						}
					}
				}
			}
		}
	}
}

// PermitsOne reports whether the channel ch is possibly a semaphore for one goroutine: the package does not show that it has
// room for more values.
func (p *Program) PermitsOne(ch ssa.Value) bool {
	ch = Origin(ch)
	if made, ok := ch.(*ssa.MakeChan); ok {
		return !hasRoom(made)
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
		return !ok || !hasRoom(made)
	})
}

// hasRoom reports whether the channel has room for more than one value. A size that is not constant can be 1.
func hasRoom(made *ssa.MakeChan) bool {
	number, ok := made.Size.(*ssa.Const)
	return ok && number.Value != nil && constant.Compare(number.Value, token.GTR, constant.MakeInt64(1))
}

// startsOne reports whether start runs only for a value that the function changes, such as a flag that tells that the
// server has a client.
func startsOne(start ssa.Instruction) bool {
	found := false
	seen := make(map[ssa.Value]bool)
	Conditions(start, func(branch *ssa.If, _ bool) {
		for work := []ssa.Value{branch.Cond}; len(work) > 0 && !found; {
			v := work[len(work)-1]
			work = work[:len(work)-1]
			if seen[v] {
				continue
			}
			seen[v] = true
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

// StartsOnce reports whether call, one that StartsArgument knows, starts only one goroutine. A timer can start it again.
func StartsOnce(call ssa.CallInstruction) bool {
	callee := call.Common().StaticCallee()
	return StartsArgument(callee) && !SSAFuncIs(callee, "time.AfterFunc")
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
