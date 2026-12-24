package leaks

import (
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// This file finds the elements that a read overwrites: a slice of a read buffer that other code keeps, while the next
// read changes the buffer:
//
//	buf := make([]byte, 1024)
//	for {
//		n, err := conn.Read(buf)
//		...
//		ch <- buf[:n] // the next Read changes this data
//	}

var (
	// givesBuffer matches the methods that give a slice of the internal buffer of a reader.
	givesBuffer = newFuncSet(map[string]string{
		"(*bufio.Scanner)": "Bytes",
		"(*bufio.Reader)":  "ReadSlice ReadLine Peek",
	})
	// changesBuffer matches the methods that change the internal buffer of a reader.
	changesBuffer = newFuncSet(map[string]string{
		"(*bufio.Scanner)": "Scan",
		"(*bufio.Reader)":  "Read ReadByte ReadBytes ReadLine ReadRune ReadSlice ReadString Peek Discard WriteTo",
	})
	// givesPart matches the functions that give a part of their first argument.
	givesPart = newFuncSet(map[string]string{"bytes": "Trim* CutPrefix CutSuffix"})
	// givesCopy matches the functions that give new memory.
	givesCopy = newFuncSet(map[string]string{"bytes slices": "Clone Concat Join Repeat ReplaceAll ToLower ToUpper"})
)

// checkReusedBuffers reports a slice of a buffer that a channel, a list, a map, or a goroutine gets, if a path leads
// from there to the next read into the same buffer.
func (c *checker) checkReusedBuffers() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if read, ok := instr.(*ssa.Call); ok && !unreachableBlock(b) {
					c.checkReusedBuffer(fn, read)
				}
			}
		}
	}
}

func (c *checker) checkReusedBuffer(fn *ssa.Function, read *ssa.Call) {
	callee := calleeOf(&read.Call)
	if callee == nil {
		return
	}
	var parts []ssa.Value // the values that share the memory of the buffer
	var birth ssa.Instruction
	next := func(instr ssa.Instruction) bool { return instr == read }
	switch name := c.fullName(callee); {
	case givesBuffer.has(name) && len(read.Call.Args) > 0:
		reader := engine.Origin(read.Call.Args[0])
		if givesCopies(reader) {
			return
		}
		birth, _ = reader.(ssa.Instruction)
		parts = []ssa.Value{read}
		if callee.Signature().Results().Len() > 1 {
			parts = resultsOf(read, 0)
		}
		next = func(instr ssa.Instruction) bool {
			call, ok := instr.(*ssa.Call)
			if !ok || len(call.Call.Args) == 0 {
				return false
			}
			method := calleeOf(&call.Call)
			return changesBuffer.hasFunc(method) && engine.Origin(call.Call.Args[0]) == reader
		}
	case givesCount(callee) && fillsArgument(name):
		buffer := bufferOf(&read.Call)
		if buffer == nil {
			return
		}
		birth = buffer.(ssa.Instruction)
		parts = partsOf(buffer)
	default:
		return
	}
	for _, part := range parts {
		for _, k := range c.keepersOf(part, 0) {
			if k.at.Parent() != fn || !engine.Reaches(read, k.at, func(instr ssa.Instruction) bool { return instr == birth }, nil) {
				continue
			}
			if again := nextRead(k.at, birth, next); again != nil {
				c.reportReusedBuffer(fn, read, again, k)
				return
			}
		}
	}
}

// givesCopies reports whether the split function of the scanner puts each token in new memory.
func givesCopies(scanner ssa.Value) (copies bool) {
	for _, use := range usesOfObject(scanner) {
		call, ok := use.(*ssa.Call)
		if !ok || len(call.Call.Args) != 2 {
			continue
		}
		if callee := calleeOf(&call.Call); !engine.FuncIs(callee, "(*bufio.Scanner).Split") {
			continue
		}
		split := literalOf(call.Call.Args[1])
		if split == nil || len(split.Blocks) == 0 {
			return false
		}
		for _, b := range split.Blocks {
			if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok && !isNewSlice(ret.Results[1], split) {
				return false
			}
		}
		copies = true
	}
	return copies
}

// isNewSlice reports whether v is nil or a slice in memory that each call of fn makes. This includes a converted string,
// and the result of a function of the package bytes or slices that copies its argument.
func isNewSlice(v ssa.Value, fn *ssa.Function) bool {
	switch x := engine.Origin(v).(type) {
	case *ssa.Const:
		return true
	case *ssa.Convert, *ssa.MakeSlice, *ssa.Alloc:
		return x.(ssa.Instruction).Parent() == fn
	case *ssa.Slice:
		return isNewSlice(x.X, fn)
	case *ssa.Call:
		if isBuiltin(&x.Call, "append") {
			return isNewSlice(x.Call.Args[0], fn)
		}
		callee := calleeOf(&x.Call)
		return givesCopy.hasFunc(callee)
	}
	return false
}

// fillsArgument reports whether the function with the given full name reads data into a slice of bytes. This includes each
// method with such a name, for example Recv of a stream.
func fillsArgument(fullName string) bool {
	switch owner, name := splitName(fullName); owner {
	case "io":
		return name == "ReadFull" || name == "ReadAtLeast"
	case "syscall", "golang.org/x/sys/unix":
		return name == "Read" || name == "Recvfrom"
	default:
		return strings.HasPrefix(owner, "(") && startsWithFold(name, "read", "recv", "receive")
	}
}

// givesCount reports whether the first result is a number, as for each function that fills a slice. A different method
// Read can use its argument as a key.
func givesCount(fn *types.Func) bool {
	results := fn.Signature().Results()
	return results.Len() > 1 && types.Identical(results.At(0).Type(), types.Typ[types.Int])
}

// bufferOf returns the memory that the read fills from its start: a slice or an array that the function makes. It
// returns nil for other memory, and for a part of the memory after an offset.
func bufferOf(read *ssa.CallCommon) ssa.Value {
	args := read.Args
	if !read.IsInvoke() && read.Signature().Recv() != nil {
		args = args[1:]
	}
	i := slices.IndexFunc(args, func(arg ssa.Value) bool { return isBytes(arg.Type()) })
	if i < 0 {
		return nil
	}
	v := engine.Origin(args[i])
	for range engine.MaxSteps {
		switch x := v.(type) {
		case *ssa.Slice:
			if x.Low != nil && !isZero(x.Low) {
				return nil
			}
			v = engine.Origin(x.X)
			continue
		case *ssa.MakeSlice, *ssa.Alloc:
			return v
		}
		break
	}
	return nil
}

func isBytes(t types.Type) bool {
	s, ok := t.Underlying().(*types.Slice)
	if !ok {
		return false
	}
	elem, ok := s.Elem().Underlying().(*types.Basic)
	return ok && elem.Kind() == types.Byte
}

func isZero(v ssa.Value) bool {
	n, ok := v.(*ssa.Const)
	return ok && n.Value != nil && n.Int64() == 0
}

// partsOf returns the slices of the buffer. Each of them, and also the buffer itself if it is a slice, shares its memory.
func partsOf(buffer ssa.Value) (parts []ssa.Value) {
	if isBytes(buffer.Type()) {
		parts = append(parts, buffer)
	}
	for _, use := range usesOfObject(buffer) {
		if part, ok := use.(*ssa.Slice); ok {
			parts = append(parts, part)
		}
	}
	return parts
}

// resultsOf returns the result i of a call with more than one result.
func resultsOf(call *ssa.Call, i int) (results []ssa.Value) {
	for _, ref := range *call.Referrers() {
		if result, ok := ref.(*ssa.Extract); ok && result.Index == i {
			results = append(results, result)
		}
	}
	return results
}

// keeper is an instruction that gives a slice to code that can use it after the next read.
type keeper struct {
	at   ssa.Instruction
	what string // the owner of the slice
}

// keepersOf returns the instructions that give the slice v, or an object that contains it, to other code.
func (c *checker) keepersOf(v ssa.Value, depth int) (keepers []keeper) {
	if depth > 6 {
		return nil
	}
	is := func(other ssa.Value) bool { return engine.Origin(other) == engine.Origin(v) }
	for _, use := range usesOfObject(v) {
		switch x := use.(type) {
		case *ssa.MakeClosure:
			for _, ref := range *x.Referrers() {
				if start, ok := ref.(*ssa.Go); ok && start.Call.Value == x {
					keepers = append(keepers, keeper{start, "the new goroutine"})
				}
			}
		case *ssa.Send:
			if is(x.X) {
				keepers = append(keepers, keeper{x, readerOfChannel(x.Chan)})
			}
		case *ssa.Select:
			for _, state := range x.States {
				if state.Send != nil && is(state.Send) {
					keepers = append(keepers, keeper{x, readerOfChannel(state.Chan)})
				}
			}
		case *ssa.MapUpdate:
			if is(x.Value) {
				keepers = append(keepers, keeper{x, "the map"})
			}
		case *ssa.Go:
			if slices.ContainsFunc(x.Call.Args, is) {
				keepers = append(keepers, keeper{x, "the new goroutine"})
			}
		case *ssa.Slice, *ssa.ChangeType:
			keepers = append(keepers, c.keepersOf(x.(ssa.Value), depth+1)...)
		case *ssa.Call:
			if callee := calleeOf(&x.Call); givesPart.hasFunc(callee) && is(x.Call.Args[0]) {
				if callee.Signature().Results().Len() == 1 {
					keepers = append(keepers, c.keepersOf(x, depth+1)...)
				} else {
					for _, part := range resultsOf(x, 0) {
						keepers = append(keepers, c.keepersOf(part, depth+1)...)
					}
				}
			} else if isBuiltin(&x.Call, "append") && len(x.Call.Args) == 2 && is(x.Call.Args[1]) && !isBytes(v.Type()) && accumulates(x) {
				keepers = append(keepers, keeper{x, "the list"}) // v is the list of the new elements
			}
		case *ssa.Store:
			if is(x.Val) {
				keepers = append(keepers, c.keepersOfStore(x, depth)...)
			}
		}
	}
	return keepers
}

// readerOfChannel names the code that receives from ch.
func readerOfChannel(ch ssa.Value) string {
	if name := channelName(ch); name != "" {
		return "the receiver of " + name
	}
	return "the receiver"
}

// keepersOfStore returns the instructions that give the local object to other code in which store puts a slice: a
// struct, or the new elements of an append.
func (c *checker) keepersOfStore(store *ssa.Store, depth int) (keepers []keeper) {
	var object ssa.Value
	switch addr := store.Addr.(type) {
	case *ssa.FieldAddr:
		object = addr.X
	case *ssa.IndexAddr:
		object = addr.X
	}
	made, ok := object.(*ssa.Alloc)
	if !ok {
		return nil
	}
	keepers = c.keepersOf(made, depth+1)
	for _, use := range usesOfObject(made) {
		if load, ok := use.(*ssa.UnOp); ok && load.Op == token.MUL {
			keepers = append(keepers, c.keepersOf(load, depth+1)...)
		}
	}
	return slices.DeleteFunc(keepers, func(k keeper) bool { return !engine.MayPrecede(store, k.at, made) })
}

// accumulates reports whether the list that the append gives is also the list to which a later append adds its
// elements. The code between them can give the variable a new list.
func accumulates(call *ssa.Call) bool {
	list := call.Call.Args[0]
	seen := map[ssa.Value]bool{}
	var leads func(v ssa.Value) bool
	leads = func(v ssa.Value) bool {
		if v == list {
			return true
		}
		if seen[v] || v.Referrers() == nil {
			return false
		}
		seen[v] = true
		return slices.ContainsFunc(*v.Referrers(), func(use ssa.Instruction) bool {
			switch x := use.(type) {
			case *ssa.Phi:
				return leads(x)
			case *ssa.Store:
				load, ok := list.(*ssa.UnOp)
				if !ok || x.Val != v || x.Addr != load.X && !sameVariable(x.Addr, load.X) {
					return false
				}
				return engine.Reaches(x, load, func(instr ssa.Instruction) bool {
					other, ok := instr.(*ssa.Store)
					return ok && (other.Addr == x.Addr || sameVariable(other.Addr, x.Addr)) || instr == creationOf(x.Addr)
				}, nil)
			}
			return false
		})
	}
	return leads(call)
}

// creationOf returns the instruction that makes the local variable with the given address, or nil.
func creationOf(addr ssa.Value) ssa.Instruction {
	if made, ok := addr.(*ssa.Alloc); ok {
		return made
	}
	return nil
}

// nextRead returns the read that can run after the instruction at, or nil. A receive operation or a call of Wait between
// them can wait until the other code does not use the data any more. A select statement with a default case, and a
// receive from a context, do not wait for this.
func nextRead(at, birth ssa.Instruction, next func(ssa.Instruction) bool) ssa.Instruction {
	waits := func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.UnOp:
			return x.Op == token.ARROW && contextOfDone(x.X) == nil
		case *ssa.Select:
			return x.Blocking && slices.ContainsFunc(x.States, func(s *ssa.SelectState) bool { return s.Dir == types.RecvOnly && contextOfDone(s.Chan) == nil })
		case *ssa.Call:
			callee := calleeOf(&x.Call)
			return callee != nil && callee.Name() == "Wait"
		}
		return false
	}
	for _, b := range at.Parent().Blocks {
		for _, instr := range b.Instrs {
			if next(instr) && engine.Reaches(at, instr, func(x ssa.Instruction) bool { return x == birth || waits(x) }, nil) {
				return instr
			}
		}
	}
	return nil
}

func (c *checker) reportReusedBuffer(fn *ssa.Function, read, again ssa.Instruction, k keeper) {
	c.emit(fn, report.RuleOverwrittenElement, engine.PosOf(k.at), engine.Frame(fn).RelString(c.pass.Pkg),
		"the next read changes the data that "+k.what+" gets",
		k.what+" gets a slice that shares its memory with the read buffer, and the read at "+c.at(again.Pos())+
			" changes this memory; copy the data first, for example with bytes.Clone",
		[]report.Evidence{
			{Pos: read.Pos(), Label: "the buffer gets the data here"},
			{Pos: engine.PosOf(k.at), Label: k.what + " keeps a slice of the buffer", Kind: report.StepConflict},
			{Pos: again.Pos(), Label: "the next read changes the same memory"},
		})
}
