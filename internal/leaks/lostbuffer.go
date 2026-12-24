package leaks

import (
	"regexp"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	makesBuffer = regexp.MustCompile(`^bufio\.New(Reader|ReaderSize|Scanner)$`)
	// printsQuestion matches the functions that can print a text without the end of the line.
	printsQuestion = regexp.MustCompile(`^fmt\.F?[Pp]rintf?$`)
	// readsPart matches the methods that read only a part of the data.
	readsPart = regexp.MustCompile(`^(ReadString|ReadBytes|ReadSlice|ReadLine|ReadRune|ReadByte|Scan)$`)
)

// checkLostBuffers reports the loops that make a new buffered reader for each read of one stream:
//
//	for {
//		line, err := bufio.NewReader(conn).ReadString('\n') // the buffer can contain the next line
//	}
func (c *checker) checkLostBuffers() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				made, ok := instr.(*ssa.Call)
				if !ok {
					continue
				}
				callee := calleeOf(&made.Call)
				if callee == nil || !makesBuffer.MatchString(callee.FullName()) || !engine.Reaches(made, made, never, nil) {
					continue
				}
				source := madeFrom(made.Call.Args[0])
				if !isSameIn(source, made) || usedInLoop(source, made) || isPrompt(source, made) {
					continue
				}
				if read := onlyReadsPart(made); read != nil {
					name := callee.Name()[len("New"):]
					c.emit(fn, report.RuleLostBuffer, made.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
						"each iteration loses the data in the buffer of the iteration before",
						"bufio."+name+" reads more data than the code uses at "+c.at(read.Pos())+", and the next iteration makes a new reader, so this data is lost; make the reader one time, before the loop",
						[]report.Evidence{
							{Pos: read.Pos(), Label: "this uses only a part of the data in the buffer"},
							{Pos: made.Pos(), Label: "the next iteration makes a new reader without this data", Kind: report.StepConflict},
						})
				}
			}
		}
	}
}

// onlyReadsPart returns a call that reads a part of the data of the buffered reader, if the code uses the reader for
// nothing else, and only one time.
func onlyReadsPart(made *ssa.Call) *ssa.Call {
	isMade := func(instr ssa.Instruction) bool { return instr == made }
	var read *ssa.Call
	for _, ref := range *made.Referrers() {
		if _, ok := ref.(*ssa.DebugRef); ok {
			continue
		}
		call, ok := ref.(*ssa.Call)
		if !ok {
			return nil
		}
		name, on := methodCall(&call.Call)
		switch {
		case on != made:
			return nil
		case readsPart.MatchString(name):
			if read != nil || engine.Reaches(call, call, isMade, nil) {
				return nil // the code can read all the data
			}
			read = call
		case name != "Text" && name != "Bytes" && name != "Err" && name != "Split" && name != "Buffer":
			return nil
		}
	}
	return read
}

// isSameIn reports whether v has the same value each time that the code runs made in a loop.
func isSameIn(v ssa.Value, made *ssa.Call) bool {
	v = engine.Origin(v)
	switch x := v.(type) {
	case *ssa.Global:
		return true
	case *ssa.FieldAddr:
		return isSameIn(x.X, made)
	case *ssa.UnOp:
		if field, ok := x.X.(*ssa.FieldAddr); ok && usedInLoop(engine.Origin(field.X), made) {
			return false // the called function can replace the stream
		}
		return !changes(made.Parent(), x.X) && isSameIn(x.X, made)
	case ssa.Instruction:
		return x.Parent() != made.Parent() || engine.Reaches(made, made, func(instr ssa.Instruction) bool { return instr == x }, nil)
	}
	return true
}

// usedInLoop reports whether the loop also uses the stream for something else, or writes to a command. For example, a
// client sends the next request only after it read the response, so the buffer has no more data.
func usedInLoop(source ssa.Value, made *ssa.Call) bool {
	fn := made.Parent()
	same := func(v ssa.Value) bool {
		v = madeFrom(v)
		return v == source || sameOrigin(v, source)
	}
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			call, ok := instr.(ssa.CallInstruction)
			if !ok || call == ssa.CallInstruction(made) || !engine.Reaches(made, instr, never, nil) || !engine.Reaches(instr, made, never, nil) {
				return false
			}
			if slices.ContainsFunc(call.Common().Args, isCommandInput) {
				return true
			}
			return call.Common().IsInvoke() && (same(call.Common().Value) || isCommandInput(call.Common().Value)) || slices.ContainsFunc(call.Common().Args, same)
		})
	})
}

// isPrompt reports whether the loop asks a question on the terminal before it reads the standard input. A terminal gives
// one line for each read, so the buffer has no more data.
func isPrompt(source ssa.Value, made *ssa.Call) bool {
	load, ok := source.(*ssa.UnOp)
	if !ok {
		return false
	}
	if input, ok := load.X.(*ssa.Global); !ok || input.String() != "os.Stdin" {
		return false
	}
	return slices.ContainsFunc(made.Parent().Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			call, ok := instr.(*ssa.Call)
			return ok && calleeOf(&call.Call) != nil && printsQuestion.MatchString(calleeOf(&call.Call).FullName()) && engine.Reaches(call, made, never, nil) && engine.Reaches(made, call, never, nil)
		})
	})
}

// isCommandInput reports whether v is the standard input of a command.
func isCommandInput(v ssa.Value) bool {
	result, ok := madeFrom(v).(*ssa.Extract)
	if !ok {
		return false
	}
	call, ok := result.Tuple.(*ssa.Call)
	if !ok {
		return false
	}
	callee := calleeOf(&call.Call)
	return callee != nil && callee.FullName() == "(*os/exec.Cmd).StdinPipe"
}
