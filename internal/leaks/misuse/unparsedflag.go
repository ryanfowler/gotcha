package misuse

import (
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// makesFlag matches the functions that define a flag and give a pointer to its value.
	makesFlag = engine.NewFuncSet(map[string]string{
		"flag github.com/spf13/pflag": "Bool BoolP Duration DurationP Float32 Float32P Float64 Float64P Int IntP Int32 Int32P Int64 Int64P String " +
			"StringP StringArray StringArrayP StringSlice StringSliceP Uint UintP Uint32 Uint32P Uint64 Uint64P",
	})
	// parsesFlags matches the functions that store the values from the command line.
	parsesFlags = engine.NewFuncSet(map[string]string{"flag github.com/spf13/pflag": "Parse"})
)

// CheckUnparsedFlags reports the reads of a flag that always give the default value:
//
//	var port = *flag.Int("port", 8080, "the port") // the program parses the flags later
func CheckUnparsedFlags(c *inspect.Checker) {
	funcs := c.Prog.Funcs
	if c.Pass.Pkg.Name() == "main" && c.Prog.SSA != nil && c.Prog.SSA.Pkg != nil {
		if init := c.Prog.SSA.Pkg.Func("init"); init != nil {
			checkFlagReads(c, init)
		}
	}
	for _, fn := range funcs {
		if !c.Skip(fn.Pos()) {
			checkFlagReads(c, fn)
		}
	}
}

func checkFlagReads(c *inspect.Checker, fn *ssa.Function) {
	var reads []*ssa.UnOp
	var parses []*ssa.Call
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.UnOp:
				if made := flagOf(c, x); made != nil && !c.Skip(x.Pos()) {
					reads = append(reads, x)
				}
			case *ssa.Call:
				if callee := inspect.CalleeOf(&x.Call); parsesFlags.HasFunc(callee) {
					parses = append(parses, x)
				}
			}
		}
	}
	for _, read := range reads {
		made := flagOf(c, read)
		if isSavedDefault(c, read, made) {
			continue
		}
		if fn.Synthetic == "package initializer" {
			reportUnparsedFlag(c, fn, made, read, token.NoPos)
			continue
		}
		if slices.ContainsFunc(parses, func(parse *ssa.Call) bool { return engine.Reaches(parse, read, inspect.Never, nil) }) {
			continue
		}
		for _, parse := range parses {
			if engine.Reaches(read, parse, inspect.Never, nil) {
				reportUnparsedFlag(c, fn, made, read, parse.Pos())
				break
			}
		}
	}
}

// isSavedDefault reports whether the code compares the value with a later value of the same flag, to know whether the
// user set the flag. The code can keep the value in a package variable.
func isSavedDefault(c *inspect.Checker, read *ssa.UnOp, made *ssa.Call) bool {
	return slices.ContainsFunc(*read.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.BinOp:
			return comparesFlag(c, x, made, read)
		case *ssa.Store:
			variable, ok := x.Addr.(*ssa.Global)
			return ok && slices.ContainsFunc(c.Prog.Funcs, func(fn *ssa.Function) bool {
				return inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
					saved, ok := instr.(*ssa.UnOp)
					return ok && saved.X == variable && slices.ContainsFunc(*saved.Referrers(), func(ref ssa.Instruction) bool {
						compare, ok := ref.(*ssa.BinOp)
						return ok && comparesFlag(c, compare, made, saved)
					})
				})
			})
		}
		return false
	})
}

// comparesFlag reports whether compare has a value of the flag that is not saved.
func comparesFlag(c *inspect.Checker, compare *ssa.BinOp, made *ssa.Call, saved *ssa.UnOp) bool {
	return slices.ContainsFunc([]ssa.Value{compare.X, compare.Y}, func(v ssa.Value) bool {
		load, ok := v.(*ssa.UnOp)
		return ok && load != saved && flagOf(c, load) == made
	})
}

// flagOf returns the call that defines the flag whose value read loads, or nil.
func flagOf(c *inspect.Checker, read *ssa.UnOp) *ssa.Call {
	if read.Op != token.MUL {
		return nil
	}
	return flagBehind(c, read.X)
}

// flagBehind returns the call that defines the flag to whose value pointer refers, or nil.
func flagBehind(c *inspect.Checker, pointer ssa.Value) *ssa.Call {
	pointer = engine.Origin(pointer)
	if load, ok := pointer.(*ssa.UnOp); ok && load.Op == token.MUL {
		if variable, ok := load.X.(*ssa.Global); ok {
			pointer = c.InitialValue(variable)
		}
	}
	made, ok := pointer.(*ssa.Call)
	if !ok {
		return nil
	}
	if callee := inspect.CalleeOf(&made.Call); !makesFlag.HasFunc(callee) {
		return nil
	}
	return made
}

func reportUnparsedFlag(c *inspect.Checker, fn *ssa.Function, made *ssa.Call, read *ssa.UnOp, parse token.Pos) {
	evidence := []report.Evidence{{Pos: made.Pos(), Label: "the code defines the flag here"}}
	why := "the declaration of a package variable runs before flag.Parse"
	if parse.IsValid() {
		why = "the program parses the flags only later, at " + c.At(parse)
		evidence = append(evidence, report.Evidence{Pos: parse, Label: "the flag gets the value from the command line here"})
	}
	pos := read.Pos()
	if !pos.IsValid() {
		pos = made.Pos()
	}
	c.Emit(fn, report.RuleUnparsedFlag, pos, engine.Frame(fn).RelString(c.Pass.Pkg),
		"the code reads a flag before it gets its value",
		why+", so this read always gives the default value and the option has no effect; keep the pointer, and read the value after flag.Parse",
		append(evidence, report.Evidence{Pos: pos, Label: "this gives the default value", Kind: report.StepConflict}))
}
