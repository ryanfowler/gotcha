package leaks

import (
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// makesFlag matches the functions that define a flag and give a pointer to its value.
	makesFlag = newFuncSet(map[string]string{
		"flag github.com/spf13/pflag": "Bool BoolP Duration DurationP Float32 Float32P Float64 Float64P Int IntP Int32 Int32P Int64 Int64P String " +
			"StringP StringArray StringArrayP StringSlice StringSliceP Uint UintP Uint32 Uint32P Uint64 Uint64P",
	})
	// parsesFlags matches the functions that store the values from the command line.
	parsesFlags = newFuncSet(map[string]string{"flag github.com/spf13/pflag": "Parse"})
)

// checkUnparsedFlags reports the reads of a flag that always give the default value:
//
//	var port = *flag.Int("port", 8080, "the port") // the program parses the flags later
func (c *checker) checkUnparsedFlags() {
	funcs := c.prog.Funcs
	if c.pass.Pkg.Name() == "main" && c.prog.SSA != nil && c.prog.SSA.Pkg != nil {
		if init := c.prog.SSA.Pkg.Func("init"); init != nil {
			c.checkFlagReads(init)
		}
	}
	for _, fn := range funcs {
		if !c.skip(fn.Pos()) {
			c.checkFlagReads(fn)
		}
	}
}

func (c *checker) checkFlagReads(fn *ssa.Function) {
	var reads []*ssa.UnOp
	var parses []*ssa.Call
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.UnOp:
				if made := c.flagOf(x); made != nil && !c.skip(x.Pos()) {
					reads = append(reads, x)
				}
			case *ssa.Call:
				if callee := calleeOf(&x.Call); parsesFlags.hasFunc(callee) {
					parses = append(parses, x)
				}
			}
		}
	}
	for _, read := range reads {
		made := c.flagOf(read)
		if c.isSavedDefault(read, made) {
			continue
		}
		if fn.Synthetic == "package initializer" {
			c.reportUnparsedFlag(fn, made, read, token.NoPos)
			continue
		}
		for _, parse := range parses {
			if engine.Reaches(read, parse, never, nil) && !engine.Reaches(parse, read, never, nil) {
				c.reportUnparsedFlag(fn, made, read, parse.Pos())
				break
			}
		}
	}
}

// isSavedDefault reports whether the code compares the value with a later value of the same flag, to know whether the
// user set the flag. The code can keep the value in a package variable.
func (c *checker) isSavedDefault(read *ssa.UnOp, made *ssa.Call) bool {
	return slices.ContainsFunc(*read.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.BinOp:
			return c.comparesFlag(x, made, read)
		case *ssa.Store:
			variable, ok := x.Addr.(*ssa.Global)
			return ok && slices.ContainsFunc(c.prog.Funcs, func(fn *ssa.Function) bool {
				return anyInstr(fn, func(instr ssa.Instruction) bool {
					saved, ok := instr.(*ssa.UnOp)
					return ok && saved.X == variable && slices.ContainsFunc(*saved.Referrers(), func(ref ssa.Instruction) bool {
						compare, ok := ref.(*ssa.BinOp)
						return ok && c.comparesFlag(compare, made, saved)
					})
				})
			})
		}
		return false
	})
}

// comparesFlag reports whether compare has a value of the flag that is not saved.
func (c *checker) comparesFlag(compare *ssa.BinOp, made *ssa.Call, saved *ssa.UnOp) bool {
	return slices.ContainsFunc([]ssa.Value{compare.X, compare.Y}, func(v ssa.Value) bool {
		load, ok := v.(*ssa.UnOp)
		return ok && load != saved && c.flagOf(load) == made
	})
}

func anyInstr(fn *ssa.Function, match func(ssa.Instruction) bool) bool {
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool { return slices.ContainsFunc(b.Instrs, match) })
}

// flagOf returns the call that defines the flag whose value read loads, or nil.
func (c *checker) flagOf(read *ssa.UnOp) *ssa.Call {
	if read.Op != token.MUL {
		return nil
	}
	return c.flagBehind(read.X)
}

// flagBehind returns the call that defines the flag to whose value pointer refers, or nil.
func (c *checker) flagBehind(pointer ssa.Value) *ssa.Call {
	pointer = engine.Origin(pointer)
	if load, ok := pointer.(*ssa.UnOp); ok && load.Op == token.MUL {
		if variable, ok := load.X.(*ssa.Global); ok {
			pointer = c.initialValue(variable)
		}
	}
	made, ok := pointer.(*ssa.Call)
	if !ok {
		return nil
	}
	if callee := calleeOf(&made.Call); !makesFlag.hasFunc(callee) {
		return nil
	}
	return made
}

// initialValue returns the value that the declaration of a package variable gives it. It returns nil if a different
// statement of the package can replace this value.
func (c *checker) initialValue(variable *ssa.Global) ssa.Value {
	if c.initialValues == nil {
		c.initialValues = make(map[*ssa.Global]ssa.Value)
		visit := func(instr ssa.Instruction) bool {
			if store, ok := instr.(*ssa.Store); ok {
				if global, ok := store.Addr.(*ssa.Global); ok {
					value := store.Val
					if _, again := c.initialValues[global]; again || store.Parent().Synthetic != "package initializer" {
						value = nil
					}
					c.initialValues[global] = value
				}
			}
			return false
		}
		if c.prog.SSA != nil && c.prog.SSA.Pkg != nil {
			if init := c.prog.SSA.Pkg.Func("init"); init != nil {
				anyInstr(init, visit)
			}
		}
		for _, fn := range c.prog.Funcs {
			anyInstr(fn, visit)
		}
	}
	return c.initialValues[variable]
}

func (c *checker) reportUnparsedFlag(fn *ssa.Function, made *ssa.Call, read *ssa.UnOp, parse token.Pos) {
	evidence := []report.Evidence{{Pos: made.Pos(), Label: "the code defines the flag here"}}
	why := "the declaration of a package variable runs before flag.Parse"
	if parse.IsValid() {
		why = "the program parses the flags only later, at " + c.at(parse)
		evidence = append(evidence, report.Evidence{Pos: parse, Label: "the flag gets the value from the command line here"})
	}
	pos := read.Pos()
	if !pos.IsValid() {
		pos = made.Pos()
	}
	c.emit(fn, report.RuleUnparsedFlag, pos, engine.Frame(fn).RelString(c.pass.Pkg),
		"the code reads a flag before it gets its value",
		why+", so this read always gives the default value and the option has no effect; keep the pointer, and read the value after flag.Parse",
		append(evidence, report.Evidence{Pos: pos, Label: "this gives the default value", Kind: report.StepConflict}))
}
