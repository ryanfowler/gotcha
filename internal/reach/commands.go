package reach

import (
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file finds the functions that a library for command lines calls when the program starts. The library calls the function of
// the command that the user gives, and it does this one time. The summaries do not show this call.

// commandFields holds the fields for the function of a command, by the type without the version of its module.
var commandFields = map[string][]string{
	"github.com/peterbourgon/ff/ffcli.Command": {"Exec"},
	"github.com/spf13/cobra.Command":           {"Run", "RunE"},
	"github.com/urfave/cli.App":                {"Action"},
	"github.com/urfave/cli.Command":            {"Action"},
}

// kong calls the method Run of the type of a command. It finds the method with reflection.
const kong = "github.com/alecthomas/kong"

// commands finds the functions that the package uses only as the function of one command.
type commands struct {
	kong bool                       // the package uses kong
	name func(*ssa.Function) string // see summarizer.declared
	uses map[string]int             // 1 for the function of a command, and more for a function with other uses
}

func newCommands(pkg *types.Package, name func(*ssa.Function) string) *commands {
	usesKong := slices.ContainsFunc(pkg.Imports(), func(p *types.Package) bool { return p.Path() == kong })
	return &commands{kong: usesKong, name: name, uses: make(map[string]int)}
}

// function adds the functions that fn uses as values, and fn itself.
func (c *commands) function(fn *ssa.Function) {
	if c.kong && fn.Name() == "Run" && fn.Signature.Recv() != nil {
		c.uses[c.name(fn)]++
	}
	var ops []*ssa.Value
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			_, isCall := instr.(ssa.CallInstruction)
			_, isLiteral := instr.(*ssa.MakeClosure)
			ops = instr.Operands(ops[:0])
			for i, op := range ops {
				if (isCall || isLiteral) && i == 0 {
					continue
				}
				if used := functionOf(*op); used != nil {
					c.uses[c.name(used)]++
					if !forCommand(instr) {
						c.uses[c.name(used)]++
					}
				}
			}
		}
	}
}

// functionOf returns the function that v is, or nil.
func functionOf(v ssa.Value) *ssa.Function {
	switch x := v.(type) {
	case *ssa.Function:
		return x
	case *ssa.MakeClosure:
		return x.Fn.(*ssa.Function)
	}
	return nil
}

// forCommand reports whether instr sets the function of a command.
func forCommand(instr ssa.Instruction) bool {
	store, ok := instr.(*ssa.Store)
	if !ok {
		return false
	}
	addr, ok := store.Addr.(*ssa.FieldAddr)
	if !ok {
		return false
	}
	field, ok := engine.FieldVar(addr)
	named, isNamed := types.Unalias(engine.Deref(addr.X.Type())).(*types.Named)
	if !ok || !isNamed || named.Obj().Pkg() == nil {
		return false
	}
	path := withoutVersions(named.Obj().Pkg().Path())
	return slices.Contains(commandFields[path+"."+named.Obj().Name()], field.Name())
}

// withoutVersions returns a path of a package without the major version of its module, which can be in the middle.
func withoutVersions(path string) string {
	var short string
	for element := range strings.SplitSeq(path, "/") {
		short = engine.WithoutVersion(short + "/" + element)
	}
	return short[1:]
}

// starts returns the functions of the commands.
func (c *commands) starts() []string {
	return slices.DeleteFunc(sorted(c.uses), func(fn string) bool { return c.uses[fn] != 1 })
}
