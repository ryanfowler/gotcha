package leaks

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"os"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// lacksZero reports whether number is a usual file mode without the 0 at the start.
func lacksZero(number string) bool {
	return len(number) == 3 && number[0] != '0' && madeOf(number, "01234567")
}

// correctModes holds decimal numbers that are equal to a usual file mode, such as 420 for 0644.
var correctModes = map[string]bool{"256": true, "416": true, "420": true, "436": true, "511": true}

// checkFileModes reports the file modes that are decimal numbers:
//
//	os.WriteFile(name, data, 644) // the mode is 01204
func (c *checker) checkFileModes() {
	for _, fn := range c.prog.Funcs {
		syntax := fn.Syntax()
		if c.skip(fn.Pos()) || syntax == nil {
			continue
		}
		ast.Inspect(syntax, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.FuncLit:
				return x == syntax // the literal is a different function
			case *ast.CallExpr:
				return !c.opensExisting(x)
			case *ast.BasicLit:
				if x.Kind == token.INT && lacksZero(x.Value) && !correctModes[x.Value] && isFileMode(c.pass.TypesInfo.TypeOf(x)) {
					c.reportFileMode(fn, x)
				}
			}
			return true
		})
	}
}

// opensExisting reports whether call opens a file and never makes one, so the file mode has no effect.
func (c *checker) opensExisting(call *ast.CallExpr) bool {
	callee, ok := c.objectOf(call.Fun).(*types.Func)
	if !ok || !engine.FuncIs(callee, "os.OpenFile") || len(call.Args) != 3 {
		return false
	}
	flags := c.pass.TypesInfo.Types[call.Args[1]].Value
	if flags == nil {
		return false
	}
	value, _ := constant.Int64Val(flags)
	return value&int64(os.O_CREATE) == 0
}

func isFileMode(t types.Type) bool {
	return t != nil && engine.TypeIs(types.Unalias(t), "io/fs.FileMode")
}

func (c *checker) reportFileMode(fn *ssa.Function, mode *ast.BasicLit) {
	var value int
	fmt.Sscanf(mode.Value, "%d", &value)
	c.emit(fn, report.RuleDecimalFileMode, mode.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		"the file mode is a decimal number",
		fmt.Sprintf("the file mode %s is a decimal number, and it is equal to the octal mode 0%o; write 0%s", mode.Value, value, mode.Value),
		[]report.Evidence{{Pos: mode.Pos(), Label: "the code uses a decimal number here", Kind: report.StepConflict}})
}
