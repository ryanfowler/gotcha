package misuse

import (
	"fmt"
	"go/constant"
	"go/token"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// keepsEnd matches the functions whose result has the same end as the first argument.
	keepsEnd = inspect.NewFuncSet(map[string]string{"strings": "ToLower ToUpper TrimLeft TrimPrefix"})
	// needsNumber matches the functions that refuse a text with a newline.
	needsNumber = inspect.NewFuncSet(map[string]string{
		"strconv": "Atoi ParseInt ParseUint ParseFloat ParseBool",
		"time":    "ParseDuration",
	})
)

// CheckUntrimmedLines reports the uses of a line with its newline that are never correct:
//
//	line, err := reader.ReadString('\n')
//	if line == "exit" { // the line is "exit\n"
//
// The last line of the input can have no newline. ReadString then also gives io.EOF. Thus the
// rule is silent if the code tests for io.EOF and then uses that line, or uses it only after a failure.
func CheckUntrimmedLines(c *inspect.Checker) {
	c.EachNamedCall(func(fn *ssa.Function, read *ssa.Call, name string) {
		if name != "(*bufio.Reader).ReadString" {
			return
		}
		k, ok := read.Call.Args[1].(*ssa.Const)
		if !ok || k.Value == nil {
			return
		}
		end := string(rune(k.Int64()))
		lines := linesFrom(read)
		complete := func(text string) bool { // the code also compares the line with text and its end
			return slices.ContainsFunc(lines, func(line ssa.Value) bool {
				return slices.ContainsFunc(inspect.UsesOfObject(line), func(ref ssa.Instruction) bool {
					other, ok := comparedText(ref, line)
					return ok && strings.HasSuffix(other, end) && strings.HasPrefix(other, text)
				})
			})
		}
		for _, line := range lines {
			for _, use := range inspect.UsesOfObject(line) {
				what := ""
				if text, ok := comparedText(use, line); ok {
					if text == "" || strings.HasSuffix(text, end) || complete(text) {
						continue
					}
					what = fmt.Sprintf("it is never equal to %q", text)
				} else if call, ok := use.(*ssa.Call); ok && inspect.CalleeOf(&call.Call) != nil {
					switch name := inspect.CalleeOf(&call.Call).FullName(); {
					case needsNumber.Has(name):
						what = inspect.CalleeOf(&call.Call).Name() + " always refuses it"
					case opensPath.Has(name) && engine.Origin(call.Call.Args[0]) == line:
						what = "it is not the path of the file"
					}
				}
				if what != "" && !usedAfterFailure(read, use) {
					reportUntrimmedLine(c, fn, read, use, end, what)
				}
			}
		}
	})
}

func reportUntrimmedLine(c *inspect.Checker, fn *ssa.Function, read *ssa.Call, use ssa.Instruction, end, what string) {
	c.Emit(fn, report.RuleUntrimmedLine, use.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the code uses a line with its delimiter",
		fmt.Sprintf("the text that ReadString gives at %s has %q at its end, so %s; use strings.TrimSpace first", c.At(read.Pos()), end, what),
		[]report.Evidence{
			{Pos: read.Pos(), Label: "the text keeps its delimiter"},
			{Pos: use.Pos(), Label: "this use needs a text without the delimiter", Kind: report.StepConflict},
		})
}

// linesFrom returns the values that have the line from read with its end.
func linesFrom(read *ssa.Call) (lines []ssa.Value) {
	lines = append(lines, inspect.ResultsOf(read, 0)...)
	for i := 0; i < len(lines) && i < engine.MaxSteps; i++ {
		for _, use := range inspect.UsesOfObject(lines[i]) {
			if x, ok := use.(*ssa.Call); ok && keepsEnd.HasFunc(inspect.CalleeOf(&x.Call)) && engine.Origin(x.Call.Args[0]) == lines[i] {
				lines = append(lines, x)
			}
		}
	}
	return lines
}

// comparedText returns the constant text with which use compares line.
func comparedText(use ssa.Instruction, line ssa.Value) (string, bool) {
	compare, ok := use.(*ssa.BinOp)
	if !ok || compare.Op != token.EQL && compare.Op != token.NEQ {
		return "", false
	}
	other := compare.X
	if engine.Origin(other) == line {
		other = compare.Y
	}
	k, ok := other.(*ssa.Const)
	if !ok || k.Value == nil || k.Value.Kind() != constant.String {
		return "", false
	}
	return constant.StringVal(k.Value), true
}

// usedAfterFailure reports whether use can get the text that read gives together with io.EOF, after a
// test for that error, or whether use runs only if read failed.
func usedAfterFailure(read *ssa.Call, use ssa.Instruction) bool {
	failed := false
	engine.Conditions(use, func(branch *ssa.If, holds bool) {
		compare, ok := branch.Cond.(*ssa.BinOp)
		failed = failed || ok && engine.IsNilConst(compare.Y) && inspect.IsErrorOf(compare.X, read) && (compare.Op == token.NEQ && holds || compare.Op == token.EQL && !holds)
	})
	if failed {
		return true
	}
	again := func(instr ssa.Instruction) bool { return instr == read }
	for _, err := range inspect.ResultsOf(read, 1) {
		for _, ref := range inspect.UsesOfObject(err) {
			test, isEOF := testsEOF(ref)
			if test == nil {
				continue
			}
			for _, user := range *test.Referrers() {
				branch, ok := user.(*ssa.If)
				if !ok {
					continue
				}
				after := branch.Block().Succs[1]
				if isEOF {
					after = branch.Block().Succs[0]
				}
				if engine.Reaches(branch, use, again, func(from, to *ssa.BasicBlock) bool {
					return from == branch.Block() && to != after
				}) {
					return true
				}
			}
		}
	}
	return false
}

// testsEOF returns the condition that ref calculates from an error and io.EOF, and the value that
// it has for io.EOF. The condition is nil if ref is a different instruction.
func testsEOF(ref ssa.Instruction) (test ssa.Value, isEOF bool) {
	switch x := ref.(type) {
	case *ssa.BinOp:
		if (x.Op == token.EQL || x.Op == token.NEQ) && (isEOFValue(x.X) || isEOFValue(x.Y)) {
			return x, x.Op == token.EQL
		}
	case *ssa.Call:
		if f := inspect.CalleeOf(&x.Call); engine.FuncIs(f, "errors.Is") && isEOFValue(x.Call.Args[1]) {
			return x, true
		}
	}
	return nil, false
}

func isEOFValue(v ssa.Value) bool {
	load, ok := v.(*ssa.UnOp)
	if !ok {
		return false
	}
	global, ok := load.X.(*ssa.Global)
	return ok && global.Pkg.Pkg.Path() == "io" && global.Name() == "EOF"
}
