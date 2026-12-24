package leaks

import (
	"go/constant"
	"go/token"
	"go/types"
	"regexp"
	"slices"
	"time"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// This file finds two mistakes in arithmetic: a fraction that an integer division or a conversion removes before the
// code uses it, and a random index that is never the last one.

// checkLostFractions reports the integer divisions whose fraction the code needs, and the random fractions that the
// code changes to an integer:
//
//	pages := math.Ceil(float64(total / size)) // Ceil has no effect
//	percent := done / total * 100             // 0 until done is equal to total
//	wait := time.Duration(rand.Float64()) * time.Second // always 0
//	limit := time.Duration(timeout) * time.Second // 0 for the timeout 0.5 of the type float64
func (c *checker) checkLostFractions() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				switch x := instr.(type) {
				case *ssa.Convert:
					if random := randomFractionOf(x); random != nil {
						c.reportRandomFraction(fn, random, x)
					}
				case *ssa.Call:
					callee := calleeOf(&x.Call)
					if callee == nil || callee.FullName() != "math.Ceil" && callee.FullName() != "math.Round" {
						continue
					}
					if div := integerDivision(x.Call.Args[0]); div != nil && (callee.Name() == "Ceil" || !isConst(div.Y) || !isClock(div.X)) {
						c.reportLostFraction(fn, div, x.Pos(), "math."+callee.Name()+" gets a number without a fraction, and has no effect")
					}
				case *ssa.BinOp:
					if cut := cutDuration(x); cut != nil {
						c.reportCutDuration(fn, cut, x)
						continue
					}
					if x.Op != token.MUL || !isHundred(x.Y) && !isHundred(x.X) {
						continue
					}
					part := x.X
					if isHundred(part) {
						part = x.Y
					}
					if div := integerDivision(part); div != nil && !isConst(div.Y) && !groupSize.MatchString(pathOf(div.Y)) {
						c.reportLostFraction(fn, div, x.Pos(), "the percentage is a multiple of 100")
					}
				}
			}
		}
	}
}

// groupSize matches the names of numbers that divide things into groups. The code can multiply the number of the groups
// by 100, as in packs := items / packSize; cents := packs * 100.
var groupSize = regexp.MustCompile(`(?i)(size|step|unit|batch|pack)$`)

// randomFraction matches the functions of math/rand that give a number from 0 to 1, but never 1.
var randomFraction = regexp.MustCompile(`^(\(\*)?math/rand(/v2)?\.(Rand\)\.)?Float(64|32)$`)

// randomFractionOf returns the call that gives a random fraction, if convert changes only this fraction to an integer.
func randomFractionOf(convert *ssa.Convert) *ssa.Call {
	call, ok := unconverted(convert.X).(*ssa.Call)
	if !ok || !isInteger(convert.Type()) || isInteger(convert.X.Type()) {
		return nil
	}
	if callee := calleeOf(&call.Call); callee == nil || !randomFraction.MatchString(callee.FullName()) {
		return nil
	}
	return call
}

// timeSetting matches the names of settings that a user can set to a fraction of a second or a minute.
var timeSetting = regexp.MustCompile(`(?i)(timeout|interval|delay|wait|sleep|pause|backoff|period|duration|seconds|secs?)$`)

// makesText matches the names of functions that show a duration to a person, often without the fraction.
var makesText = regexp.MustCompile(`(?i)format|string|text|human|pretty|render|print`)

// cutDuration returns the conversion of a setting that is a floating-point number to a time.Duration, if product
// multiplies the result by a second or a longer unit. The conversion removes the fraction.
func cutDuration(product *ssa.BinOp) *ssa.Convert {
	if product.Op != token.MUL || typeName(product.Type()) != "time.Duration" {
		return nil
	}
	count, unit := product.X, product.Y
	if isConst(count) {
		count, unit = unit, count
	}
	convert, ok := count.(*ssa.Convert)
	n, ok2 := unit.(*ssa.Const)
	if !ok || !ok2 || n.Value == nil || constant.Compare(n.Value, token.LSS, constant.MakeInt64(int64(time.Second))) {
		return nil
	}
	basic, ok := convert.X.Type().Underlying().(*types.Basic)
	if !ok || basic.Info()&types.IsFloat == 0 || !timeSetting.MatchString(settingName(convert.X)) {
		return nil
	}
	if usesFraction(convert) || makesText.MatchString(product.Parent().Name()) {
		return nil
	}
	return convert
}

// usesFraction reports whether the function also calculates with the number that convert changes, for example to add the
// fraction later.
func usesFraction(convert *ssa.Convert) bool {
	return slices.ContainsFunc(convert.Parent().Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			switch x := instr.(type) {
			case *ssa.BinOp:
				return (x.Op == token.SUB || x.Op == token.MUL) && (sameNumber(x.X, convert.X) || sameNumber(x.Y, convert.X)) &&
					!isInteger(x.Type())
			case *ssa.Call:
				callee := calleeOf(&x.Call)
				return callee != nil && callee.FullName() == "math.Modf" && sameNumber(x.Call.Args[0], convert.X)
			}
			return false
		})
	})
}

// settingName returns the name of the parameter, the field, or the package variable that v is a copy of. Otherwise, it
// returns "".
func settingName(v ssa.Value) string {
	switch x := engine.Origin(v).(type) {
	case *ssa.Parameter:
		return x.Name()
	case *ssa.Field:
		return x.X.Type().Underlying().(*types.Struct).Field(x.Field).Name()
	case *ssa.UnOp:
		if x.Op != token.MUL {
			return ""
		}
		switch from := x.X.(type) {
		case *ssa.FieldAddr:
			if field, ok := engine.FieldVar(from); ok {
				return field.Name()
			}
		case *ssa.Global:
			return from.Name()
		default:
			return settingName(from) // a pointer, for example a parameter
		}
	}
	return ""
}

func (c *checker) reportCutDuration(fn *ssa.Function, cut *ssa.Convert, product *ssa.BinOp) {
	name := settingName(cut.X)
	c.emit(fn, report.RuleLostFraction, cut.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		"the conversion to a duration removes the fraction",
		name+" is a floating-point number, and its conversion to time.Duration removes the fraction, so 0.5 becomes 0; convert the number to float64, and multiply it by the unit before the conversion to time.Duration",
		[]report.Evidence{
			{Pos: cut.Pos(), Label: "the conversion removes the fraction", Kind: report.StepConflict},
			{Pos: product.Pos(), Label: "the code uses the unit only here"},
		})
}

func isInteger(t types.Type) bool {
	basic, ok := t.Underlying().(*types.Basic)
	return ok && basic.Info()&types.IsInteger != 0
}

func (c *checker) reportRandomFraction(fn *ssa.Function, random *ssa.Call, convert *ssa.Convert) {
	name := calleeOf(&random.Call).Name()
	c.emit(fn, report.RuleLostFraction, random.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		"the conversion to an integer always gives 0",
		"the result of "+name+" is less than 1, so its conversion to an integer is always 0; multiply before the conversion",
		[]report.Evidence{
			{Pos: random.Pos(), Label: name + " gives a fraction from 0 to 1"},
			{Pos: convert.Pos(), Label: "the conversion removes the fraction", Kind: report.StepConflict},
		})
}

// clockPart matches the methods that give a part of a time. A larger unit of such a part has no fraction by definition:
// 999 ms after the start of a second is still in this second.
var clockPart = regexp.MustCompile(`^(Unix\w*|Nanosecond)$`)

// isClock reports whether v is a part of a time.
func isClock(v ssa.Value) bool {
	call, ok := unconverted(v).(*ssa.Call)
	if !ok {
		return false
	}
	callee := calleeOf(&call.Call)
	return callee != nil && clockPart.MatchString(callee.Name())
}

func isConst(v ssa.Value) bool {
	_, ok := v.(*ssa.Const)
	return ok
}

func isHundred(v ssa.Value) bool {
	n, ok := v.(*ssa.Const)
	return ok && n.Value != nil && constant.Compare(n.Value, token.EQL, constant.MakeInt64(100))
}

// integerDivision returns the division of two integers that v is a conversion of, or nil. If the code also uses the
// remainder of the division, it does not lose the fraction.
func integerDivision(v ssa.Value) *ssa.BinOp {
	for {
		switch x := v.(type) {
		case *ssa.Convert:
			v = x.X
		case *ssa.ChangeType:
			v = x.X
		case *ssa.BinOp:
			if x.Op == token.QUO && isInteger(x.Type()) && !usesRemainder(x) {
				return x
			}
			return nil
		default:
			return nil
		}
	}
}

// usesRemainder reports whether the function of div also computes the remainder for the same two numbers.
func usesRemainder(div *ssa.BinOp) bool {
	return slices.ContainsFunc(div.Parent().Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			rem, ok := instr.(*ssa.BinOp)
			return ok && rem.Op == token.REM && sameNumber(rem.X, div.X) && sameNumber(rem.Y, div.Y)
		})
	})
}

// sameNumber reports whether a and b are the same constant, or come from the same value or variable.
func sameNumber(a, b ssa.Value) bool {
	a, b = unconverted(a), unconverted(b)
	if a == b {
		return true
	}
	if x, ok := a.(*ssa.Const); ok {
		y, ok := b.(*ssa.Const)
		return ok && x.Value != nil && y.Value != nil && constant.Compare(x.Value, token.EQL, y.Value)
	}
	if _, ok := a.(*ssa.Call); ok {
		return false // two calls can give different numbers
	}
	return pathOf(a) == pathOf(b)
}

func (c *checker) reportLostFraction(fn *ssa.Function, div *ssa.BinOp, use token.Pos, effect string) {
	c.emit(fn, report.RuleLostFraction, div.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		"an integer division removes a fraction that the code needs",
		"the division of two integers has no fraction, so "+effect+"; convert the numbers to float64 before the division, or multiply before you divide",
		[]report.Evidence{
			{Pos: div.Pos(), Label: "the division removes the fraction here", Kind: report.StepConflict},
			{Pos: use, Label: "the code needs the fraction here"},
		})
}

// randomBelow matches the functions of math/rand that give a number from 0 to n-1.
var randomBelow = regexp.MustCompile(`^(\(\*)?math/rand(/v2)?\.(Rand\)\.)?(Intn|Int31n|Int63n|IntN|Int32N|Int64N|N)$`)

// checkRandomIndexes reports the random indexes that never select the last element:
//
//	return names[rand.Intn(len(names)-1)]
func (c *checker) checkRandomIndexes() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok {
					continue
				}
				callee := calleeOf(&call.Call)
				if callee == nil || !randomBelow.MatchString(callee.FullName()) {
					continue
				}
				list := oneLessThanLength(call.Call.Args[len(call.Call.Args)-1])
				if list != nil && !endsWithEmpty(list) && onlySelects(call, list) && !usesLast(fn, list) {
					c.reportRandomIndex(fn, call)
				}
			}
		}
	}
}

// oneLessThanLength returns the list if v is len(list)-1.
func oneLessThanLength(v ssa.Value) ssa.Value {
	minus, ok := unconverted(v).(*ssa.BinOp)
	if !ok || minus.Op != token.SUB {
		return nil
	}
	one, ok := minus.Y.(*ssa.Const)
	if !ok || one.Value == nil || !constant.Compare(one.Value, token.EQL, constant.MakeInt64(1)) {
		return nil
	}
	length, ok := unconverted(minus.X).(*ssa.Call)
	if !ok || !isBuiltin(&length.Call, "len") {
		return nil
	}
	return length.Call.Args[0]
}

func unconverted(v ssa.Value) ssa.Value {
	for {
		convert, ok := v.(*ssa.Convert)
		if !ok {
			return v
		}
		v = convert.X
	}
}

// endsWithEmpty reports whether the last element of list is often empty: the text after the last newline.
func endsWithEmpty(list ssa.Value) bool {
	if load, ok := list.(*ssa.UnOp); ok {
		if value, ok := engine.SoleValue(load.X); ok {
			list = value
		}
	}
	call, ok := list.(*ssa.Call)
	if !ok {
		return false
	}
	callee := calleeOf(&call.Call)
	return callee != nil && callee.Pkg() != nil && (callee.Pkg().Path() == "strings" || callee.Pkg().Path() == "bytes")
}

// usesLast reports whether fn has a separate use for the last element of list:
//
//	i := rand.Intn(len(list) - 1)
//	return list[i], list[len(list)-1]
func usesLast(fn *ssa.Function, list ssa.Value) bool {
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			element, ok := instr.(*ssa.IndexAddr)
			if !ok {
				return false
			}
			of := oneLessThanLength(element.Index)
			return of != nil && sameList(of, list)
		})
	})
}

// onlySelects reports whether code uses the number only to read an element of list.
func onlySelects(number ssa.Value, list ssa.Value) bool {
	selects := false
	for _, ref := range *number.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.Convert:
			if !onlySelects(x, list) {
				return false
			}
			selects = true
		case *ssa.IndexAddr:
			if x.Index != number || !sameList(x.X, list) || !onlyReadsElement(x) {
				return false
			}
			selects = true
		case *ssa.Index:
			if x.Index != number || !sameList(x.X, list) {
				return false
			}
			selects = true
		case *ssa.Lookup:
			if x.Index != number || !sameList(x.X, list) {
				return false
			}
			selects = true
		default:
			return false
		}
	}
	return selects
}

// sameList reports whether a and b are one list: the same value, or two loads of one variable or field.
func sameList(a, b ssa.Value) bool {
	if a == b {
		return true
	}
	x, ok := a.(*ssa.UnOp)
	y, ok2 := b.(*ssa.UnOp)
	return ok && ok2 && x.Op == token.MUL && y.Op == token.MUL && sameStorage(x.X, y.X)
}

func (c *checker) reportRandomIndex(fn *ssa.Function, call *ssa.Call) {
	c.emit(fn, report.RuleRandomMissesLast, call.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		"a random index never selects the last element",
		"the function gives a number that is less than its argument, so the index is never that of the last element, and the call panics if the list has one element; remove the -1",
		[]report.Evidence{{Pos: call.Pos(), Label: "the code gets the index here", Kind: report.StepConflict}})
}
