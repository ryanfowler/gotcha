package security

import (
	"go/token"
	"go/types"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// makesSQL matches the function of gorm that makes a part of an SQL statement with arguments.
	makesSQL = engine.NewFuncSet(map[string]string{"gorm.io/gorm github.com/jinzhu/gorm": "Expr"})
	// examinesTags matches the methods that examine a struct only with the tags of its fields.
	examinesTags = engine.NewFuncSet(map[string]string{"(*github.com/go-playground/validator/v*.Validate) (*github.com/go-playground/validator.Validate)": "Struct StructCtx"})
	// permitsNegative has the options of a validator that a negative number can satisfy.
	permitsNegative = inspect.Words("required omitempty omitnil numeric number max lt lte dive")
)

// CheckNegativeAmounts reports the subtraction of a number that a client can make negative:
//
//	c.ShouldBindJSON(&input)
//	if account.Balance < input.Amount {
//		return // does not refuse -100
//	}
//	account.Balance -= input.Amount // -100 adds money to the account
//
// The rule is silent if the function possibly refuses a negative number.
func CheckNegativeAmounts(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		reported := make(map[*types.Var]bool)
		report := func(amount ssa.Value, name string, at token.Pos) {
			sent, fill := sentNumber(amount)
			if fill == nil || reported[sent] || refusesNumber(engine.Frame(fn), sent, fill) {
				return
			}
			reported[sent] = true
			emitNegativeAmount(c, fn, sent, name, fill, at)
		}
		inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
			switch x := instr.(type) {
			case *ssa.BinOp:
				if field := reducedField(x); field != nil && !undoesAddition(x) {
					report(x.Y, field.Name(), x.Pos())
				}
			case *ssa.Call:
				if amount, name := reducedInSQL(x); amount != nil {
					report(amount, name, x.Pos())
				}
			}
			return false
		})
	}
}

func emitNegativeAmount(c *inspect.Checker, fn *ssa.Function, sent *types.Var, name string, fill *ssa.Call, at token.Pos) {
	c.Emit(fn, report.RuleNegativeAmount, at, engine.Frame(fn).RelString(c.Pass.Pkg),
		"a client can send a negative number",
		"the code subtracts the field "+sent.Name()+" of the request from "+name+", and no code refuses a negative number, so a client can increase "+name+"; refuse the request if "+sent.Name()+" is not more than 0",
		[]report.Evidence{
			{Pos: fill.Pos(), Label: "the request sets " + sent.Name() + " here"},
			{Pos: at, Label: "a negative number increases " + name + " here", Kind: report.StepConflict},
		})
}

// reducedField returns the field that the code replaces with the result of the subtraction x, such as Balance, or nil.
func reducedField(x *ssa.BinOp) *types.Var {
	if x.Op != token.SUB {
		return nil
	}
	field := loadedField(x.X)
	if field == nil || !inspect.NamesAmount.Matches(field.Name()) {
		return nil
	}
	var result ssa.Value = x
	for _, ref := range *x.Referrers() {
		if converted, ok := ref.(*ssa.Convert); ok {
			result = converted
		}
	}
	for _, ref := range *result.Referrers() {
		if store, ok := ref.(*ssa.Store); ok {
			if addr, ok := store.Addr.(*ssa.FieldAddr); ok {
				if to, ok := engine.FieldVar(addr); ok && to == field {
					return field
				}
			}
		}
	}
	return nil
}

// undoesAddition reports whether the code adds a number to the same field before the subtraction x, as in the reaction to an
// error.
func undoesAddition(x *ssa.BinOp) bool {
	row, field := rowOf(x.X), loadedField(x.X)
	return inspect.AnyInstr(x.Parent(), func(instr ssa.Instruction) bool {
		add, ok := instr.(*ssa.BinOp)
		return ok && add.Op == token.ADD && loadedField(add.X) == field && rowOf(add.X) == row && inspect.CanFollow(add, x) && !inspect.CanFollow(x, add)
	})
}

// rowOf returns the struct whose field v reads. loadedField must know the field.
func rowOf(v ssa.Value) ssa.Value {
	return engine.Origin(engine.Origin(inspect.Unconverted(engine.Origin(v))).(*ssa.UnOp).X.(*ssa.FieldAddr).X)
}

// loadedField returns the field of a struct that v reads, or nil.
func loadedField(v ssa.Value) *types.Var {
	load, ok := engine.Origin(inspect.Unconverted(engine.Origin(v))).(*ssa.UnOp)
	if !ok {
		return nil
	}
	addr, ok := load.X.(*ssa.FieldAddr)
	if !ok {
		return nil
	}
	field, _ := engine.FieldVar(addr)
	return field
}

// reducedInSQL returns the argument that an SQL statement subtracts from a column, and the name of the column:
//
//	db.Exec("UPDATE accounts SET balance = balance - $1 WHERE id = $2", amount, id)
func reducedInSQL(call *ssa.Call) (amount ssa.Value, column string) {
	callee := inspect.CalleeOf(&call.Call)
	if !getsSQL.HasFunc(callee) && !addsSQL.HasFunc(callee) && !makesSQL.HasFunc(callee) {
		return nil, ""
	}
	args := inspect.ArgsOf(&call.Call)
	at := slices.IndexFunc(args, func(arg ssa.Value) bool { _, ok := inspect.StringConst(arg); return ok })
	if at < 0 {
		return nil, ""
	}
	text, _ := inspect.StringConst(args[at])
	column, index := reducedColumn(text)
	if index < 0 || at+1+index >= len(args) {
		return nil, ""
	}
	return inspect.MadeFrom(args[at+1+index]), column
}

// reducedColumn returns the column with an amount from which the SQL statement subtracts one of its arguments, and the
// index of the argument, or -1.
func reducedColumn(statement string) (column string, argument int) {
	words := strings.Fields(strings.NewReplacer("-", " - ", ",", " , ", "(", " ( ", ")", " ) ", ";", " ; ").Replace(statement))
	marks := 0 // the number of question marks before a word
	for i, word := range words {
		if i > 1 && words[i-1] == "-" && inspect.NamesAmount.Matches(words[i-2]) {
			if word == "?" {
				return words[i-2], marks
			}
			if number, ok := strings.CutPrefix(word, "$"); ok {
				number, _, _ = strings.Cut(number, "::")
				if n, err := strconv.Atoi(number); err == nil {
					return words[i-2], n - 1
				}
			}
		}
		marks += strings.Count(word, "?")
	}
	return "", -1
}

// sentNumber returns the field that v reads and the call that fills it from a request, if v is a number that can be
// negative. The field can be in an element of a list, as in item.Quantity for the range of order.Items.
func sentNumber(v ssa.Value) (*types.Var, *ssa.Call) {
	load, ok := engine.Origin(inspect.Unconverted(engine.Origin(v))).(*ssa.UnOp)
	if !ok || !inspect.IsBasic(load.Type(), types.IsNumeric) || inspect.IsBasic(load.Type(), types.IsUnsigned) {
		return nil, nil
	}
	addr, ok := load.X.(*ssa.FieldAddr)
	if !ok || !takesNegative(addr) {
		return nil, nil
	}
	field, _ := engine.FieldVar(addr)
	var place ssa.Value = addr.X
	for range engine.MaxSteps {
		switch x := engine.Origin(place).(type) {
		case *ssa.FieldAddr:
			place = x.X
		case *ssa.IndexAddr:
			place = x.X
		case *ssa.UnOp:
			place = x.X
		case *ssa.Alloc:
			if fill := filledBefore(x, load); fill != nil {
				return field, fill
			}
			element := onlyStored(x)
			if element == nil {
				return nil, nil
			}
			place = element
		default:
			return nil, nil
		}
	}
	return nil, nil
}

// onlyStored returns the value that the code stores in variable, if there is exactly one such place, or nil.
func onlyStored(variable *ssa.Alloc) (value ssa.Value) {
	for _, ref := range *variable.Referrers() {
		if store, ok := ref.(*ssa.Store); ok && store.Addr == ssa.Value(variable) {
			if value != nil {
				return nil
			}
			value = store.Val
		}
	}
	return value
}

// takesNegative reports whether the tag of the field at addr lets a request select a negative number.
func takesNegative(addr *ssa.FieldAddr) bool {
	object, ok := addr.X.Type().Underlying().(*types.Pointer).Elem().Underlying().(*types.Struct)
	if !ok {
		return false
	}
	tag := reflect.StructTag(object.Tag(addr.Field))
	if isSetByOther(tag) {
		return false
	}
	for _, key := range []string{"binding", "validate", "valid"} {
		for option := range strings.SplitSeq(tag.Get(key), ",") {
			name, _, _ := strings.Cut(strings.TrimSpace(option), "=")
			if name != "" && !slices.Contains(permitsNegative, name) {
				return false
			}
		}
	}
	return true
}

// refusesNumber reports whether fn, or a function literal in it, possibly refuses a negative number in the field sent, which
// the call fill gets from a request.
func refusesNumber(fn *ssa.Function, sent *types.Var, fill *ssa.Call) bool {
	if slices.ContainsFunc(fn.AnonFuncs, func(inner *ssa.Function) bool { return refusesNumber(inner, sent, fill) }) {
		return true
	}
	return inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.UnOp:
			return loadedField(x) == sent && refusesValue(x, 0)
		case *ssa.Call:
			return x != fill && getsRequest(x, fill) && !examinesTags.HasFunc(inspect.CalleeOf(&x.Call)) && !fillsStruct(x)
		}
		return false
	})
}

// getsRequest reports whether call gets the full struct that fill fills, as in input.Validate().
func getsRequest(call, fill *ssa.Call) bool {
	filled, ok := boxedVariable(fill.Call.Args[len(fill.Call.Args)-1])
	return ok && slices.ContainsFunc(inspect.ArgsOf(&call.Call), func(arg ssa.Value) bool {
		arg = inspect.MadeFrom(arg)
		if load, ok := arg.(*ssa.UnOp); ok {
			arg = load.X
		}
		return arg == ssa.Value(filled)
	})
}

// refusesValue reports whether the code possibly refuses a negative number v, or a number that it calculates from v. A test
// against an amount, as in account.Balance < v, does not refuse a negative number.
func refusesValue(v ssa.Value, depth int) bool {
	if depth == engine.MaxSteps {
		return true
	}
	return slices.ContainsFunc(*v.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.Convert, *ssa.ChangeType, *ssa.Phi:
			return refusesValue(x.(ssa.Value), depth+1)
		case *ssa.BinOp:
			other := x.X
			if other == v {
				other = x.Y
			}
			switch x.Op {
			case token.LSS, token.LEQ, token.GTR, token.GEQ:
				field := loadedField(other) // nil for a constant, which can be the smallest number
				return field == nil || !inspect.NamesAmount.Matches(field.Name())
			case token.ADD, token.SUB, token.MUL:
				if field := loadedField(other); field != nil && inspect.NamesAmount.Matches(field.Name()) {
					return false // the new amount
				}
				return refusesValue(x, depth+1)
			}
			return false
		case *ssa.Call: // a call that gets the number as an interface, such as Printf or Exec, has a MakeInterface before it
			_, builtin := x.Call.Value.(*ssa.Builtin)
			return !builtin || inspect.IsBuiltin(&x.Call, "max")
		}
		return false
	})
}
