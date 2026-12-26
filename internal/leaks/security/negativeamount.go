package security

import (
	"go/constant"
	"go/token"
	"go/types"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// changesSQL matches the functions of gorm that get a full SQL statement, or a part of it, and its arguments.
	changesSQL = engine.NewFuncSet(map[string]string{
		"gorm.io/gorm github.com/jinzhu/gorm":             "Expr",
		"(*gorm.io/gorm.DB) (*github.com/jinzhu/gorm.DB)": "Raw Exec",
	})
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
			sent, input, fill := sentNumber(amount)
			if fill == nil || reported[sent] || refusesNumber(engine.Frame(fn), sent, input, fill, refusesNegative) {
				return
			}
			reported[sent] = true
			emitNegativeAmount(c, fn, sent, name, fill, at)
		}
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			switch x := instr.(type) {
			case *ssa.BinOp:
				if field := reducedField(x); field != nil && !undoesAddition(x) {
					report(x.Y, field.Name(), x.Pos())
				}
			case *ssa.Call:
				eachReducedInSQL(x, func(amount ssa.Value, column string) { report(amount, column, x.Pos()) })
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
	if storesIn(x, field) || slices.ContainsFunc(*x.Referrers(), func(ref ssa.Instruction) bool {
		converted, ok := ref.(*ssa.Convert)
		return ok && storesIn(converted, field)
	}) {
		return field
	}
	return nil
}

// storesIn reports whether the code stores v in field.
func storesIn(v ssa.Value, field *types.Var) bool {
	return slices.ContainsFunc(*v.Referrers(), func(ref ssa.Instruction) bool {
		store, ok := ref.(*ssa.Store)
		if !ok {
			return false
		}
		addr, ok := store.Addr.(*ssa.FieldAddr)
		if !ok {
			return false
		}
		to, ok := engine.FieldVar(addr)
		return ok && to == field
	})
}

// undoesAddition reports whether the code adds a number to the same field before the subtraction x, as in the reaction to an
// error.
func undoesAddition(x *ssa.BinOp) bool {
	row, field := rowOf(x.X), loadedField(x.X)
	return engine.AnyInstr(x.Parent(), func(instr ssa.Instruction) bool {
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

// eachReducedInSQL calls visit for each argument that the SQL statement in call subtracts from a column with an amount:
//
//	db.Exec("UPDATE accounts SET balance = balance - $1 WHERE id = $2", amount, id)
func eachReducedInSQL(call *ssa.Call, visit func(amount ssa.Value, column string)) {
	callee := engine.CalleeOf(&call.Call)
	if !getsSQL.HasFunc(callee) && !changesSQL.HasFunc(callee) {
		return
	}
	args := inspect.ArgsOf(&call.Call)
	at := slices.IndexFunc(args, func(arg ssa.Value) bool { _, ok := inspect.StringConst(arg); return ok })
	if at < 0 {
		return
	}
	text, _ := inspect.StringConst(args[at])
	for _, reduced := range reducedColumns(text) {
		if index := at + 1 + reduced.argument; index < len(args) {
			visit(inspect.MadeFrom(args[index]), reduced.column)
		}
	}
}

// A reducedColumn is a column with an amount from which an SQL statement subtracts one of its arguments.
type reducedColumn struct {
	column   string
	argument int // the index of the argument
}

// reducedColumns returns the columns that an SQL statement changes to a smaller amount, as in balance = balance - $1. The
// statement can also be only the new value, as in balance - ?. The result is nil if the statement examines an argument
// itself, as in $1 > 0.
func reducedColumns(statement string) (columns []reducedColumn) {
	words := sqlWords(statement)
	marks := 0 // the number of question marks before a word
	for i, word := range words {
		argument := -1
		if word == "?" {
			argument = marks
			marks++
		} else if number, ok := strings.CutPrefix(word, "$"); ok {
			if n, err := strconv.Atoi(number); err == nil {
				argument = n - 1
			}
		}
		if argument < 0 {
			continue
		}
		if i+1 < len(words) && words[i+1] == ">" {
			return nil
		}
		if i < 2 || words[i-1] != "-" || !inspect.NamesAmount.Matches(words[i-2]) {
			continue
		}
		if i == 2 || i > 3 && words[i-3] == "=" && strings.EqualFold(words[i-4], words[i-2]) {
			columns = append(columns, reducedColumn{words[i-2], argument})
		}
	}
	return columns
}

// sqlWords returns the names, the arguments, and the operators of an SQL statement, without literal texts, comments, the
// table before the name of a column, and the types of casts.
func sqlWords(statement string) (words []string) {
	isName := func(c rune) bool { return c == '_' || c == '$' || unicode.IsLetter(c) || unicode.IsDigit(c) }
	after := func(end string) { // continues after the next end
		_, statement, _ = strings.Cut(statement, end)
	}
	for statement != "" {
		size := strings.IndexFunc(statement, func(c rune) bool { return !isName(c) })
		if size < 0 {
			size = len(statement)
		}
		if size > 0 {
			words = append(words, statement[:size])
			statement = statement[size:]
			continue
		}
		first := statement[0]
		switch {
		case strings.HasPrefix(statement, "--"):
			after("\n")
		case strings.HasPrefix(statement, "/*"):
			after("*/")
		case strings.HasPrefix(statement, "::"):
			statement = strings.TrimLeftFunc(statement[2:], isName)
		case first == '\'':
			statement = statement[1:]
			after("'")
			words = append(words, "''")
		case first == '.' && len(words) > 0:
			words = words[:len(words)-1]
			statement = statement[1:]
		default:
			if !strings.ContainsRune(" \t\r\n\"`", rune(first)) {
				words = append(words, statement[:1])
			}
			statement = statement[1:]
		}
	}
	return words
}

// sentNumber returns the field that v reads, the variable with the request, and the call that fills it, if v is a number
// that can be negative. The field can be in an element of a list, as in item.Quantity for the range of order.Items.
func sentNumber(v ssa.Value) (field *types.Var, input *ssa.Alloc, fill *ssa.Call) {
	load, ok := engine.Origin(inspect.Unconverted(engine.Origin(v))).(*ssa.UnOp)
	if !ok || !inspect.IsBasic(load.Type(), types.IsNumeric) || inspect.IsBasic(load.Type(), types.IsUnsigned) {
		return nil, nil, nil
	}
	addr, ok := load.X.(*ssa.FieldAddr)
	if !ok || !takesNumber(addr, permitsNegative) {
		return nil, nil, nil
	}
	return sentField(load, addr)
}

// readsOwnJSON reports whether a method of the program reads the values of type t from JSON.
func readsOwnJSON(t types.Type) bool {
	if _, isPointer := t.Underlying().(*types.Pointer); !isPointer {
		t = types.NewPointer(t)
	}
	return inspect.HasMethod(t, "UnmarshalJSON")
}

// sentField returns the field at addr that load reads, the variable with the request, and the call that fills it, if the
// field comes from a request and no method of the program reads it from the JSON.
func sentField(load *ssa.UnOp, addr *ssa.FieldAddr) (field *types.Var, input *ssa.Alloc, fill *ssa.Call) {
	if readsOwnJSON(load.Type()) {
		return nil, nil, nil
	}
	field, _ = engine.FieldVar(addr)
	var place ssa.Value = addr.X
	for range engine.MaxSteps {
		if readsOwnJSON(place.Type()) {
			return nil, nil, nil
		}
		switch x := engine.Origin(place).(type) {
		case *ssa.FieldAddr:
			place = x.X
		case *ssa.IndexAddr:
			place = x.X
		case *ssa.UnOp:
			place = x.X
		case *ssa.Alloc:
			if fill := filledBefore(x, load); fill != nil {
				return field, x, fill
			}
			element := onlyStored(x)
			if element == nil {
				return nil, nil, nil
			}
			place = element
		default:
			return nil, nil, nil
		}
	}
	return nil, nil, nil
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

// takesNumber reports whether the tag of the field at addr has only the options in permitted for a validator.
func takesNumber(addr *ssa.FieldAddr, permitted []string) bool {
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
			if name != "" && !slices.Contains(permitted, name) {
				return false
			}
		}
	}
	return true
}

// refusesNumber reports whether fn, or a function literal in it, possibly refuses a number in the field sent, which the
// call fill gets from a request and stores in input. refuses examines the uses of a value that the code reads from the field.
func refusesNumber(fn *ssa.Function, sent *types.Var, input *ssa.Alloc, fill *ssa.Call, refuses func(ssa.Value) bool) bool {
	if slices.ContainsFunc(fn.AnonFuncs, func(inner *ssa.Function) bool { return refusesNumber(inner, sent, input, fill, refuses) }) {
		return true
	}
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.UnOp:
			return loadedField(x) == sent && refuses(x)
		case *ssa.Call:
			if x == fill || inspect.FillsFromRequest(x) || examinesTags.HasFunc(engine.CalleeOf(&x.Call)) {
				return false
			}
			return slices.ContainsFunc(inspect.ArgsOf(&x.Call), func(arg ssa.Value) bool {
				arg = inspect.MadeFrom(arg)
				if load, ok := arg.(*ssa.UnOp); ok && load.X == ssa.Value(input) {
					return true // input.Validate()
				}
				if addr, ok := arg.(*ssa.FieldAddr); ok {
					field, _ := engine.FieldVar(addr)
					return field == sent
				}
				return arg == ssa.Value(input)
			})
		}
		return false
	})
}

func refusesNegative(v ssa.Value) bool { return refusesValue(v, make(map[ssa.Value]bool)) }

// refusesValue reports whether the code possibly refuses a negative number v, or a number that it calculates from v. A test
// against an amount, as in account.Balance < v, does not refuse a negative number. seen has the numbers that the search
// examined before.
func refusesValue(v ssa.Value, seen map[ssa.Value]bool) bool {
	if seen[v] {
		return false
	}
	seen[v] = true
	return slices.ContainsFunc(*v.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.Convert, *ssa.ChangeType, *ssa.Phi:
			return refusesValue(x.(ssa.Value), seen)
		case *ssa.BinOp:
			other := x.X
			if other == v {
				other = x.Y
			}
			switch x.Op {
			case token.EQL, token.NEQ:
				k, ok := other.(*ssa.Const)
				return !ok || k.Value == nil || constant.Sign(k.Value) != 0
			case token.LSS, token.LEQ, token.GTR, token.GEQ:
				field := loadedField(other) // nil for a constant, which can be the smallest number
				return field == nil || !inspect.NamesAmount.Matches(field.Name())
			case token.ADD, token.SUB, token.MUL:
				if field := loadedField(other); field != nil && inspect.NamesAmount.Matches(field.Name()) {
					return false // the new amount
				}
				return refusesValue(x, seen)
			}
			return false
		case *ssa.Store:
			variable, ok := x.Addr.(*ssa.Alloc)
			return ok && slices.ContainsFunc(*variable.Referrers(), func(ref ssa.Instruction) bool {
				if load, ok := ref.(*ssa.UnOp); ok {
					return refusesValue(load, seen)
				}
				_, captured := ref.(*ssa.MakeClosure)
				return captured
			})
		case *ssa.Call: // a call that gets the number as an interface, such as Printf or Exec, has a MakeInterface before it
			_, builtin := x.Call.Value.(*ssa.Builtin)
			return !builtin || inspect.IsBuiltin(&x.Call, "max")
		}
		return false
	})
}
