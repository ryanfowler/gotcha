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

// passwordColumns has the usual names of a column with a password, in the form of a token of an inspect.SQLStatement.
var passwordColumns = inspect.Words("PASSWORD PASSWD PASS USER_PASSWORD USER_PASSWD USER_PASS USERPASSWORD USERPASS U_PASSWORD UPASS")

// CheckPlainPasswords reports the queries that compare the stored password with the password of a request:
//
//	db.Where("name = ? AND password = ?", body.Name, body.Password).First(&user)
//	if user.Password != body.Password {
//
// The query finds the row, and the values are equal, only if the database contains the password itself.
func CheckPlainPasswords(c *inspect.Checker) {
	reported := make(map[*ssa.Function]bool) // a function can compare one password many times
	eachPasswordComparison(c, func(fn *ssa.Function, pos token.Pos, password ssa.Value, compares string) {
		if source := sqlFlow.given(engine.Origin(password)); source != nil && !reported[fn] && !changesPassword(source) {
			reported[fn] = true
			reportPlainPassword(c, fn, pos, source, compares)
		}
	})
}

// eachPasswordComparison calls visit for each comparison of the stored password with a different value: in a query, and in
// a condition of the code. compares has the words for the comparison in a message.
func eachPasswordComparison(c *inspect.Checker, visit func(fn *ssa.Function, pos token.Pos, value ssa.Value, compares string)) {
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		statement := sqlOf(call, name)
		if statement == nil {
			return
		}
		text, ok := inspect.StringConst(engine.Origin(statement))
		if !ok || !readsRowsOf(name, text) {
			return
		}
		if password := passwordParameter(call, statement, text); password != nil {
			visit(fn, call.Pos(), password, "the query compares")
		}
	})
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			comparison, ok := instr.(*ssa.BinOp)
			if !ok || comparison.Op != token.EQL && comparison.Op != token.NEQ {
				return false
			}
			if isStoredPassword(comparison.X) {
				visit(fn, comparison.Pos(), comparison.Y, "the code compares")
			} else if isStoredPassword(comparison.Y) {
				visit(fn, comparison.Pos(), comparison.X, "the code compares")
			}
			return false
		})
	}
}

// reportPlainPassword reports the comparison at pos of the stored password with source, a text of a request.
func reportPlainPassword(c *inspect.Checker, fn *ssa.Function, pos token.Pos, source ssa.Value, compares string) {
	c.Emit(fn, report.RulePlainPassword, pos, engine.Frame(fn).RelString(c.Pass.Pkg),
		"the database contains the passwords without a hash",
		compares+" the stored password with "+requestTextName(source)+", so the database contains the password itself; store a hash from bcrypt.GenerateFromPassword",
		[]report.Evidence{
			{Pos: source.Pos(), Label: "the password comes from the request here"},
			{Pos: pos, Label: "the comparison with the stored password is here", Kind: report.StepConflict},
		})
}

// isStoredPassword reports whether v reads the password in a struct for a row of a database.
func isStoredPassword(v ssa.Value) bool {
	load, ok := engine.Origin(v).(*ssa.UnOp)
	if !ok || load.Op != token.MUL || !isPasswordOfRow(load.X) {
		return false
	}
	_, fromRequest := requestFieldOf(load)
	return !fromRequest && mayComeFromRow(load)
}

// mayComeFromRow reports whether the field that load reads can have a value from a database. This is not possible if the
// struct is a local variable, and the code gives the field only constants and texts of the request.
func mayComeFromRow(load *ssa.UnOp) bool {
	var path []int // the index of the field in each struct, from the outer struct to the inner struct
	address := load.X
	for {
		switch x := engine.Origin(address).(type) {
		case *ssa.FieldAddr:
			path = slices.Insert(path, 0, x.Field)
			address = x.X
			continue
		case *ssa.Alloc:
			return x.Parent() != load.Parent() || getsOtherValue(x, path, load, 0)
		}
		return true
	}
}

// getsOtherValue reports whether the variable at address can get a value before load that is not a constant or a text of
// the request. path selects a field of the variable, and depth is
// the number of copies between variables. Other code that gets the address, such as Scan, can store a row there.
func getsOtherValue(address ssa.Value, path []int, load *ssa.UnOp, depth int) bool {
	return depth > 4 || slices.ContainsFunc(inspect.UsesOfObject(address), func(use ssa.Instruction) bool {
		switch x := use.(type) {
		case *ssa.UnOp:
			return false
		case *ssa.FieldAddr:
			return len(path) == 0 || x.Field == path[0] && getsOtherValue(x, path[1:], load, depth)
		case *ssa.Store:
			if x.Addr != address {
				break
			}
			if inspect.IsConst(x.Val) || sqlFlow.given(engine.Origin(x.Val)) != nil {
				return false
			}
			if copied, ok := x.Val.(*ssa.UnOp); ok { // a struct literal, which go/ssa first makes in a different variable
				if literal, ok := copied.X.(*ssa.Alloc); ok && copied.Op == token.MUL && literal != address {
					return getsOtherValue(literal, path, copied, depth+1)
				}
			}
		}
		return inspect.CanFollow(use, load)
	})
}

// isPasswordOfRow reports whether v is the address of the password in a struct for a row of a database.
func isPasswordOfRow(v ssa.Value) bool {
	addr, ok := v.(*ssa.FieldAddr)
	if !ok {
		return false
	}
	field, ok := engine.FieldVar(addr)
	if !ok || !slices.Contains(passwordColumns, strings.ToUpper(field.Name())) {
		return false
	}
	pointer, ok := addr.X.Type().Underlying().(*types.Pointer)
	if !ok {
		return false
	}
	row, ok := pointer.Elem().Underlying().(*types.Struct)
	return ok && isRow(row)
}

// isRow reports whether a struct has a tag for a database, or has the fields of gorm.Model.
func isRow(object *types.Struct) bool {
	for i := range object.NumFields() {
		if field := object.Field(i); field.Embedded() && strings.HasSuffix(field.Type().String(), "/gorm.Model") {
			return true
		}
		for _, key := range []string{"gorm", "db", "bson", "xorm", "bun"} {
			if _, ok := reflect.StructTag(object.Tag(i)).Lookup(key); ok {
				return true
			}
		}
	}
	return false
}

// readsRowsOf reports whether the method with this name uses the text as a condition to find rows.
func readsRowsOf(name, text string) bool {
	return addsCondition.Has(name) || strings.HasSuffix(name, ".DB).Where") ||
		inspect.IsReadSQL(text)
}

// passwordParameter returns the argument of call for the parameter that the statement compares with a password. A function
// such as MD5(?) is not such a parameter.
func passwordParameter(call *ssa.Call, statement ssa.Value, text string) ssa.Value {
	// Spaces around "=" make single-field conditions such as "password=?" more than one word for ParseSQL.
	tokens, ok := inspect.ParseSQL(strings.NewReplacer("`", "", `"`, "", "=", " = ").Replace(text))
	if !ok {
		return nil
	}
	index := passwordPlaceholder(tokens)
	if index < 0 {
		return nil
	}
	args := inspect.ArgsOf(&call.Call)
	for i, arg := range args {
		if arg == statement && index < len(args)-i-1 {
			return args[i+1+index]
		}
	}
	return nil
}

// passwordPlaceholder returns the index of the parameter that the statement compares with a password, or -1.
func passwordPlaceholder(s inspect.SQLStatement) int {
	for i := range len(s) - 2 {
		if !slices.Contains(passwordColumns, s[i]) || s[i+1] != "=" {
			continue
		}
		switch mark := s[i+2]; {
		case mark == "?":
			before := 0
			for _, token := range s[:i] {
				if token == "?" {
					before++
				}
			}
			return before
		case mark[0] == '$' && len(mark) > 1:
			if n, err := strconv.Atoi(mark[1:]); err == nil && n >= 1 {
				return n - 1
			}
		}
	}
	return -1
}

// changesPassword reports whether source is a field that the code possibly changes before the query, for example to a hash.
func changesPassword(source ssa.Value) bool {
	field, ok := requestFieldOf(source)
	return ok && engine.AnyInstr(field.read.Parent(), func(instr ssa.Instruction) bool {
		store, ok := instr.(*ssa.Store)
		return ok && field.isAt(store.Addr) && inspect.CanFollow(field.fill, store) && inspect.CanFollow(store, field.read)
	})
}
