package security

import (
	"go/token"
	"go/types"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// A handler with which a person changes the own account must not let the request select the rights:
//
//	func UpdateProfile(c *gin.Context) {
//		var changes map[string]any
//		c.BindJSON(&changes)
//		db.Model(&user).Updates(changes) // a client can send {"role": "admin"}
//	}

const (
	gormDB     = "(*gorm.io/gorm.DB) (*github.com/jinzhu/gorm.DB)"
	contextAny = "(*github.com/gin-gonic/gin.Context) (github.com/labstack/echo/v*.Context) (*github.com/labstack/echo/v5.Context) " +
		"(*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx)"
)

var (
	// changesRow matches the methods that change a row of a database. Their first argument has the new values.
	changesRow = engine.NewFuncSet(map[string]string{gormDB: "Save Updates UpdateColumns"})
	// readsRow matches the methods that replace the value of a variable with a row.
	readsRow = engine.NewFuncSet(map[string]string{gormDB: "First Take Last Find Scan FirstOrInit FirstOrCreate"})
	// selectsFields matches the methods that limit the fields that gorm changes.
	selectsFields = engine.NewFuncSet(map[string]string{gormDB: "Select Omit"})
	selectsModel  = engine.NewFuncSet(map[string]string{gormDB: "Model"})
	// readsContext matches the methods that read a value that a middleware kept in the context.
	readsContext = engine.NewFuncSet(map[string]string{contextAny: "Get MustGet GetString GetInt GetInt64 GetUint GetUint64 Locals"})

	// ownAccount has the parts of the names of functions with which a person changes the own account, in small letters.
	ownAccount = inspect.Words("profile myaccount myself updatemehandler currentuser ownaccount")
	// changesUser has the parts of the names of functions that change an account, in small letters.
	changesUser = inspect.Words("updateuser edituser updateaccount editaccount userupdate settings")
	// personKeys has the parts of the keys below which a middleware keeps the person who sends the request.
	personKeys = inspect.Words("user uid claims email")
	// rightsWords has the parts of texts and names that show that the code knows the rights of a person.
	rightsWords = inspect.Words("role admin permission superuser staff")
)

// checkOwnAccount reports save, a call that changes a row, if the request can thus select the rights of the person who
// sends it. The rule is silent if the function uses a role or a permission before: it then possibly examines the rights.
func checkOwnAccount(c *inspect.Checker, fn *ssa.Function, save *ssa.Call) {
	if len(save.Call.Args) < 2 { // for example, the call of a method value
		return
	}
	values, ok := boxedVariable(save.Call.Args[1])
	if !ok || isForTests(c, fn, save.Pos()) || !changesOwnAccount(c, fn) || limitsFields(save) {
		return
	}
	fill := filledBefore(values, save)
	if fill == nil || changedByOther(c, values, fill, save) || readAgain(values, fill, save) || knowsRights(fn, save) {
		return
	}
	account := values.Type().Underlying().(*types.Pointer).Elem()
	isMap := false
	if _, isMap = account.Underlying().(*types.Map); isMap {
		if account = modelOf(save); account == nil || handlesKeys(values, save) {
			return
		}
	}
	field := rightsField(account, isMap)
	runsHooks := inspect.CalleeOf(&save.Call).Name() != "UpdateColumns"
	if field == "" || runsHooks && inspect.HasMethod(types.NewPointer(account), "BeforeUpdate", "BeforeSave") {
		return
	}
	c.Emit(fn, report.RuleRequestSetsRole, save.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"a client can select the rights of its account",
		"the request can set the field "+field+" of the account, so a client can give itself more rights; copy only the permitted fields from the request",
		[]report.Evidence{
			{Pos: fill.Pos(), Label: "the request sets the values here"},
			{Pos: save.Pos(), Label: "the code saves the values here", Kind: report.StepConflict},
		})
}

// changesOwnAccount reports whether a person changes the own account with fn. The name of the function shows this, or the
// function changes an account and reads who sends the request.
func changesOwnAccount(c *inspect.Checker, fn *ssa.Function) bool {
	name := strings.ToLower(engine.Frame(fn).Name())
	if containsAny(name, rightsWords) {
		return false
	}
	return containsAny(name, ownAccount) || strings.HasSuffix(name, "updateme") || containsAny(name, changesUser) && inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if !ok || !readsContext.Has(inspect.CalleeName(call)) {
			return false
		}
		return slices.ContainsFunc(inspect.ArgsOf(&call.Call), func(arg ssa.Value) bool {
			key, ok := inspect.StringConst(arg)
			key = strings.ToLower(key)
			return ok && (key == "sub" || containsAny(key, personKeys))
		})
	})
}

// limitsFields reports whether the calls before save, as in db.Model(&user).Select("name").Updates(user), select fields.
func limitsFields(save *ssa.Call) bool {
	return earlierCall(save, selectsFields) != nil
}

// modelOf returns the type of the rows that save changes, from db.Model(&User{}).Updates(values), or nil.
func modelOf(save *ssa.Call) types.Type {
	call := earlierCall(save, selectsModel)
	if call == nil || len(call.Call.Args) < 2 {
		return nil
	}
	boxed, ok := call.Call.Args[1].(*ssa.MakeInterface)
	if !ok {
		return nil
	}
	model := boxed.X.Type()
	for range 2 { // gorm accepts a pointer to a pointer
		if pointer, ok := model.Underlying().(*types.Pointer); ok {
			model = pointer.Elem()
		}
	}
	return model
}

// earlierCall returns the call of one of the methods set in the chain of calls that gives the receiver of call, or nil.
func earlierCall(call *ssa.Call, set engine.FuncSet) *ssa.Call {
	for {
		before, ok := engine.Origin(call.Call.Args[0]).(*ssa.Call)
		if !ok || len(before.Call.Args) == 0 || before.Call.IsInvoke() {
			return nil
		}
		if set.Has(inspect.CalleeName(before)) {
			return before
		}
		call = before
	}
}

// readAgain reports whether a row replaces the values of the request between fill and save.
func readAgain(values *ssa.Alloc, fill, save *ssa.Call) bool {
	return slices.ContainsFunc(*values.Referrers(), func(ref ssa.Instruction) bool {
		boxed, ok := ref.(*ssa.MakeInterface)
		return ok && slices.ContainsFunc(*boxed.Referrers(), func(use ssa.Instruction) bool {
			call, ok := use.(*ssa.Call)
			return ok && readsRow.Has(inspect.CalleeName(call)) && inspect.CanFollow(fill, call) && inspect.CanFollow(call, save)
		})
	})
}

// knowsRights reports whether the declared function of fn uses a role or a permission in a text, a name, or a field. Code
// that only runs after save does not count.
func knowsRights(fn *ssa.Function, save *ssa.Call) bool {
	var uses func(in *ssa.Function) bool
	uses = func(in *ssa.Function) bool {
		return inspect.AnyInstr(in, func(instr ssa.Instruction) bool {
			return (in != fn || instr == save || inspect.CanFollow(instr, save)) && usesRights(instr)
		}) || slices.ContainsFunc(in.AnonFuncs, uses)
	}
	return uses(engine.Frame(fn))
}

func usesRights(instr ssa.Instruction) bool {
	isRight := func(name string) bool { return containsAny(strings.ToLower(name), rightsWords) }
	switch x := instr.(type) {
	case *ssa.DebugRef:
		return false
	case *ssa.Field:
		if record, ok := x.X.Type().Underlying().(*types.Struct); ok && isRight(record.Field(x.Field).Name()) {
			return true
		}
	case *ssa.FieldAddr:
		if field, ok := engine.FieldVar(x); ok && isRight(field.Name()) {
			return true
		}
	case ssa.CallInstruction:
		if callee := inspect.CalleeOf(x.Common()); callee != nil && isRight(callee.Name()) {
			return true
		}
	}
	return slices.ContainsFunc(instr.Operands(nil), func(operand *ssa.Value) bool {
		if *operand == nil {
			return false
		}
		if global, ok := (*operand).(*ssa.Global); ok {
			return isRight(global.Name())
		}
		text, ok := inspect.StringConst(*operand)
		return ok && isRight(text)
	})
}

// handlesKeys reports whether the code possibly examines or removes a key of the map values that it does not name. A key
// that it names is not the role: knowsRights examines the constant texts.
func handlesKeys(values *ssa.Alloc, save *ssa.Call) bool {
	isNamed := func(key ssa.Value) bool {
		_, ok := inspect.StringConst(key)
		return ok
	}
	return slices.ContainsFunc(*values.Referrers(), func(ref ssa.Instruction) bool {
		load, ok := ref.(*ssa.UnOp)
		if !ok || load.Op != token.MUL || !inspect.CanFollow(load, save) {
			return false // changedByOther examines the uses of the address
		}
		return slices.ContainsFunc(*load.Referrers(), func(use ssa.Instruction) bool {
			switch x := use.(type) {
			case *ssa.DebugRef, *ssa.BinOp:
				return false
			case *ssa.MapUpdate:
				return x.Map != load || !isNamed(x.Key)
			case *ssa.Lookup:
				return !isNamed(x.Index)
			case *ssa.MakeInterface:
				return slices.ContainsFunc(*x.Referrers(), func(use ssa.Instruction) bool {
					printed := inspect.VariadicCall(use)
					return use != save && (printed == nil || inspect.CanRefuse(printed))
				})
			case *ssa.Call:
				builtin, ok := x.Call.Value.(*ssa.Builtin)
				return !ok || builtin.Name() != "len" && !(builtin.Name() == "delete" && isNamed(x.Call.Args[1]))
			}
			return true
		})
	})
}

// rightsField returns the name of the field of account that gives rights and that the request can change, or "". The
// values of the request are a map or a value of the type account.
func rightsField(account types.Type, isMap bool) string {
	record, ok := account.Underlying().(*types.Struct)
	if !ok || !isAccount(account, record) {
		return ""
	}
	for i := range record.NumFields() {
		field, tag := record.Field(i), reflect.StructTag(record.Tag(i))
		if isRoleField(field) && gormWrites(tag, "<-:create") && (isMap || clientSends(tag)) {
			return field.Name()
		}
	}
	return ""
}

// isAccount reports whether the rows of type t are accounts. The role in a different row, such as a profile, can be only a
// text about the work of a person.
func isAccount(t types.Type, record *types.Struct) bool {
	for i := range record.NumFields() {
		if strings.Contains(strings.ToLower(record.Field(i).Name()), "password") {
			return true
		}
	}
	named, ok := types.Unalias(t).(*types.Named)
	if !ok {
		return false
	}
	name := strings.ToLower(named.Obj().Name())
	return !strings.Contains(name, "profile") && containsAny(name, inspect.Words("user account"))
}
