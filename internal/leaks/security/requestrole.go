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

// A handler with which each person can make an account must select the rights of the account itself:
//
//	func Register(c *gin.Context) {
//		var user models.User // has the field IsAdmin
//		c.BindJSON(&user)
//		db.Create(&user) // a client can send {"is_admin": true}
//	}

var (
	// addsRow matches the methods that add a row to a database. Their last argument is the row, or its address.
	addsRow = inspect.NewFuncSet(map[string]string{"(*gorm.io/gorm.DB) (*github.com/jinzhu/gorm.DB)": "Create Save"})
	// roleFields has the names of the fields that give rights to a user, in small letters.
	roleFields = inspect.Words("role roles roleid isadmin admin issuperuser superuser issuperadmin isstaff permissions")
	// signsUp has the parts of the names of functions that make an account for each person, in small letters.
	signsUp = inspect.Words("register signup registration")
	// keepsRole has the parts of the names of functions that do not change the rights of a user, in small letters.
	keepsRole = inspect.Words("password hash valid")
)

// CheckRequestRoles reports the functions that make an account with rights that the request selects, and the functions with
// which a person can thus change the rights of the own account. The rule is silent if the code sets the rights, or if
// different code can set them.
func CheckRequestRoles(c *inspect.Checker) {
	c.EachNamedCall(func(fn *ssa.Function, add *ssa.Call, name string) {
		handler := strings.ToLower(engine.Frame(fn).Name())
		if changesRow.Has(name) && !containsAny(handler, signsUp) {
			checkOwnAccount(c, fn, add)
			return
		}
		if !addsRow.Has(name) || !containsAny(handler, signsUp) || strings.Contains(handler, "admin") || isForTests(c, fn, add.Pos()) {
			return
		}
		user, ok := boxedVariable(add.Call.Args[len(add.Call.Args)-1])
		if !ok || hasHook(user.Type(), "BeforeCreate", "BeforeSave") {
			return
		}
		fill := filledBefore(user, add)
		if fill == nil || changedByOther(c, user, fill, add) {
			return
		}
		record, ok := user.Type().Underlying().(*types.Pointer).Elem().Underlying().(*types.Struct)
		if !ok {
			return
		}
		for i := range record.NumFields() {
			field := record.Field(i)
			if !isRoleField(field) || !requestSelects(reflect.StructTag(record.Tag(i))) || handlesField(user, fill, i) {
				continue
			}
			c.Emit(fn, report.RuleRequestSetsRole, add.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
				"a client can select the rights of a new account",
				"the request can set the field "+field.Name()+" of the new account, so a client can give itself more rights; set "+field.Name()+" in the code, or read the request into a struct without this field",
				[]report.Evidence{
					{Pos: fill.Pos(), Label: "the request sets the fields here"},
					{Pos: add.Pos(), Label: "the code saves the account here", Kind: report.StepConflict},
				})
			return
		}
	})
}

func containsAny(text string, parts []string) bool {
	return slices.ContainsFunc(parts, func(part string) bool { return strings.Contains(text, part) })
}

// boxedVariable returns the variable whose value or address the interface v contains.
func boxedVariable(v ssa.Value) (*ssa.Alloc, bool) {
	boxed, ok := v.(*ssa.MakeInterface)
	if !ok {
		return nil, false
	}
	if load, ok := boxed.X.(*ssa.UnOp); ok && load.Op == token.MUL {
		variable, ok := load.X.(*ssa.Alloc)
		return variable, ok
	}
	variable, ok := boxed.X.(*ssa.Alloc)
	return variable, ok
}

// filledBefore returns the call that fills variable from a request each time before at runs, or nil.
func filledBefore(variable *ssa.Alloc, at ssa.Instruction) *ssa.Call {
	for _, ref := range *variable.Referrers() {
		boxed, ok := ref.(*ssa.MakeInterface)
		if !ok {
			continue
		}
		for _, use := range *boxed.Referrers() {
			if fill, ok := use.(*ssa.Call); ok && fillsStruct(fill) && engine.Dominates(fill, at) {
				return fill
			}
		}
	}
	return nil
}

// changedByOther reports whether other code can set the rights in variable between fill and add. This is code that replaces
// the full value, a closure, or a function of the program that gets the address.
func changedByOther(c *inspect.Checker, variable *ssa.Alloc, fill, add *ssa.Call) bool {
	sets := func(use ssa.Instruction) bool {
		call, ok := use.(ssa.CallInstruction)
		if !ok {
			return true
		}
		if use == fill || use == add || !inspect.CanFollow(use, add) {
			return false
		}
		callee := inspect.CalleeOf(call.Common())
		return callee == nil || !readsRow.HasFunc(callee) && !selectsModel.HasFunc(callee) && !containsAny(strings.ToLower(callee.Name()), keepsRole) && (callee.Pkg() == nil || inspect.InModule(c.Pass, callee.Pkg()))
	}
	return slices.ContainsFunc(*variable.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.FieldAddr, *ssa.UnOp, *ssa.DebugRef: // handlesField examines the fields, and a copy does not change the variable
			return false
		case *ssa.Store:
			return !engine.Dominates(x, fill) // the request replaces the values from before
		case *ssa.MakeInterface:
			return slices.ContainsFunc(*x.Referrers(), sets)
		}
		return sets(ref)
	})
}

// hasHook reports whether the type of a row has one of the methods hooks, which gorm calls before it saves the row. This
// method can set the rights.
func hasHook(t types.Type, hooks ...string) bool {
	return slices.ContainsFunc(hooks, func(name string) bool {
		method, _, _ := types.LookupFieldOrMethod(t, true, nil, name)
		_, ok := method.(*types.Func)
		return ok
	})
}

// requestSelects reports whether a request can set a field with the given tag to the role of an administrator, and gorm
// saves this value.
func requestSelects(tag reflect.StructTag) bool {
	return clientSends(tag) && gormWrites(tag, "<-:update")
}

// isRoleField reports whether field gives rights to a user.
func isRoleField(field *types.Var) bool {
	return field.Exported() && slices.Contains(roleFields, strings.ToLower(field.Name()))
}

// clientSends reports whether a request can set a field with the given tag to the role of an administrator.
func clientSends(tag reflect.StructTag) bool {
	for _, key := range []string{"json", "form", "query"} {
		if tag.Get(key) == "-" {
			return false
		}
	}
	for _, key := range []string{"binding", "validate"} {
		rule := strings.ToLower(tag.Get(key))
		if (strings.Contains(rule, "oneof=") || strings.Contains(rule, "eq=")) && !strings.Contains(rule, "admin") {
			return false
		}
	}
	return true
}

// gormWrites reports whether gorm saves a field with the given tag. The option other permits only a different operation.
func gormWrites(tag reflect.StructTag, other string) bool {
	for option := range strings.SplitSeq(strings.ToLower(tag.Get("gorm")), ";") {
		switch strings.TrimSpace(option) {
		case "-", "-:all", "->", "<-:false", other:
			return false
		}
	}
	return true
}

// handlesField reports whether the code examines or sets the field with the given index after fill. Code that only sets a value if the
// request has none does not count:
//
//	if user.Role == "" {
//		user.Role = "user"
//	}
func handlesField(variable *ssa.Alloc, fill *ssa.Call, index int) bool {
	isField := func(v ssa.Value) bool {
		load, ok := v.(*ssa.UnOp)
		if !ok {
			return false
		}
		addr, ok := load.X.(*ssa.FieldAddr)
		return ok && addr.X == variable && addr.Field == index
	}
	isEmptyTest := func(cond ssa.Value) bool {
		compare, ok := cond.(*ssa.BinOp)
		if !ok || compare.Op != token.EQL && compare.Op != token.NEQ {
			return false
		}
		value, other := compare.X, compare.Y
		if isField(other) {
			value, other = other, value
		}
		if !isField(value) {
			return false
		}
		k, ok := other.(*ssa.Const)
		return ok && (k.Value == nil || k.Value.ExactString() == `""` || k.Value.ExactString() == "0")
	}
	return slices.ContainsFunc(*variable.Referrers(), func(ref ssa.Instruction) bool {
		addr, ok := ref.(*ssa.FieldAddr)
		return ok && addr.Field == index && slices.ContainsFunc(*addr.Referrers(), func(use ssa.Instruction) bool {
			switch x := use.(type) {
			case *ssa.DebugRef:
				return false
			case *ssa.UnOp:
				return slices.ContainsFunc(*x.Referrers(), func(use ssa.Instruction) bool {
					cond, ok := use.(ssa.Value)
					return !ok || !isEmptyTest(cond)
				})
			case *ssa.Store:
				onlyIfEmpty := engine.Dominates(x, fill)
				engine.Conditions(x, func(branch *ssa.If, holds bool) {
					if isEmptyTest(branch.Cond) && holds == (branch.Cond.(*ssa.BinOp).Op == token.EQL) {
						onlyIfEmpty = true
					}
				})
				return !onlyIfEmpty
			}
			return true
		})
	})
}
