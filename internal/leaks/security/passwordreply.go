package security

import (
	"go/token"
	"go/types"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// sendsJSON matches the methods that send a value as JSON. The value is their first argument with an interface type.
	sendsJSON = inspect.NewFuncSet(map[string]string{
		"(*encoding/json.Encoder)":            "Encode",
		"(*github.com/gin-gonic/gin.Context)": "JSON IndentedJSON PureJSON SecureJSON AsciiJSON AbortWithStatusJSON",
		"(github.com/labstack/echo/v*.Context) (*github.com/labstack/echo/v5.Context)":                         "JSON JSONPretty",
		"(*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx) (github.com/gofiber/fiber/v3.Ctx)": "JSON",
	})
	// readsRows matches the methods that fill a struct, or a slice of structs, with all columns of rows.
	readsRows = inspect.NewFuncSet(map[string]string{
		"(*gorm.io/gorm.DB) (*github.com/jinzhu/gorm.DB)":                                                     "First Last Take Find",
		"(*go.mongodb.org/mongo-driver/mongo.SingleResult) (*go.mongodb.org/mongo-driver/mongo.Cursor)":       "Decode All",
		"(*go.mongodb.org/mongo-driver/v2/mongo.SingleResult) (*go.mongodb.org/mongo-driver/v2/mongo.Cursor)": "Decode All",
	})
	// readsQuery matches the methods that fill a struct, or a slice of structs, with the columns that a query names.
	readsQuery = inspect.NewFuncSet(map[string]string{
		"(*github.com/jmoiron/sqlx.DB) (*github.com/jmoiron/sqlx.Tx)": "Get GetContext Select SelectContext",
	})
	// readsColumns matches the methods that write one column to each argument.
	readsColumns = inspect.NewFuncSet(map[string]string{
		"(*database/sql.Row) (*database/sql.Rows) (github.com/jackc/pgx/v4.Row) (github.com/jackc/pgx/v4.Rows) " +
			"(github.com/jackc/pgx/v5.Row) (github.com/jackc/pgx/v5.Rows)": "Scan",
	})
	// selectsColumns matches the methods that can remove a column from the result of a query.
	selectsColumns = inspect.NewFuncSet(map[string]string{
		"(*gorm.io/gorm.DB) (*github.com/jinzhu/gorm.DB)": "Select Omit Raw Table Scopes",
		"(*go.mongodb.org/mongo-driver/mongo/options.FindOptions) (*go.mongodb.org/mongo-driver/mongo/options.FindOneOptions) " +
			"(*go.mongodb.org/mongo-driver/v2/mongo/options.FindOptionsBuilder) (*go.mongodb.org/mongo-driver/v2/mongo/options.FindOneOptionsBuilder)": "SetProjection",
		"(*go.mongodb.org/mongo-driver/mongo.Collection) (*go.mongodb.org/mongo-driver/v2/mongo.Collection)": "Aggregate",
	})
	// namesPerson matches the names of types for a person who can log in. A different type, such as the settings of a mail
	// server, can have a password that an administrator must see.
	namesPerson = inspect.NameWords{Contains: inspect.Words("user member customer admin student teacher employee person patient")}
	// hashColumns has more names of a field for a password, in upper case.
	hashColumns = inspect.Words("PASSWORDHASH HASHEDPASSWORD PASSWORD_HASH PASSHASH HASHPASSWORD ENCRYPTEDPASSWORD")
)

// CheckPasswordReplies reports the replies that contain the password of a person, or its hash, from a database:
//
//	type User struct {
//		Name     string `json:"name"`
//		Password string `json:"password"`
//	}
//
//	db.First(&user, id)
//	c.JSON(200, user)
//
// The rule is silent if the code possibly removes the password, or does not read it.
func CheckPasswordReplies(c *inspect.Checker) {
	results := c.Pass.ResultOf[PasswordAnalyzer].(*passwordResults)
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		if !sendsJSON.Has(name) || strings.HasPrefix(name, "(*encoding/json.") && !encodesReply(call) {
			return
		}
		for _, person := range objectsIn(sentValue(call)) {
			password := visiblePassword(person.Type())
			if password == nil {
				continue
			}
			read, at := results.readInto(person, password)
			if read == nil || !inspect.CanFollow(read, call) || possiblyRemoves(c.Pass, person, password, read) {
				continue
			}
			reads := "the code reads the field from the database here"
			if at != "" {
				reads = inspect.CalleeOf(&read.Call).Name() + " reads the field from the database at " + at
			}
			c.Emit(fn, report.RulePasswordInReply, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
				"the reply contains the password or its hash",
				"the reply contains the field "+password.Name()+" that the code reads from the database, so each client that gets it can try to find the password; give the field the tag `json:\"-\"`, or send a struct without it",
				[]report.Evidence{
					{Pos: password.Pos(), Label: "the JSON contains this field"},
					{Pos: read.Pos(), Label: reads},
					{Pos: call.Pos(), Label: "the reply contains the field", Kind: report.StepConflict},
				})
			return
		}
	})
}

// encodesReply reports whether the call of Encode writes to an http.ResponseWriter.
func encodesReply(call *ssa.Call) bool {
	encoder, ok := engine.Origin(call.Call.Args[0]).(*ssa.Call)
	if !ok || inspect.CalleeName(encoder) != "encoding/json.NewEncoder" {
		return false
	}
	return engine.TypeIs(inspect.MadeFrom(encoder.Call.Args[0]).Type(), "net/http.ResponseWriter")
}

// sentValue returns the value that a call of a function in sendsJSON sends, or nil.
func sentValue(call *ssa.Call) ssa.Value {
	args := call.Call.Args
	if !call.Call.IsInvoke() {
		args = args[1:]
	}
	for _, arg := range args {
		if types.IsInterface(arg.Type()) {
			return arg
		}
	}
	return nil
}

// objectOf returns the object that v is or points to: the address of a local variable, or the result of a call. It
// returns nil for other values.
func objectOf(v ssa.Value) ssa.Value {
	v = inspect.MadeFrom(v)
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		v = engine.Origin(load.X)
	}
	switch v.(type) {
	case *ssa.Alloc, *ssa.Call, *ssa.Extract:
		return v
	}
	return nil
}

// objectsIn returns the objects, as in objectOf, that are v, or an element of the map or the struct that v is.
func objectsIn(v ssa.Value) (objects []ssa.Value) {
	if v == nil {
		return nil
	}
	add := func(v ssa.Value) {
		if object := objectOf(v); object != nil {
			objects = append(objects, object)
		}
	}
	if object, ok := inspect.MadeFrom(v).(*ssa.MakeMap); ok {
		for _, use := range inspect.UsesOfObject(object) {
			if update, ok := use.(*ssa.MapUpdate); ok {
				add(update.Value)
			}
		}
		return objects
	}
	add(v)
	variable, ok := objectOf(v).(*ssa.Alloc)
	if !ok {
		return objects
	}
	for _, ref := range *variable.Referrers() {
		if field, ok := ref.(*ssa.FieldAddr); ok {
			for _, value := range inspect.StoredIn(field) {
				add(value)
			}
		}
	}
	return objects
}

// visiblePassword returns the field with the password of a person, if the JSON of a value with the type t has this
// field. t is a struct, a slice of structs, or a pointer to one of them.
func visiblePassword(t types.Type) *types.Var {
	t = pointedTo(t)
	if slice, ok := t.Underlying().(*types.Slice); ok {
		t = pointedTo(slice.Elem())
	}
	t = pointedTo(t) // the address of a variable that has a pointer
	named, ok := t.(*types.Named)
	if !ok || !namesPerson.Matches(named.Obj().Name()) {
		return nil
	}
	person, ok := named.Underlying().(*types.Struct)
	// The type can select its JSON, or remove the password after each query.
	if !ok || inspect.HasMethod(types.NewPointer(named), "MarshalJSON", "MarshalText", "AfterFind") || isProxyAccount(person) {
		return nil
	}
	for i := range person.NumFields() {
		field := person.Field(i)
		name := strings.ToUpper(field.Name())
		if !slices.Contains(passwordColumns, name) && !slices.Contains(hashColumns, name) {
			continue
		}
		if field.Exported() && inspect.IsString(field.Type()) && !hidesField(reflect.StructTag(person.Tag(i))) {
			return field
		}
	}
	return nil
}

// pointedTo returns the type to which t points, or t if it is not a pointer.
func pointedTo(t types.Type) types.Type {
	t = types.Unalias(t)
	if pointer, ok := t.(*types.Pointer); ok {
		return types.Unalias(pointer.Elem())
	}
	return t
}

// isProxyAccount reports whether a struct counts the traffic of a person, as the panel of a proxy server does. The proxy
// needs the password itself, and the panel must show it, because each person writes it in the settings of a client.
func isProxyAccount(account *types.Struct) bool {
	has := func(names ...string) bool {
		return slices.ContainsFunc(names, func(name string) bool {
			for i := range account.NumFields() {
				if strings.EqualFold(account.Field(i).Name(), name) {
					return true
				}
			}
			return false
		})
	}
	return has("Upload", "Up", "U") && has("Download", "Down", "D")
}

// hidesField reports whether the JSON, or the result of a query, does not have the field with this tag.
func hidesField(tag reflect.StructTag) bool {
	for _, key := range []string{"json", "bson", "db"} {
		if tag.Get(key) == "-" {
			return true
		}
	}
	return slices.ContainsFunc(strings.Split(tag.Get("gorm"), ";"), func(option string) bool {
		return slices.Contains([]string{"-", "-:all", "->:false"}, strings.TrimSpace(option))
	})
}

// readOfPassword returns the call that writes the password of a row in a database to variable, or nil.
func readOfPassword(variable *ssa.Alloc, password *types.Var) *ssa.Call {
	for _, ref := range *variable.Referrers() {
		switch x := ref.(type) {
		case *ssa.MakeInterface:
			for _, ref := range *x.Referrers() {
				if call, ok := ref.(*ssa.Call); ok && fillsPassword(call, password) {
					return call
				}
			}
		case *ssa.FieldAddr:
			if field, ok := engine.FieldVar(x); !ok || field != password {
				continue
			}
			for _, ref := range *x.Referrers() {
				wrapped, ok := ref.(*ssa.MakeInterface)
				if !ok {
					continue
				}
				for _, ref := range *wrapped.Referrers() {
					if call := inspect.VariadicCall(ref); call != nil && readsColumns.HasFunc(inspect.CalleeOf(&call.Call)) {
						return call
					}
				}
			}
		}
	}
	return nil
}

// fillsPassword reports whether call fills a struct with a row that has the password.
func fillsPassword(call *ssa.Call, password *types.Var) bool {
	callee := inspect.CalleeOf(&call.Call)
	if readsRows.HasFunc(callee) {
		return !inspect.AnyInstr(call.Parent(), func(instr ssa.Instruction) bool {
			other, ok := instr.(*ssa.Call)
			return ok && selectsColumns.HasFunc(inspect.CalleeOf(&other.Call))
		})
	}
	if !readsQuery.HasFunc(callee) {
		return false
	}
	for _, arg := range call.Call.Args {
		if text, ok := inspect.StringConst(engine.Origin(arg)); ok {
			statement, ok := inspect.ParseSQL(text)
			return ok && (statement.Gives(passwordColumns) || statement.Gives(hashColumns))
		}
	}
	return false
}

// possiblyRemoves reports whether the code after read possibly removes the password from person, a result of
// objectOf. A method of a database gets the person as an interface, and does not remove the password.
func possiblyRemoves(pass *analysis.Pass, person ssa.Value, password *types.Var, read *ssa.Call) bool {
	writes := inspect.AnyInstr(read.Parent(), func(instr ssa.Instruction) bool {
		store, ok := instr.(*ssa.Store)
		return ok && (store.Addr == person && !isResultOf(store.Val, read) || writesField(store, password)) && inspect.CanFollow(read, store)
	})
	return writes || slices.ContainsFunc(*person.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.MakeClosure:
			return true
		case *ssa.Call:
			return canWriteField(x, password, 0)
		case *ssa.MakeInterface:
			return slices.ContainsFunc(*x.Referrers(), func(ref ssa.Instruction) bool {
				call, ok := ref.(*ssa.Call)
				if !ok {
					return false
				}
				callee := inspect.CalleeOf(&call.Call)
				if readsRows.HasFunc(callee) || readsQuery.HasFunc(callee) || sendsJSON.HasFunc(callee) {
					return false
				}
				return callee == nil || callee.Pkg() != nil && inspect.InModule(pass, callee.Pkg())
			})
		case *ssa.UnOp: // a function can change the elements of a slice
			_, isSlice := x.Type().Underlying().(*types.Slice)
			return isSlice && slices.ContainsFunc(*x.Referrers(), func(ref ssa.Instruction) bool {
				call, ok := ref.(*ssa.Call)
				return ok && canWriteField(call, password, 0)
			})
		}
		return false
	})
}

// writesField reports whether store writes to the given field of some struct, or replaces a struct that a pointer or a
// slice refers to.
func writesField(store *ssa.Store, field *types.Var) bool {
	switch addr := store.Addr.(type) {
	case *ssa.Parameter:
		return true
	case *ssa.IndexAddr:
		_, isSlice := addr.X.Type().Underlying().(*types.Slice) // not the array for variadic arguments
		return isSlice
	case *ssa.FieldAddr:
		written, ok := engine.FieldVar(addr)
		return ok && written == field
	}
	return false
}

// canWriteField reports whether call can write to the given field of some struct. It can if its code is not known.
func canWriteField(call *ssa.Call, field *types.Var, depth int) bool {
	if _, ok := call.Call.Value.(*ssa.Builtin); ok {
		return false
	}
	callee := call.Call.StaticCallee()
	if callee == nil || len(callee.Blocks) == 0 || depth == inspect.MaxCallDepth {
		return true
	}
	return inspect.AnyInstr(callee, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.Store:
			return writesField(x, field)
		case *ssa.Call:
			return takesPointer(x, field) && canWriteField(x, field, depth+1)
		}
		return false
	})
}

// takesPointer reports whether a call has an argument through which it can write to the field: a pointer to a struct or
// to a value with the type of the field, or a slice.
func takesPointer(call *ssa.Call, field *types.Var) bool {
	return slices.ContainsFunc(call.Call.Args, func(arg ssa.Value) bool {
		switch t := arg.Type().Underlying().(type) {
		case *types.Pointer:
			_, ok := t.Elem().Underlying().(*types.Struct)
			return ok || types.Identical(t.Elem(), field.Type())
		case *types.Slice:
			return !inspect.IsBytes(t)
		}
		return false
	})
}
