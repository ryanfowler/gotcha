package httpserver

import (
	"fmt"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// readsJSON matches the functions that set the fields of their last argument from JSON.
	readsJSON = engine.NewFuncSet(map[string]string{
		"encoding/json":                       "Unmarshal",
		"(*encoding/json.Decoder)":            "Decode",
		"(*github.com/gin-gonic/gin.Context)": "ShouldBindJSON BindJSON ShouldBind Bind",
		"(github.com/labstack/echo/v*.Context) (*github.com/labstack/echo/v5.Context)": "Bind",
		"(*github.com/gofiber/fiber/v*.Ctx)":                                           "BodyParser",
	})
	// scansTargets matches the functions that write to each of their arguments.
	scansTargets = engine.NewFuncSet(map[string]string{
		"(*database/sql.Row) (*database/sql.Rows) (github.com/jackc/pgx/v4.Row) (github.com/jackc/pgx/v4.Rows) " +
			"(github.com/jackc/pgx/v5.Row) (github.com/jackc/pgx/v5.Rows)": "Scan",
	})
	// setsTarget matches the functions that write to their first argument with the type any. It does not have
	// encoding/json.Unmarshal, because go vet examines this function.
	setsTarget = engine.NewFuncSet(map[string]string{
		"(*github.com/gin-gonic/gin.Context)":                                          "ShouldBindJSON BindJSON ShouldBind Bind",
		"(github.com/labstack/echo/v*.Context) (*github.com/labstack/echo/v5.Context)": "Bind",
		"(*github.com/gofiber/fiber/v*.Ctx)":                                           "BodyParser",
		"(*gorm.io/gorm.DB) (*github.com/jinzhu/gorm.DB)":                              "First Last Take Find Scan",
		"(*github.com/jmoiron/sqlx.DB) (*github.com/jmoiron/sqlx.Tx) (*github.com/jmoiron/sqlx.Stmt) (*github.com/jmoiron/sqlx.NamedStmt)": "Get GetContext Select SelectContext",
		"(*github.com/jmoiron/sqlx.Conn)":                                "GetContext SelectContext",
		"github.com/jmoiron/sqlx":                                        "Get GetContext Select SelectContext StructScan",
		"(*github.com/jmoiron/sqlx.Row) (*github.com/jmoiron/sqlx.Rows)": "StructScan",
		"(*go.mongodb.org/mongo-driver/mongo.SingleResult) (*go.mongodb.org/mongo-driver/mongo.Cursor) (*go.mongodb.org/mongo-driver/mongo.ChangeStream)":                                                                 "Decode All",
		"(*go.mongodb.org/mongo-driver/v2/mongo.SingleResult) (*go.mongodb.org/mongo-driver/v2/mongo.Cursor) (*go.mongodb.org/mongo-driver/v2/mongo.ChangeStream) (*go.mongodb.org/mongo-driver/v2/mongo.DistinctResult)": "Decode All",
		"gopkg.in/yaml.v2 gopkg.in/yaml.v3 go.yaml.in/yaml/v2 go.yaml.in/yaml/v3 go.yaml.in/yaml/v4":                                                                                                                      "Unmarshal",
		"github.com/spf13/viper (*github.com/spf13/viper.Viper)":                                                                                                                                                          "Unmarshal UnmarshalExact UnmarshalKey",
	})
)

// CheckEmptyJSON reports the structs without exported fields that the code writes or reads as JSON:
//
//	json.Marshal(user{name: "a"}) // {}
func CheckEmptyJSON(c *inspect.Checker) {
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		effect := ""
		var value ssa.Value
		switch {
		case writesJSON.Has(name):
			value = writtenJSON(call, name)
			effect = "the JSON of each value is {}"
		case readsJSON.Has(name):
			value = call.Call.Args[len(call.Call.Args)-1]
			effect = "the call sets no field"
		default:
			return
		}
		made, ok := value.(*ssa.MakeInterface)
		if !ok {
			return
		}
		record := recordIn(made.X.Type())
		if record == nil {
			return
		}
		c.Emit(fn, report.RuleEmptyJSON, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"the JSON of a struct has none of its fields",
			fmt.Sprintf("no field of %s is exported, so %s; start the names of the fields with a capital letter", types.TypeString(record, types.RelativeTo(c.Pass.Pkg)), effect),
			[]report.Evidence{{Pos: call.Pos(), Label: "this call ignores all fields", Kind: report.StepConflict}})
	})
}

// isProtoMessage reports whether t is a message of protobuf. The compiler of protobuf made its struct, and a message without
// fields, such as emptypb.Empty, is {} in JSON.
func isProtoMessage(t types.Type) bool {
	method, _, _ := types.LookupFieldOrMethod(t, true, nil, "ProtoReflect")
	_, ok := method.(*types.Func)
	return ok
}

// recordIn returns the struct type that t is, or that t points to or is a list of, if the struct has fields but no field
// that JSON can use. If there is no such type, it returns nil.
func recordIn(t types.Type) types.Type {
	for range engine.MaxSteps {
		if isProtoMessage(t) || writesItself(t) || readsItself(t) || readsItself(types.NewPointer(t)) || writesItself(types.NewPointer(t)) {
			return nil
		}
		switch x := t.Underlying().(type) {
		case *types.Pointer:
			t = x.Elem()
		case *types.Slice:
			t = x.Elem()
		case *types.Struct:
			for i := range x.NumFields() {
				if x.Field(i).Exported() || x.Field(i).Embedded() {
					return nil
				}
			}
			if x.NumFields() == 0 {
				return nil
			}
			return t
		default:
			return nil
		}
	}
	return nil
}

// readsItself reports whether the type has its own method that reads JSON.
func readsItself(t types.Type) bool {
	return inspect.HasMethod(t, "UnmarshalJSON", "UnmarshalJSONFrom", "UnmarshalText")
}

// CheckTargets reports the values that a call must change, but gets without their address:
//
//	rows.Scan(id, &name)
//	users.FindOne(ctx, filter).Decode(user)
func CheckTargets(c *inspect.Checker) {
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		var targets []ssa.Value
		switch {
		case scansTargets.Has(name):
			list, ok := inspect.VariadicArgs(&call.Call)
			if !ok {
				return
			}
			targets = list
		case setsTarget.Has(name) && !onlyMakesSQL(fn):
			i := slices.IndexFunc(call.Call.Args, func(arg ssa.Value) bool {
				t, ok := arg.Type().Underlying().(*types.Interface)
				return ok && t.Empty()
			})
			if i >= 0 {
				targets = call.Call.Args[i : i+1]
			}
		}
		for _, target := range targets {
			made, ok := target.(*ssa.MakeInterface)
			if !ok || !needsAddress(made.X.Type()) {
				continue
			}
			c.Emit(fn, report.RuleTargetWithoutPointer, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
				"a call gets a variable without its address",
				fmt.Sprintf("%s needs a pointer, but it gets a value of the type %s, so it always fails; write & before the variable",
					inspect.CalleeOf(&call.Call).Name(), types.TypeString(made.X.Type(), types.RelativeTo(c.Pass.Pkg))),
				[]report.Evidence{{Pos: call.Pos(), Label: "this call cannot change the variable", Kind: report.StepConflict}})
		}
	})
}

// onlyMakesSQL reports whether fn is a function literal for the method ToSQL of GORM. The calls in it do not read rows, so
// they do not need a pointer.
func onlyMakesSQL(fn *ssa.Function) bool {
	return fn.Parent() != nil && engine.AnyInstr(fn.Parent(), func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		return ok && inspect.CalleeName(call) == "(*gorm.io/gorm.DB).ToSQL" && inspect.LiteralOf(call.Call.Args[1]) == fn
	})
}

// needsAddress reports whether a function cannot write its result to a value of the type t.
func needsAddress(t types.Type) bool {
	switch t.Underlying().(type) {
	case *types.Basic, *types.Struct, *types.Slice:
		// Such a method can write through a pointer that the value has.
		return !readsItself(t) && !inspect.HasMethod(t, "Scan", "ScanRow", "UnmarshalYAML", "UnmarshalBSON")
	}
	return false
}
