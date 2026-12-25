package security

import (
	"go/token"
	"go/types"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// makesSessions matches the functions that make a store for session cookies. The keys are their variadic arguments.
var makesSessions = inspect.NewFuncSet(map[string]string{
	"github.com/gorilla/sessions":            "NewCookieStore NewFilesystemStore",
	"github.com/gin-contrib/sessions":        "NewCookieStore NewRedisStore NewMemcacheStore NewMongoStore",
	"github.com/gin-contrib/sessions/cookie": "NewStore",
	"github.com/gin-contrib/sessions/redis":  "NewStore",
	"github.com/gin-contrib/sessions/memstore github.com/gin-contrib/sessions/postgres github.com/gin-contrib/sessions/gorm": "NewStore",
})

// getsTokenKey matches the functions of middleware whose first argument is the key of the tokens.
var getsTokenKey = inspect.NewFuncSet(map[string]string{
	"github.com/labstack/echo/v*/middleware github.com/labstack/echo-jwt/v*": "JWT",
})

// keyFields has the fields for the key of the tokens in the configurations of middleware. The owner of a field is its type.
var keyFields = inspect.NewFuncSet(map[string]string{
	"github.com/labstack/echo/v*/middleware.JWTConfig github.com/labstack/echo-jwt/v*.Config github.com/gofiber/jwt/v*.Config":    "SigningKey",
	"github.com/appleboy/gin-jwt/v*.GinJWTMiddleware":                                                                             "Key",
	"github.com/gofiber/jwt/v*.SigningKey github.com/gofiber/contrib/jwt.SigningKey github.com/gofiber/contrib/v*/jwt.SigningKey": "Key",
})

// writesBytes matches the functions that write to a slice that they get.
var writesBytes = inspect.NewFuncSet(map[string]string{
	"crypto/rand":                 "Read",
	"io":                          "ReadFull ReadAtLeast",
	"encoding/hex":                "Decode",
	"(*encoding/base64.Encoding)": "Decode",
})

// CheckConstantKeys reports a key that is a constant, and that signs or examines a token or a session cookie:
//
//	var key = []byte("my-secret")
//	token.SignedString(key)
//	jwt.Parse(text, func(*jwt.Token) (any, error) { return key, nil })
//	sessions.NewCookieStore([]byte("my-secret"))
//
// The rule is silent in code for tests.
func CheckConstantKeys(c *inspect.Checker) {
	reported := make(map[string]bool) // the code can use one key many times
	examine := func(fn *ssa.Function, pos token.Pos, what string, key ssa.Value) {
		constant, text := constantBytes(c, key)
		if constant == nil || reported[what+text] || isForTests(c, fn, pos) {
			return
		}
		reported[what+text] = true
		evidence := []report.Evidence{{Pos: pos, Label: "the code uses the key here", Kind: report.StepConflict}}
		if constant.Pos().IsValid() {
			evidence = append([]report.Evidence{{Pos: constant.Pos(), Label: "the key is a constant"}}, evidence...)
		}
		c.Emit(fn, report.RuleConstantTokenKey, pos, engine.Frame(fn).RelString(c.Pass.Pkg),
			"each person who can read the source code can make a valid "+what,
			"the key of the "+what+" is a constant in the source code, so each person who sees the code can make a valid "+what+"; read the key from the environment",
			evidence)
	}
	examineCall := func(fn *ssa.Function, call *ssa.Call, name string) {
		args := inspect.ArgsOf(&call.Call)
		switch {
		case inspect.SignsToken.Has(name) && len(args) > 1:
			examine(fn, call.Pos(), "token", args[1])
		case getsTokenKey.Has(name) && len(args) > 0:
			examine(fn, call.Pos(), "token", args[0])
		case makesSessions.Has(name) && len(args) >= len(call.Call.Args):
			examine(fn, call.Pos(), "session cookie", args[len(call.Call.Args)-1])
		}
	}
	if init := c.Prog.SSA.Pkg.Func("init"); init != nil { // var store = sessions.NewCookieStore(...)
		inspect.AnyInstr(init, func(instr ssa.Instruction) bool {
			if call, ok := instr.(*ssa.Call); ok && inspect.CalleeName(call) != "" && !c.Skip(call.Pos()) {
				examineCall(init, call, inspect.CalleeName(call))
			}
			return false
		})
	}
	c.EachNamedCall(examineCall)
	// The code that examines a token is after the code that signs it, so that one key gives one finding.
	c.EachNamedCall(func(_ *ssa.Function, call *ssa.Call, name string) {
		if !inspect.ParsesToken.Has(name) {
			return
		}
		gives := inspect.TokenKeyFunction(call)
		if gives == nil {
			return
		}
		for _, b := range gives.Blocks {
			if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok && len(ret.Results) == 2 {
				examine(gives, ret.Pos(), "token", engine.ReturnedValue(ret, 0))
			}
		}
	})
	funcs := c.Prog.Funcs
	if c.Prog.SSA != nil && c.Prog.SSA.Pkg != nil {
		if init := c.Prog.SSA.Pkg.Func("init"); init != nil {
			funcs = append(slices.Clone(funcs), init)
		}
	}
	for _, fn := range funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
			if store, ok := instr.(*ssa.Store); ok && !c.Skip(store.Pos()) && isTokenKeyField(store.Addr) {
				examine(fn, store.Pos(), "token", store.Val)
			}
			return false
		})
	}
}

// isTokenKeyField reports whether addr is the address of a field in keyFields.
func isTokenKeyField(addr ssa.Value) bool {
	at, ok := addr.(*ssa.FieldAddr)
	if !ok {
		return false
	}
	field, ok := engine.FieldVar(at)
	if !ok || field.Name() != "Key" && field.Name() != "SigningKey" {
		return false
	}
	pointer, ok := at.X.Type().Underlying().(*types.Pointer)
	if !ok {
		return false
	}
	named, ok := types.Unalias(pointer.Elem()).(*types.Named)
	return ok && keyFields.Has(inspect.TypeName(named)+"."+field.Name())
}

// isForTests reports whether the code of fn at pos probably helps tests, as in the files fake.go and testutil.go.
func isForTests(c *inspect.Checker, fn *ssa.Function, pos token.Pos) bool {
	if !pos.IsValid() && fn != nil {
		pos = fn.Pos()
	}
	file := strings.TrimSuffix(filepath.Base(c.Pass.Fset.Position(pos).Filename), ".go")
	return inspect.IsTestPackage(file) || inspect.IsTestPackage(c.Pass.Pkg.Path()) || c.HelpsTestsAt(pos)
}

// constantBytes returns the conversion of a constant text that gives v its value, and this text. The conversion is nil if v
// can have a different value.
func constantBytes(c *inspect.Checker, v ssa.Value) (conversion *ssa.Convert, text string) {
	for range engine.MaxSteps {
		if v == nil {
			return nil, ""
		}
		if wrapped, ok := v.(*ssa.MakeInterface); ok {
			v = wrapped.X
			continue
		}
		next := declaredValue(c, v)
		if next == nil || next == v {
			v = next
			break
		}
		v = next
	}
	conversion, ok := v.(*ssa.Convert)
	if !ok || changesElements(conversion) {
		return nil, ""
	}
	text, ok = inspect.StringConst(declaredValue(c, conversion.X))
	if !ok {
		return nil, ""
	}
	return conversion, text
}

// declaredValue returns the value of v, also if v reads a variable of the package that only its declaration writes. It returns
// nil if the variable can have a different value.
func declaredValue(c *inspect.Checker, v ssa.Value) ssa.Value {
	v = engine.Origin(v)
	load, ok := v.(*ssa.UnOp)
	if !ok {
		return v
	}
	variable, ok := load.X.(*ssa.Global)
	if !ok || !onlyLoaded(c, variable) {
		return nil
	}
	return c.InitialValue(variable)
}

// onlyLoaded reports whether the code of the package only reads variable, and other packages cannot change it.
func onlyLoaded(c *inspect.Checker, variable *ssa.Global) bool {
	if variable.Object() == nil || variable.Object().Exported() || variable.Pkg.Pkg != c.Pass.Pkg {
		return false
	}
	funcs := c.Prog.Funcs
	if c.Prog.SSA != nil && c.Prog.SSA.Pkg != nil {
		if init := c.Prog.SSA.Pkg.Func("init"); init != nil {
			funcs = append(slices.Clone(funcs), init)
		}
	}
	var operands []*ssa.Value
	for _, fn := range funcs {
		if inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
			switch x := instr.(type) {
			case *ssa.UnOp:
				return x.X == ssa.Value(variable) && changesElements(x)
			case *ssa.DebugRef:
				return false
			}
			operands = instr.Operands(operands[:0])
			for _, operand := range operands {
				if *operand == ssa.Value(variable) {
					store, ok := instr.(*ssa.Store)
					return !ok || store.Addr != ssa.Value(variable) || store.Parent().Synthetic != "package initializer"
				}
			}
			return false
		}) {
			return false
		}
	}
	return true
}

// changesElements reports whether the code can write to the elements of the slice v, as in rand.Read(v).
func changesElements(v ssa.Value) bool {
	return slices.ContainsFunc(*v.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.IndexAddr:
			return slices.ContainsFunc(*x.Referrers(), func(use ssa.Instruction) bool {
				_, reads := use.(*ssa.UnOp)
				return !reads
			})
		case *ssa.Slice:
			return changesElements(x)
		case *ssa.Call:
			builtin, ok := x.Call.Value.(*ssa.Builtin)
			return ok && builtin.Name() == "copy" && x.Call.Args[0] == v || writesBytes.HasFunc(inspect.CalleeOf(&x.Call)) || inspect.CalleeOf(&x.Call) != nil && inspect.CalleeOf(&x.Call).Name() == "Read"
		}
		return false
	})
}
