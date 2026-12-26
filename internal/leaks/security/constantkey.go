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
var makesSessions = engine.NewFuncSet(map[string]string{
	"github.com/gorilla/sessions":            "NewCookieStore NewFilesystemStore",
	"github.com/gin-contrib/sessions":        "NewCookieStore NewRedisStore NewMemcacheStore NewMongoStore",
	"github.com/gin-contrib/sessions/cookie": "NewStore",
	"github.com/gin-contrib/sessions/redis":  "NewStore",
	"github.com/gin-contrib/sessions/memstore github.com/gin-contrib/sessions/postgres github.com/gin-contrib/sessions/gorm": "NewStore",
})

// getsTokenKey matches the functions of middleware whose first argument is the key of the tokens.
var getsTokenKey = engine.NewFuncSet(map[string]string{
	"github.com/labstack/echo/v*/middleware github.com/labstack/echo-jwt/v*": "JWT",
})

// keyFields has the fields for the key of the tokens in the configurations of middleware. The owner of a field is its type.
var keyFields = engine.NewFuncSet(map[string]string{
	"github.com/labstack/echo/v*/middleware.JWTConfig github.com/labstack/echo-jwt/v*.Config github.com/gofiber/jwt/v*.Config":    "SigningKey",
	"github.com/appleboy/gin-jwt/v*.GinJWTMiddleware":                                                                             "Key",
	"github.com/gofiber/jwt/v*.SigningKey github.com/gofiber/contrib/jwt.SigningKey github.com/gofiber/contrib/v*/jwt.SigningKey": "Key",
})

// writesBytes matches the functions that write to a slice that they get.
var writesBytes = engine.NewFuncSet(map[string]string{
	"crypto/rand":                 "Read",
	"io":                          "ReadFull ReadAtLeast",
	"encoding/hex":                "Decode",
	"(*encoding/base64.Encoding)": "Decode",
	"(encoding/binary.ByteOrder) (encoding/binary.bigEndian) (encoding/binary.littleEndian) (encoding/binary.nativeEndian)": "PutUint16 PutUint32 PutUint64",
	"encoding/binary": "PutVarint PutUvarint",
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
	examine := func(fn *ssa.Function, pos token.Pos, what string, key ssa.Value) bool {
		constant, text := constantBytes(c, key)
		if constant == nil || reported[what+text] || isForTests(c, fn, pos) {
			return false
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
		return true
	}
	examineCall := func(fn *ssa.Function, call *ssa.Call, name string) {
		args := inspect.ArgsOf(&call.Call)
		switch {
		case inspect.SignsToken.Has(name) && len(args) > 1:
			examine(fn, call.Pos(), "token", args[1])
		case getsTokenKey.Has(name) && len(args) > 0:
			examine(fn, call.Pos(), "token", args[0])
		case makesSessions.Has(name) && len(args) >= len(call.Call.Args):
			for _, arg := range args[len(call.Call.Args)-1:] {
				if examine(fn, call.Pos(), "session cookie", arg) {
					break
				}
			}
		}
	}
	if init := c.Prog.SSA.Pkg.Func("init"); init != nil { // var store = sessions.NewCookieStore(...)
		engine.AnyInstr(init, func(instr ssa.Instruction) bool {
			if call, ok := instr.(*ssa.Call); ok && inspect.CalleeName(call) != "" && !c.Skip(call.Pos()) {
				examineCall(init, call, inspect.CalleeName(call))
			}
			return false
		})
	}
	c.EachNamedCall(examineCall)
	// The code that examines a token is after the code that signs it, so that one key gives one finding.
	c.EachCallIn(func(_ *ssa.Function, call *ssa.Call, _ string) {
		gives := inspect.TokenKeyFunction(call)
		if gives == nil {
			return
		}
		for _, b := range gives.Blocks {
			if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok && len(ret.Results) == 2 {
				examine(gives, ret.Pos(), "token", engine.ReturnedValue(ret, 0))
			}
		}
	}, inspect.ParsesToken)
	for _, fn := range c.FuncsAndInit() {
		if c.Skip(fn.Pos()) {
			continue
		}
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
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

// isTarget matches the paths of packages, and the names of files and functions, with a server that is a target for tests or
// for exercises. It has mistakes on purpose.
var isTarget = inspect.NameWords{Contains: inspect.Words("fixture playground vulnerab insecure testbed testdata")}

// isForTests reports whether the code of fn at pos probably helps tests, as in the files fake.go and testutil.go, or is a
// target for tests.
func isForTests(c *inspect.Checker, fn *ssa.Function, pos token.Pos) bool {
	if !pos.IsValid() && fn != nil {
		pos = fn.Pos()
	}
	file := strings.TrimSuffix(filepath.Base(c.Pass.Fset.Position(pos).Filename), ".go")
	if isTarget.Matches(file) || isTarget.Matches(pathInProject(c.Pass)) || fn != nil && isTarget.Matches(engine.Frame(fn).Name()) {
		return true
	}
	return inspect.IsTestPackage(file) || inspect.IsTestPackage(c.Pass.Pkg.Path()) || helpsTests(c.Pass.Pkg) || c.HelpsTestsAt(pos)
}

// helpsTests reports whether pkg has a name such as redistest, and uses a server for tests. The name alone is not
// sufficient, as in speedtest.
func helpsTests(pkg *types.Package) bool {
	return strings.HasSuffix(pkg.Name(), "test") &&
		slices.ContainsFunc(pkg.Imports(), func(used *types.Package) bool { return used.Path() == "net/http/httptest" })
}

// constantBytes returns the constant byte-slice expression that gives v its value, and its bytes. It returns nil if v
// can have a different value.
func constantBytes(c *inspect.Checker, v ssa.Value) (ssa.Value, string) {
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
	switch x := v.(type) {
	case *ssa.Convert:
		if changesElements(x) {
			return nil, ""
		}
		text, ok := inspect.StringConst(declaredValue(c, x.X))
		if !ok {
			return nil, ""
		}
		return x, text
	case *ssa.Slice:
		return constantSlice(x)
	}
	return nil, ""
}

// constantSlice returns slice and its bytes if slice is a byte-slice literal made solely of constant bytes
// (with at least one element) whose elements are never modified.
func constantSlice(slice *ssa.Slice) (ssa.Value, string) {
	if slice.Low != nil || slice.High != nil || slice.Max != nil || changesElements(slice) {
		return nil, ""
	}
	alloc, ok := slice.X.(*ssa.Alloc)
	if !ok {
		return nil, ""
	}
	ptr, ok := alloc.Type().Underlying().(*types.Pointer)
	if !ok {
		return nil, ""
	}
	arr, ok := ptr.Elem().Underlying().(*types.Array)
	if !ok || arr.Len() <= 0 || arr.Len() > 1024 {
		return nil, ""
	}
	elem, ok := arr.Elem().Underlying().(*types.Basic)
	if !ok || elem.Kind() != types.Uint8 {
		return nil, ""
	}
	data := make([]byte, arr.Len())
	seen := make([]bool, arr.Len())
	stored := 0
	for _, ref := range *alloc.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.Slice:
			if x != slice {
				return nil, ""
			}
		case *ssa.IndexAddr:
			if x.Block() != alloc.Block() {
				return nil, ""
			}
			idx, ok := inspect.IntConst(x.Index)
			if !ok || idx < 0 || idx >= arr.Len() || seen[idx] {
				return nil, ""
			}
			seen[idx] = true
			var val byte
			storeCount := 0
			for _, use := range *x.Referrers() {
				switch u := use.(type) {
				case *ssa.DebugRef:
				case *ssa.Store:
					if u.Addr != ssa.Value(x) || u.Block() != alloc.Block() {
						return nil, ""
					}
					b, ok := inspect.IntConst(u.Val)
					if !ok || b < 0 || b > 255 {
						return nil, ""
					}
					val = byte(b)
					storeCount++
				default:
					return nil, ""
				}
			}
			if storeCount != 1 {
				return nil, ""
			}
			data[idx] = val
			stored++
		default:
			return nil, ""
		}
	}
	if stored == 0 {
		return nil, ""
	}
	return slice, string(data)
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
	var operands []*ssa.Value
	for _, fn := range c.FuncsAndInit() {
		if engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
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
			return ok && builtin.Name() == "copy" && x.Call.Args[0] == v || writesBytes.HasFunc(engine.CalleeOf(&x.Call)) || engine.CalleeOf(&x.Call) != nil && engine.CalleeOf(&x.Call).Name() == "Read"
		}
		return false
	})
}
