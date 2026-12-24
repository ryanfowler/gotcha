package leaks

import (
	"go/token"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// makesSessions matches the functions that make a store for session cookies. The keys are their variadic arguments.
var makesSessions = newFuncSet(map[string]string{
	"github.com/gorilla/sessions":            "NewCookieStore NewFilesystemStore",
	"github.com/gin-contrib/sessions":        "NewCookieStore NewRedisStore NewMemcacheStore NewMongoStore",
	"github.com/gin-contrib/sessions/cookie": "NewStore",
	"github.com/gin-contrib/sessions/redis":  "NewStore",
	"github.com/gin-contrib/sessions/memstore github.com/gin-contrib/sessions/postgres github.com/gin-contrib/sessions/gorm": "NewStore",
})

// writesBytes matches the functions that write to a slice that they get.
var writesBytes = newFuncSet(map[string]string{
	"crypto/rand":                 "Read",
	"io":                          "ReadFull ReadAtLeast",
	"encoding/hex":                "Decode",
	"(*encoding/base64.Encoding)": "Decode",
})

// checkConstantKeys reports a key that is a constant, and that signs a token or a session cookie:
//
//	var key = []byte("my-secret")
//	token.SignedString(key)
//	sessions.NewCookieStore([]byte("my-secret"))
//
// The rule is silent in code for tests.
func (c *checker) checkConstantKeys() {
	reported := make(map[ssa.Value]bool) // the code can use one key many times
	examine := func(fn *ssa.Function, call *ssa.Call, name string) {
		what := "token"
		var keys []ssa.Value
		args := argsOf(&call.Call)
		switch {
		case signsToken.has(name) && len(args) > 1:
			keys = args[1:2]
		case makesSessions.has(name) && len(call.Call.Args) > 0:
			what = "session cookie"
			keys = args[len(call.Call.Args)-1:]
		}
		for _, key := range keys {
			constant := c.constantBytes(key)
			if constant == nil {
				continue
			}
			if reported[constant] || c.isForTests(fn, call.Pos()) {
				return
			}
			reported[constant] = true
			evidence := []report.Evidence{{Pos: call.Pos(), Label: "the code signs with the key here", Kind: report.StepConflict}}
			if constant.Pos().IsValid() {
				evidence = append([]report.Evidence{{Pos: constant.Pos(), Label: "the key is a constant"}}, evidence...)
			}
			c.emit(fn, report.RuleConstantTokenKey, call.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
				"each person who can read the source code can make a valid "+what,
				"the key of the "+what+" is a constant in the source code, so each person who sees the code can make a valid "+what+"; read the key from the environment",
				evidence)
			return
		}
	}
	if init := c.prog.SSA.Pkg.Func("init"); init != nil { // var store = sessions.NewCookieStore(...)
		anyInstr(init, func(instr ssa.Instruction) bool {
			if call, ok := instr.(*ssa.Call); ok && calleeName(call) != "" && !c.skip(call.Pos()) {
				examine(init, call, calleeName(call))
			}
			return false
		})
	}
	c.eachNamedCall(examine)
}

// isForTests reports whether the code of fn at pos probably helps tests, as in the files fake.go and testutil.go.
func (c *checker) isForTests(fn *ssa.Function, pos token.Pos) bool {
	file := strings.TrimSuffix(filepath.Base(c.pass.Fset.Position(pos).Filename), ".go")
	return isTestPackage(file) || isTestPackage(c.pass.Pkg.Path()) || c.helpsTests(fn)
}

// constantBytes returns the conversion of a constant text that gives v its value, or nil if v can have a different
// value.
func (c *checker) constantBytes(v ssa.Value) ssa.Value {
	v = engine.Origin(v)
	if load, ok := v.(*ssa.UnOp); ok {
		variable, ok := load.X.(*ssa.Global)
		if !ok || !c.onlyLoaded(variable) {
			return nil
		}
		if v = c.initialValue(variable); v == nil {
			return nil
		}
	}
	bytes, ok := v.(*ssa.Convert)
	if !ok {
		return nil
	}
	text := engine.Origin(bytes.X)
	if load, ok := text.(*ssa.UnOp); ok {
		variable, ok := load.X.(*ssa.Global)
		if !ok || !c.onlyLoaded(variable) {
			return nil
		}
		text = c.initialValue(variable)
	}
	if _, ok := text.(*ssa.Const); !ok {
		return nil
	}
	return bytes
}

// onlyLoaded reports whether the code of the package only reads variable, and other packages cannot change it.
func (c *checker) onlyLoaded(variable *ssa.Global) bool {
	if variable.Object() == nil || variable.Object().Exported() || variable.Pkg.Pkg != c.pass.Pkg {
		return false
	}
	var operands []*ssa.Value
	for _, fn := range c.prog.Funcs {
		if anyInstr(fn, func(instr ssa.Instruction) bool {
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
		case *ssa.IndexAddr, *ssa.Slice:
			return true
		case *ssa.Call:
			builtin, ok := x.Call.Value.(*ssa.Builtin)
			return ok && builtin.Name() == "copy" && x.Call.Args[0] == v || writesBytes.hasFunc(calleeOf(&x.Call)) || calleeOf(&x.Call) != nil && calleeOf(&x.Call).Name() == "Read"
		}
		return false
	})
}
