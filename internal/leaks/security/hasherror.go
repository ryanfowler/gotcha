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

// maxPassword is the largest number of bytes in a password that bcrypt accepts.
const maxPassword = 72

// CheckHashErrors reports the hashes of a password that the code uses without a look at the error:
//
//	hash, _ := bcrypt.GenerateFromPassword([]byte(user.Password), bcrypt.DefaultCost)
//	user.Password = string(hash)
//
// The rule is silent for a constant or generated password, for code that examines the length of the password or of the
// hash, and for a version of bcrypt that ignores the bytes after 72.
func CheckHashErrors(c *inspect.Checker) {
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		if name != "golang.org/x/crypto/bcrypt.GenerateFromPassword" || inspect.CalleeOf(&call.Call).Pkg().Scope().Lookup("ErrPasswordTooLong") == nil {
			return
		}
		if !isRead(call, 0) || isRead(call, 1) || isMeasured(call) || !isFromPerson(call.Call.Args[0]) || examinesLength(engine.Frame(fn)) || isForTests(c, fn, call.Pos()) {
			return
		}
		c.Emit(fn, report.RuleIgnoredHashError, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"the hash is empty for a long password",
			"bcrypt.GenerateFromPassword returns no hash and an error for a password with more than 72 bytes, and the code ignores the error, so it uses an empty hash and the person cannot log in; examine the error",
			[]report.Evidence{{Pos: call.Pos(), Label: "the code ignores the error here", Kind: report.StepConflict}})
	})
}

// isRead reports whether the code uses the result of call with the index i.
func isRead(call *ssa.Call, i int) bool {
	return slices.ContainsFunc(inspect.ResultsOf(call, i), func(result ssa.Value) bool {
		return slices.ContainsFunc(*result.Referrers(), func(ref ssa.Instruction) bool {
			_, debug := ref.(*ssa.DebugRef)
			return !debug
		})
	})
}

// isFromPerson reports whether password is a parameter, a field without a limit for its length, or a text of a request.
func isFromPerson(password ssa.Value) bool {
	switch x := engine.Origin(inspect.Unconverted(engine.Origin(password))).(type) {
	case *ssa.Parameter:
		return true
	case *ssa.Call:
		name := inspect.CalleeName(x)
		return givesRequestText.Has(name) || name == "strings.TrimSpace" && isFromPerson(x.Call.Args[0])
	case *ssa.UnOp:
		field, ok := x.X.(*ssa.FieldAddr)
		if !ok || x.Op != token.MUL {
			return false
		}
		if _, ok := field.X.(*ssa.Global); ok { // the program has one such password, normally a constant
			return false
		}
		owner, ok := field.X.Type().Underlying().(*types.Pointer)
		if !ok {
			return false
		}
		st, ok := owner.Elem().Underlying().(*types.Struct)
		return ok && !limitsLength(st.Tag(field.Field)) && !slices.ContainsFunc(inspect.StoredIn(field), inspect.IsConst)
	}
	return false
}

// limitsLength reports whether a validator rejects a value that is too long for bcrypt in a field with tag.
func limitsLength(tag string) bool {
	for _, key := range []string{"validate", "binding"} {
		for rule := range strings.SplitSeq(reflect.StructTag(tag).Get(key), ",") {
			name, value, _ := strings.Cut(rule, "=")
			limit, err := strconv.Atoi(value)
			if err == nil && limit <= maxPassword && (name == "max" || name == "lte" || name == "len") {
				return true
			}
		}
	}
	return false
}

// examinesLength reports whether fn compares a number with the maximum length of a password, or with a value near it.
func examinesLength(fn *ssa.Function) bool {
	return inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
		compare, ok := instr.(*ssa.BinOp)
		if !ok || !inspect.IsBasic(compare.Type(), types.IsBoolean) {
			return false
		}
		return slices.ContainsFunc([]ssa.Value{compare.X, compare.Y}, func(side ssa.Value) bool {
			limit, ok := inspect.IntConst(side)
			return ok && limit > maxPassword/2 && limit <= maxPassword+1
		})
	})
}

// isMeasured reports whether the code examines the length of the hash that call returns.
func isMeasured(call *ssa.Call) bool {
	return slices.ContainsFunc(inspect.ResultsOf(call, 0), func(hash ssa.Value) bool {
		return slices.ContainsFunc(*hash.Referrers(), func(ref ssa.Instruction) bool {
			use, ok := ref.(*ssa.Call)
			return ok && inspect.IsBuiltin(&use.Call, "len")
		})
	})
}
