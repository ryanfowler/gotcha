package security

import (
	"go/token"
	"go/types"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// maxPassword is the largest number of bytes in a password that bcrypt accepts.
const maxPassword = 72

// passwordHashes tells which functions give the hash of bcrypt for a parameter, with its error.
type passwordHashes struct {
	pass  *analysis.Pass
	known map[*types.Func]*facts.HashesPassword // the functions of this package
}

// HashAnalyzer finds the functions that give the hash of a password, with the error of bcrypt:
//
//	func HashPassword(password string) (string, error) {
//		hash, err := bcrypt.GenerateFromPassword([]byte(password), 14)
//		return string(hash), err
//	}
//
// It exports a fact for each of them, so that the rule also knows the functions of other packages.
var HashAnalyzer = &analysis.Analyzer{
	Name:       "gotchahashes",
	Doc:        "finds the functions that give the hash of a password with the error of bcrypt",
	Requires:   []*analysis.Analyzer{engine.Analyzer},
	FactTypes:  []analysis.Fact{new(facts.HashesPassword)},
	ResultType: reflect.TypeFor[*passwordHashes](),
	Run: func(pass *analysis.Pass) (any, error) {
		h := &passwordHashes{pass: pass, known: make(map[*types.Func]*facts.HashesPassword)}
		// A function can call one that comes later, so the search continues until it finds nothing new.
		funcs := pass.ResultOf[engine.Analyzer].(*engine.Program).Funcs
		for found := true; found; {
			found = false
			for _, fn := range funcs {
				obj, ok := fn.Object().(*types.Func)
				if !ok || h.known[obj.Origin()] != nil {
					continue
				}
				if param := h.hashedParameter(fn); param >= 0 {
					h.known[obj.Origin()], found = &facts.HashesPassword{Param: param}, true
				}
			}
		}
		for fn, fact := range h.known {
			pass.ExportObjectFact(fn, fact)
		}
		return h, nil
	},
}

// hashedParameter returns the index of the parameter of fn whose hash fn gives, with the error of bcrypt, or -1.
func (h *passwordHashes) hashedParameter(fn *ssa.Function) int {
	results := fn.Signature.Results()
	if results.Len() != 2 || !inspect.IsError(results.At(1).Type()) || examinesLength(fn) {
		return -1
	}
	receivers := len(fn.Params) - fn.Signature.Params().Len()
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok {
				continue
			}
			password := h.passwordOf(call)
			if password == nil || !returnsError(fn, call) {
				continue
			}
			param, ok := passwordSource(password).(*ssa.Parameter)
			if i := slices.Index(fn.Params, param); ok && i >= receivers {
				return i - receivers
			}
		}
	}
	return -1
}

// returnsError reports whether fn returns the error of call, also in a different error.
func returnsError(fn *ssa.Function, call *ssa.Call) bool {
	return inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
		ret, ok := instr.(*ssa.Return)
		if !ok {
			return false
		}
		err := engine.Origin(engine.ReturnedValue(ret, 1))
		if wrap, ok := err.(*ssa.Call); ok && inspect.CalleeName(wrap) == "fmt.Errorf" {
			return slices.ContainsFunc(inspect.ArgsOf(&wrap.Call), func(arg ssa.Value) bool { return isErrorOf(arg, call) })
		}
		return isErrorOf(err, call)
	})
}

// isErrorOf reports whether v is the second result of call.
func isErrorOf(v ssa.Value, call *ssa.Call) bool {
	result, ok := engine.Origin(v).(*ssa.Extract)
	return ok && result.Index == 1 && result.Tuple == ssa.Value(call)
}

// passwordOf returns the password whose hash call gives, or nil. The call gives an error for a long password.
func (h *passwordHashes) passwordOf(call *ssa.Call) ssa.Value {
	callee := inspect.CalleeOf(&call.Call)
	if callee == nil || callee.Pkg() == nil {
		return nil
	}
	if engine.FuncIs(callee, "golang.org/x/crypto/bcrypt.GenerateFromPassword") {
		if callee.Pkg().Scope().Lookup("ErrPasswordTooLong") == nil {
			return nil
		}
		return call.Call.Args[0]
	}
	fact := h.known[callee.Origin()]
	if fact == nil && callee.Pkg() != h.pass.Pkg {
		fact = new(facts.HashesPassword)
		if !h.pass.ImportObjectFact(callee.Origin(), fact) {
			return nil
		}
	}
	if fact == nil {
		return nil
	}
	return argumentOf(call, fact.Param)
}

// CheckHashErrors reports the hashes of a password that the code uses without a look at the error:
//
//	hash, _ := bcrypt.GenerateFromPassword([]byte(user.Password), bcrypt.DefaultCost)
//	user.Password = string(hash)
//
// The rule is silent for a constant or generated password, for code that examines the length of the password or of the
// hash, for code that fills a new database, and for a version of bcrypt that ignores the bytes after 72.
func CheckHashErrors(c *inspect.Checker) {
	hashes := c.Pass.ResultOf[HashAnalyzer].(*passwordHashes)
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, _ string) {
		password := hashes.passwordOf(call)
		if password == nil || !isRead(call, 0) || isRead(call, 1) || isMeasured(call) || !isFromPerson(password) ||
			examinesLength(engine.Frame(fn)) || isForTests(c, fn, call.Pos()) || makesFirstData(c, fn, call.Pos()) {
			return
		}
		callee := inspect.CalleeOf(&call.Call)
		c.Emit(fn, report.RuleIgnoredHashError, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"the hash is empty for a long password",
			callee.Pkg().Name()+"."+callee.Name()+" returns no hash and an error for a password with more than 72 bytes, and the code ignores the error, so it uses an empty hash and the person cannot log in; examine the error",
			[]report.Evidence{{Pos: call.Pos(), Label: "the code ignores the error here", Kind: report.StepConflict}})
	})
}

// makesFirstData reports whether the code of fn at pos probably fills a new database. Its passwords are normally constants
// in a list.
func makesFirstData(c *inspect.Checker, fn *ssa.Function, pos token.Pos) bool {
	names := []string{engine.Frame(fn).Name(), c.Pass.Pkg.Path(), filepath.Base(c.Pass.Fset.Position(pos).Filename)}
	return slices.ContainsFunc(names, func(name string) bool { return strings.Contains(strings.ToLower(name), "seed") })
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

// passwordSource returns the text from which the code makes password, before a conversion.
func passwordSource(password ssa.Value) ssa.Value {
	return engine.Origin(inspect.Unconverted(engine.Origin(password)))
}

// isFromPerson reports whether password is a parameter of a declared function, a field without a limit for its length, or a text of a request.
func isFromPerson(password ssa.Value) bool {
	switch x := passwordSource(password).(type) {
	case *ssa.Parameter:
		return x.Parent().Parent() == nil // the caller of a function literal is near, and often gives a constant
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

// examinesLength reports whether fn compares a number with the maximum length of a password, or with a value near it, or
// uses the error for a long password.
func examinesLength(fn *ssa.Function) bool {
	return inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
		if load, ok := instr.(*ssa.UnOp); ok {
			known, ok := load.X.(*ssa.Global)
			return ok && known.Name() == "ErrPasswordTooLong"
		}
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

// isMeasured reports whether the code examines the length of the hash that call returns, or compares it.
func isMeasured(call *ssa.Call) bool {
	return slices.ContainsFunc(inspect.ResultsOf(call, 0), func(hash ssa.Value) bool {
		return slices.ContainsFunc(*hash.Referrers(), func(ref ssa.Instruction) bool {
			switch use := ref.(type) {
			case *ssa.Call:
				return inspect.IsBuiltin(&use.Call, "len")
			case *ssa.BinOp:
				return use.Op == token.EQL || use.Op == token.NEQ
			}
			return false
		})
	})
}
