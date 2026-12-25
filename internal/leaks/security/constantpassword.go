package security

import (
	"go/token"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// namesUser has the parts of the names of a text that tells who logs in.
	namesUser = inspect.Words("user login email name account")
	// examplePaths has the parts of the paths of packages that show how a login works.
	examplePaths = inspect.Words("example demo tutorial lesson testsite")
	// examinesDefaults matches the names of functions that look for a password that a person must change.
	examinesDefaults = inspect.NameWords{Contains: inspect.Words("default weak insecure warn unsafe demo mock example test")}
)

// CheckConstantPasswords reports a login that compares the password with a constant:
//
//	if req.Username == "admin" && req.Password == "my-password" {
//
// The rule needs also the comparison of the user with a constant. Without it, the constant can have a different meaning,
// such as a password that did not change. The rule is silent for examples.
func CheckConstantPasswords(c *inspect.Checker) {
	if containsAny(strings.ToLower(c.Pass.Pkg.Path()), examplePaths) {
		return
	}
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) || isForTests(c, fn, fn.Pos()) || examinesDefaults.Matches(engine.Frame(fn).Name()) {
			continue
		}
		var user, password ssa.Instruction
		inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
			switch name := strings.ToLower(comparedWithConstant(instr)); {
			case name == "":
			case isPasswordName(name) || name == "pass":
				if password == nil {
					password = instr
				}
			case containsAny(name, namesUser):
				user = instr
			}
			return false
		})
		if user == nil || password == nil {
			continue
		}
		c.Emit(fn, report.RuleConstantPassword, password.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"each person who can read the source code can log in",
			"the login compares the password with a constant in the source code, so each person who sees the code can log in, and you cannot change the password without a new version; store a hash from bcrypt.GenerateFromPassword in the settings or in the database",
			[]report.Evidence{
				{Pos: user.Pos(), Label: "the code compares the user with a constant here"},
				{Pos: password.Pos(), Label: "the code compares the password with a constant here", Kind: report.StepConflict},
			})
	}
}

// comparedWithConstant returns the name of the text of a client that instr compares with a constant, or "".
func comparedWithConstant(instr ssa.Instruction) string {
	var x, y ssa.Value
	switch compare := instr.(type) {
	case *ssa.BinOp:
		if compare.Op != token.EQL && compare.Op != token.NEQ {
			return ""
		}
		x, y = compare.X, compare.Y
	case *ssa.Call:
		if inspect.CalleeName(compare) != "crypto/subtle.ConstantTimeCompare" {
			return ""
		}
		x, y = compare.Call.Args[0], compare.Call.Args[1]
	default:
		return ""
	}
	if constantText(x) != "" {
		x, y = y, x
	}
	if constantText(y) == "" {
		return ""
	}
	return clientTextName(engine.Origin(inspect.Unconverted(engine.Origin(x))))
}

// clientTextName returns the name of a text that a client sends: the field or the key in a request, or a parameter of the
// function. It returns "" for a different value.
func clientTextName(v ssa.Value) string {
	if param, ok := v.(*ssa.Parameter); ok {
		return param.Name()
	}
	if part, ok := v.(*ssa.Extract); ok {
		if read, ok := part.Tuple.(*ssa.Call); ok && inspect.CalleeName(read) == "(*net/http.Request).BasicAuth" {
			return []string{"username", "password", ""}[part.Index]
		}
	}
	switch source := passwordFlow.given(v).(type) {
	case *ssa.UnOp:
		if field, ok := engine.FieldVar(source.X.(*ssa.FieldAddr)); ok {
			return field.Name()
		}
	case *ssa.Call:
		return constantKey(source)
	}
	return ""
}
