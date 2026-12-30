package security

import (
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// namesUser matches the names of a text that tells who logs in.
	namesUser = inspect.NameWords{Is: inspect.Words("name uname"), Contains: inspect.Words("user login email account")}
	// exampleWords has the words in the paths of packages that show how a login works.
	exampleWords = inspect.Words("example examples demo demos tutorial tutorials lesson lessons testsite")
	// examinesDefaults matches the names of functions that look for a password that a person must change.
	examinesDefaults = inspect.NameWords{Contains: inspect.Words("default weak insecure warn unsafe demo mock example test")}
)

// CheckConstantPasswords reports a login that compares the password with a constant:
//
//	if req.Username == "admin" && req.Password == "my-password" {
//
// The rule needs also the comparison of the user with a constant, as a part of the same decision. Without it, the constant
// can have a different meaning, such as a password that did not change. The rule is silent for examples.
func CheckConstantPasswords(c *inspect.Checker) {
	if isExample(c.Pass.Pkg.Path()) {
		return
	}
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) || isForTests(c, fn, fn.Pos()) || examinesDefaults.Matches(engine.Frame(fn).Name()) {
			continue
		}
		user, password := constantLogin(fn)
		if password == nil {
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

// isExample reports whether a word in path tells that the package is an example. The host is not a part of the decision,
// because many modules have a name such as example.com/server.
func isExample(path string) bool {
	if host, rest, ok := strings.Cut(path, "/"); ok && strings.Contains(host, ".") {
		path = rest
	}
	return slices.ContainsFunc(strings.FieldsFunc(strings.ToLower(path), func(r rune) bool { return strings.ContainsRune("/-_.", r) }),
		func(word string) bool { return slices.Contains(exampleWords, word) })
}

// constantLogin returns the comparisons of the user and of the password with constants that fn uses for one decision, or
// nil.
func constantLogin(fn *ssa.Function) (user, password ssa.Instruction) {
	var users, passwords []ssa.Instruction
	engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		switch name := strings.ToLower(comparedWithConstant(instr)); {
		case name == "":
		case isPasswordName(name) || name == "pass":
			passwords = append(passwords, instr)
		case namesUser.Matches(name):
			users = append(users, instr)
		}
		return false
	})
	for _, password := range passwords {
		for _, user := range users {
			if (needsEqual(user, password) || needsEqual(password, user)) && !refusesEqual(user) && !refusesEqual(password) {
				return user, password
			}
		}
	}
	return nil, nil
}

// needsEqual reports whether the code gets to the comparison next only if the texts of the comparison first are equal.
// Code uses ConstantTimeCompare only for a login, frequently without a branch between the two calls.
func needsEqual(first, next ssa.Instruction) bool {
	compare, ok := first.(*ssa.BinOp)
	if !ok {
		return true
	}
	needs := false
	engine.Conditions(next, func(branch *ssa.If, holds bool) {
		needs = needs || branch.Cond == compare && holds == (compare.Op == token.EQL)
	})
	return needs
}

// refusesEqual reports whether the code returns a new error immediately after it finds that the texts of compare are equal,
// as in a function that refuses a weak password.
func refusesEqual(instr ssa.Instruction) bool {
	compare, ok := instr.(*ssa.BinOp)
	if !ok {
		return false
	}
	for _, ref := range *compare.Referrers() {
		branch, ok := ref.(*ssa.If)
		if !ok {
			continue
		}
		equal := branch.Block().Succs[0]
		if compare.Op == token.NEQ {
			equal = branch.Block().Succs[1]
		}
		ret, ok := equal.Instrs[len(equal.Instrs)-1].(*ssa.Return)
		if !ok || len(ret.Results) == 0 {
			continue
		}
		if makesError(engine.ReturnedValue(ret, len(ret.Results)-1)) {
			return true
		}
	}
	return false
}

// makesError reports whether v is an error in each case: a new error, or a variable of a package.
func makesError(v ssa.Value) bool {
	if !types.Identical(v.Type(), types.Universe.Lookup("error").Type()) {
		return false
	}
	switch x := v.(type) {
	case *ssa.MakeInterface:
		return true
	case *ssa.UnOp:
		_, ok := x.X.(*ssa.Global)
		return ok
	case *ssa.Call:
		name := inspect.CalleeName(x)
		return name == "errors.New" || name == "fmt.Errorf"
	}
	return false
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
	if constantString(x) != "" {
		x, y = y, x
	}
	if constantString(y) == "" {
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
		if addr, ok := source.X.(*ssa.FieldAddr); ok {
			if field, ok := engine.FieldVar(addr); ok {
				return field.Name()
			}
		}
	case *ssa.Call:
		return inspect.ConstantKey(source)
	}
	return ""
}
