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
	// namesTokenKey matches the names of settings for the key of tokens or of session cookies, without underscores, dots, and
	// hyphens. SESSION_KEY is not one of them, because it is often the name of a cookie.
	namesTokenKey = inspect.NameWords{
		Is:   inspect.Words("secret secretkey appsecret appkey authsecret"),
		Ends: inspect.Words("jwtsecret jwtsecretkey jwtkey jwtsigningkey tokensecret tokensecretkey tokensigningkey sessionsecret sessionsecretkey sessionsigningkey cookiesecret accesssecret refreshsecret"),
	}
	// otherSecret matches the names of settings for a secret that a different service gives.
	otherSecret = inspect.NameWords{Contains: inspect.Words("oauth client aws s3 github google")}
	readsEnv    = engine.NewFuncSet(map[string]string{"os": "Getenv LookupEnv"})
	setsDefault = engine.NewFuncSet(map[string]string{"github.com/spf13/viper (*github.com/spf13/viper.Viper)": "SetDefault"})
	// takesDefault matches the names of functions that get the name of a setting and its default value, and give a text.
	takesDefault = inspect.NameWords{Contains: inspect.Words("env default fallback")}
	// namesKey matches the names of variables for a key.
	namesKey = inspect.NameWords{Contains: inspect.Words("secret key jwt")}
	// namesProduction matches the parts of the names of a setting that is different for developers.
	namesProduction = inspect.NameWords{Is: inspect.Words("dev prod"), Starts: inspect.Words("isdev isprod"), Contains: inspect.Words("develop production release staging debug")}
)

// CheckDefaultKeys reports a constant that becomes the key of tokens if a setting is missing:
//
//	secret := os.Getenv("JWT_SECRET")
//	if secret == "" {
//		secret = "my-secret"
//	}
//
//	config.Secret = getEnv("JWT_SECRET", "my-secret")
//
//	Secret string `env:"JWT_SECRET" envDefault:"my-secret"`
//
// The rule is silent if the package possibly refuses the constant, for example in production.
func CheckDefaultKeys(c *inspect.Checker) {
	funcs := c.Prog.Funcs
	if c.Prog.SSA != nil && c.Prog.SSA.Pkg != nil {
		if init := c.Prog.SSA.Pkg.Func("init"); init != nil {
			funcs = append(slices.Clone(funcs), init)
		}
	}
	checkDefaultTags(c, funcs)
	for _, fn := range funcs {
		inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
			call, ok := instr.(*ssa.Call)
			if !ok || c.Skip(call.Pos()) {
				return false
			}
			name, key, pos := defaultKey(call)
			if key == "" || isForTests(c, fn, call.Pos()) || examinesMode(fn) || refusesKey(funcs, call, name, key) {
				return false
			}
			c.Emit(fn, report.RuleDefaultTokenKey, pos, engine.Frame(fn).RelString(c.Pass.Pkg),
				defaultKeyTitle, defaultKeyMessage(name),
				[]report.Evidence{
					{Pos: call.Pos(), Label: "the code reads the setting here"},
					{Pos: pos, Label: "the constant becomes the key here", Kind: report.StepConflict},
				})
			return false
		})
	}
}

const defaultKeyTitle = "each person who can read the source code possibly knows the key"

func defaultKeyMessage(setting string) string {
	return "if the setting " + setting + " is missing, the key is a constant in the source code, so each person who sees the code can make a valid token; stop the program if the setting is missing"
}

// isTokenKey reports whether name is that of a setting for the key of tokens or of session cookies.
func isTokenKey(name string) bool {
	name = strings.NewReplacer("_", "", ".", "", "-", "").Replace(name)
	return namesTokenKey.Matches(name) && !otherSecret.Matches(name)
}

// defaultKey returns the name of the setting for a key that call reads, and the constant that replaces a missing value,
// or "". pos is the position at which the code selects the constant.
func defaultKey(call *ssa.Call) (name, key string, pos token.Pos) {
	callee := inspect.CalleeOf(&call.Call)
	if callee == nil {
		return "", "", token.NoPos
	}
	args := inspect.ArgsOf(&call.Call)
	if callee.Signature().Recv() != nil && !call.Call.IsInvoke() && len(args) > 0 {
		args = args[1:]
	}
	if inspect.CalleeName(call) == "cmp.Or" && len(args) > 1 {
		read, ok := engine.Origin(args[0]).(*ssa.Call)
		if !ok || !readsEnv.Has(inspect.CalleeName(read)) {
			return "", "", token.NoPos
		}
		args[0] = read.Call.Args[0]
	} else if !readsEnv.HasFunc(callee) && (len(args) != 2 || !setsDefault.HasFunc(callee) && !(takesDefault.Matches(callee.Name()) && givesText(callee))) {
		return "", "", token.NoPos
	}
	if len(args) == 0 {
		return "", "", token.NoPos
	}
	name, _ = inspect.StringConst(args[0])
	if !isTokenKey(name) {
		return "", "", token.NoPos
	}
	if readsEnv.HasFunc(callee) {
		key, pos = replacementOf(call)
		return name, key, pos
	}
	for _, arg := range args[1:] {
		if key := constantText(arg); key != "" {
			return name, key, call.Pos()
		}
	}
	return "", "", token.NoPos
}

// givesText reports whether the first result of fn is a text or bytes.
func givesText(fn *types.Func) bool {
	results := fn.Signature().Results()
	return results.Len() > 0 && (inspect.IsString(results.At(0).Type()) || inspect.IsBytes(results.At(0).Type()))
}

// replacementOf returns the constant text that the function uses in place of the result of read if this result is empty.
func replacementOf(read *ssa.Call) (key string, pos token.Pos) {
	setting := &settingValue{read: read}
	inspect.AnyInstr(read.Parent(), func(instr ssa.Instruction) bool {
		if store, ok := instr.(*ssa.Store); ok && setting.is(store.Val) {
			setting.variables = append(setting.variables, store.Addr)
		}
		return false
	})
	returned := inspect.AnyInstr(read.Parent(), func(instr ssa.Instruction) bool {
		ret, ok := instr.(*ssa.Return)
		return ok && len(ret.Results) > 0 && setting.is(ret.Results[0])
	})
	inspect.AnyInstr(read.Parent(), func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.Store:
			if slices.ContainsFunc(setting.variables, func(v ssa.Value) bool { return inspect.SameStorage(v, x.Addr) }) && setting.isEmptyAt(x) {
				key, pos = constantText(x.Val), x.Pos()
			}
		case *ssa.Return:
			if returned && len(x.Results) > 0 && !tellsFailure(x) && setting.isEmptyAt(x) {
				key, pos = constantText(x.Results[0]), x.Pos()
			}
		case *ssa.Phi:
			if !slices.ContainsFunc(x.Edges, setting.is) {
				return false
			}
			for i, edge := range x.Edges {
				from := x.Block().Preds[i]
				if len(from.Instrs) == 0 {
					continue
				}
				last := from.Instrs[len(from.Instrs)-1]
				branch, ok := last.(*ssa.If)
				if text := constantText(edge); text != "" && (setting.isEmptyAt(last) || ok && setting.isEmpty(branch, from.Succs[0] == x.Block())) {
					key, pos = text, x.Pos()
				}
			}
		}
		return key != ""
	})
	if !pos.IsValid() {
		pos = read.Pos()
	}
	return key, pos
}

// tellsFailure reports whether ret has a result after the first one that tells the caller about a failure.
func tellsFailure(ret *ssa.Return) bool {
	return slices.ContainsFunc(ret.Results[1:], func(result ssa.Value) bool {
		found, ok := inspect.BoolConstVal(result)
		return ok && !found || inspect.IsError(result.Type()) && !engine.IsNilConst(result) || constantText(result) != ""
	})
}

// A settingValue is the text that a function reads from the environment.
type settingValue struct {
	read      *ssa.Call
	variables []ssa.Value // the addresses at which the function stores the text
}

// is reports whether v is the text, also as bytes, or a variable with it.
func (s *settingValue) is(v ssa.Value) bool {
	v = engine.Origin(inspect.Unconverted(engine.Origin(v)))
	if result, ok := v.(*ssa.Extract); ok && result.Index == 0 {
		v = result.Tuple
	}
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		return slices.ContainsFunc(s.variables, func(addr ssa.Value) bool { return inspect.SameStorage(addr, load.X) })
	}
	return v == ssa.Value(s.read)
}

// isEmptyAt reports whether instr runs only if the text is empty.
func (s *settingValue) isEmptyAt(instr ssa.Instruction) bool {
	empty := false
	engine.Conditions(instr, func(branch *ssa.If, holds bool) { empty = empty || s.isEmpty(branch, holds) })
	return empty
}

// isEmpty reports whether the text is empty or missing if the condition of branch has the result holds.
func (s *settingValue) isEmpty(branch *ssa.If, holds bool) bool {
	cond := branch.Cond
	if not, ok := cond.(*ssa.UnOp); ok && not.Op == token.NOT {
		cond, holds = not.X, !holds
	}
	if found, ok := cond.(*ssa.Extract); ok {
		return !holds && found.Index == 1 && found.Tuple == ssa.Value(s.read)
	}
	compare, ok := cond.(*ssa.BinOp)
	if !ok || compare.Op != token.EQL && compare.Op != token.NEQ {
		return false
	}
	if text, ok := inspect.StringConst(compare.Y); ok {
		return text == "" && s.is(compare.X) && holds == (compare.Op == token.EQL)
	}
	size, ok := compare.X.(*ssa.Call)
	if limit, known := inspect.IntConst(compare.Y); !known || limit != 0 || !ok || !inspect.IsBuiltin(&size.Call, "len") || !s.is(size.Call.Args[0]) {
		return false
	}
	return holds == (compare.Op == token.EQL)
}

// constantText returns the constant text in v, also as bytes, or "". A text with a space is a message, and not a key.
func constantText(v ssa.Value) string {
	text := constantString(v)
	if strings.Contains(text, " ") {
		return ""
	}
	return text
}

// constantString returns the constant text of v, also after a conversion to bytes, or "".
func constantString(v ssa.Value) string {
	text, _ := inspect.StringConst(engine.Origin(inspect.Unconverted(engine.Origin(v))))
	return text
}

// examinesMode reports whether a condition in fn uses a setting that is different for developers.
func examinesMode(fn *ssa.Function) bool {
	return inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
		branch, ok := instr.(*ssa.If)
		return ok && usesName(branch.Cond, &namesProduction, 0)
	})
}

// refusesKey reports whether funcs possibly refuse key, the value that replaces a missing setting: they compare it, or
// compare a variable for a key with a part of it, they need a longer key, or they read the setting a second time.
func refusesKey(funcs []*ssa.Function, read *ssa.Call, name, key string) bool {
	isPart := func(v, other ssa.Value) bool {
		text := constantText(v)
		return text == key || len(text) > 3 && isNamedKey(other) && strings.Contains(strings.ToLower(key), strings.ToLower(text))
	}
	return slices.ContainsFunc(funcs, func(fn *ssa.Function) bool {
		return inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
			switch x := instr.(type) {
			case *ssa.BinOp:
				if !inspect.IsBasic(x.Type(), types.IsBoolean) {
					return false
				}
				limit, ok := inspect.IntConst(x.Y)
				size, measures := x.X.(*ssa.Call)
				return isPart(x.X, x.Y) || isPart(x.Y, x.X) ||
					ok && measures && inspect.IsBuiltin(&size.Call, "len") && isNamedKey(size.Call.Args[0]) && int64(len(key)) < limit
			case *ssa.Call:
				callee := inspect.CalleeName(x)
				if readsEnv.Has(callee) && x != read {
					again, _ := inspect.StringConst(x.Call.Args[0])
					return again == name
				}
				return strings.HasPrefix(callee, "strings.") && len(x.Call.Args) == 2 && isPart(x.Call.Args[1], x.Call.Args[0])
			}
			return false
		})
	})
}

// isNamedKey reports whether the code calculates v from a variable, a field, or a function with the name of a key.
func isNamedKey(v ssa.Value) bool { return usesName(v, &namesKey, 0) }
