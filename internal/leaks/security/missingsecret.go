package security

import (
	"go/token"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	getsEnv = engine.NewFuncSet(map[string]string{"os": "Getenv"})
	// comparesSecrets matches the functions that compare two texts, also two empty texts.
	comparesSecrets = engine.NewFuncSet(map[string]string{"crypto/subtle": "ConstantTimeCompare", "crypto/hmac": "Equal", "bytes": "Equal"})
	// namesSecretSetting matches the names of variables of the environment for a secret, without underscores. CACHE_KEY is not
	// one of them. A handler only repeats a text of the request after it compares a verify token, so namesNoSecret has it.
	namesSecretSetting = inspect.NameWords{
		Is:       inspect.Words("key"),
		Contains: inspect.Words("secret passw token apikey authkey adminkey accesskey masterkey servicekey internalkey"),
	}
	namesNoSecret = inspect.NameWords{Contains: inspect.Words("public verif url host mode type enable")}
	// readsPathPart has the names of the methods that read a part of the path.
	readsPathPart = inspect.Words("PathValue Param Params ByName")
	// staysEmpty matches the functions that give an empty text for an empty text.
	staysEmpty = engine.NewFuncSet(map[string]string{"strings": "TrimSpace TrimPrefix TrimSuffix Trim ToLower ToUpper"})
)

// CheckMissingSecrets reports a login that each client passes if the secret is missing in the environment:
//
//	if r.Header.Get("X-API-Key") != os.Getenv("API_KEY") {
//		http.Error(w, "unauthorized", http.StatusUnauthorized)
//		return
//	}
//
// Without the variable API_KEY, a request without the header has the correct key, because both texts are empty. The rule is
// silent if the package possibly examines the variable, or if the code refuses an empty text of the request.
func CheckMissingSecrets(c *inspect.Checker) {
	var settings *secretSettings // it is only necessary for few packages
	reported := make(map[string]bool) // many handlers can use one secret
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			sides, ok := comparedTexts(instr)
			if !ok {
				return false
			}
			for i, side := range sides {
				text := requestSecret(side)
				if text == nil {
					continue
				}
				if settings == nil {
					settings = newSecretSettings(c)
				}
				name, read := settings.of(sides[1-i])
				if read == nil || reported[name] || settings.examined[name] || examinesEmpty(text, instr) || isForTests(c, fn, instr.Pos()) {
					continue
				}
				reported[name] = true
				c.Emit(fn, report.RuleMissingSecret, instr.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
					"each client can log in if a setting is missing",
					"if the environment has no variable "+name+", a request without the secret passes this comparison, because both texts are empty; stop the program if the variable is empty, or refuse an empty text",
					[]report.Evidence{
						{Pos: read.Pos(), Label: "this text is empty if the variable is missing"},
						{Pos: instr.Pos(), Label: "two empty texts are equal here", Kind: report.StepConflict},
					})
				return false
			}
			return false
		})
	}
}

// comparedTexts returns the two texts that instr compares.
func comparedTexts(instr ssa.Instruction) (sides [2]ssa.Value, ok bool) {
	switch x := instr.(type) {
	case *ssa.BinOp:
		if (x.Op == token.EQL || x.Op == token.NEQ) && inspect.IsString(x.X.Type()) {
			return [2]ssa.Value{engine.Origin(x.X), engine.Origin(x.Y)}, true
		}
	case *ssa.Call:
		if comparesSecrets.HasFunc(engine.CalleeOf(&x.Call)) {
			for i, arg := range x.Call.Args {
				sides[i] = engine.Origin(inspect.Unconverted(engine.Origin(arg)))
			}
			return sides, true
		}
	}
	return sides, false
}

// requestSecret returns the text of a request, if v is this text, or a part of it that is empty for an empty text.
func requestSecret(v ssa.Value) ssa.Value {
	for range inspect.MaxTextSteps {
		switch x := engine.Origin(v).(type) {
		case *ssa.Call:
			callee := engine.CalleeOf(&x.Call)
			if staysEmpty.HasFunc(callee) {
				v = x.Call.Args[0]
				continue
			}
			if partFlow.isText(x) && !slices.Contains(readsPathPart, callee.Name()) { // a route does not match an empty part of a path
				return x
			}
		case *ssa.Extract: // _, password, ok := r.BasicAuth()
			if read, ok := x.Tuple.(*ssa.Call); ok && x.Index == 1 && inspect.CalleeName(read) == "(*net/http.Request).BasicAuth" {
				return x
			}
		}
		return nil
	}
	return nil
}

// examinesEmpty reports whether the code possibly refuses an empty text. at is the comparison with the secret.
func examinesEmpty(text ssa.Value, at ssa.Instruction) bool {
	reads := []ssa.Value{text}
	if call, ok := text.(*ssa.Call); ok { // the code can read the same header again
		engine.AnyInstr(call.Parent(), func(instr ssa.Instruction) bool {
			if other, ok := instr.(*ssa.Call); ok && other != call && readsSameText(other, call) {
				reads = append(reads, other)
			}
			return false
		})
	}
	return slices.ContainsFunc(reads, func(read ssa.Value) bool { return comparesEmpty(read, at, 0) })
}

// readsSameText reports whether two calls read the same header or parameter. The case of the name of a header has no effect.
func readsSameText(a, b *ssa.Call) bool {
	if inspect.CalleeName(a) != inspect.CalleeName(b) || len(a.Call.Args) != len(b.Call.Args) {
		return false
	}
	if constantKey(a) != "" {
		return strings.EqualFold(constantKey(a), constantKey(b))
	}
	last := len(a.Call.Args) - 1
	return last < 0 || engine.Origin(a.Call.Args[last]) == engine.Origin(b.Call.Args[last])
}

// comparesEmpty reports whether the code possibly finds that v is empty, except for the comparison at.
func comparesEmpty(v ssa.Value, at ssa.Instruction, depth int) bool {
	if depth == inspect.MaxTextSteps {
		return true
	}
	return slices.ContainsFunc(*v.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.DebugRef, *ssa.MakeInterface: // for example a log
			return false
		case *ssa.Convert:
			return comparesEmpty(x, at, depth+1)
		case *ssa.BinOp:
			if x == at {
				return false
			}
			if x.Op == token.ADD {
				return comparesEmpty(x, at, depth+1)
			}
			other := x.X
			if other == v {
				other = x.Y
			}
			text, isConst := inspect.StringConst(other)
			if read, ok := engine.Origin(other).(*ssa.Call); ok && settingName(read) != "" { // a second secret
				return false
			}
			return !isConst || text == ""
		case *ssa.Call:
			if x == at || onlyRecords(x) || comparesSecrets.HasFunc(engine.CalleeOf(&x.Call)) {
				return false
			}
			if staysEmpty.HasFunc(engine.CalleeOf(&x.Call)) {
				return comparesEmpty(x, at, depth+1)
			}
		}
		return true
	})
}

// secretSettings has the variables of the environment that a package reads.
type secretSettings struct {
	reads    map[*ssa.Global]*ssa.Call // the only value of a package variable
	examined map[string]bool           // the names of the variables that the package possibly examines
}

func newSecretSettings(c *inspect.Checker) *secretSettings {
	s := &secretSettings{reads: make(map[*ssa.Global]*ssa.Call), examined: make(map[string]bool)}
	funcs := c.Prog.Funcs
	if c.Prog.SSA != nil && c.Prog.SSA.Pkg != nil {
		if init := c.Prog.SSA.Pkg.Func("init"); init != nil {
			funcs = append(slices.Clone(funcs), init)
		}
	}
	each := func(visit func(instr ssa.Instruction)) {
		for _, fn := range funcs {
			engine.AnyInstr(fn, func(instr ssa.Instruction) bool { visit(instr); return false })
		}
	}
	stores := make(map[*ssa.Global]int)
	each(func(instr ssa.Instruction) {
		if store, ok := instr.(*ssa.Store); ok {
			if variable, ok := store.Addr.(*ssa.Global); ok {
				stores[variable]++
				if read, ok := engine.Origin(store.Val).(*ssa.Call); ok && settingName(read) != "" {
					s.reads[variable] = read
				}
			}
		}
	})
	for variable, count := range stores {
		if count > 1 {
			delete(s.reads, variable)
		}
	}
	each(func(instr ssa.Instruction) {
		if read, ok := instr.(*ssa.Call); ok && settingName(read) != "" {
			if s.examinesSetting(read, 0) {
				s.examined[settingName(read)] = true
			}
			return
		}
		if load, ok := instr.(*ssa.UnOp); ok {
			if variable, ok := load.X.(*ssa.Global); ok && s.reads[variable] != nil && s.examinesSetting(load, 0) {
				s.examined[settingName(s.reads[variable])] = true
			}
		}
		for _, operand := range instr.Operands(nil) { // for example in a list of the necessary variables
			if name, ok := inspect.StringConst(*operand); ok {
				s.examined[name] = true
			}
		}
	})
	return s
}

// of returns the name of the variable of the environment whose value is v, and the call that reads it, or nil.
func (s *secretSettings) of(v ssa.Value) (name string, read *ssa.Call) {
	v = engine.Origin(v)
	if trim, ok := v.(*ssa.Call); ok && staysEmpty.HasFunc(engine.CalleeOf(&trim.Call)) {
		return s.of(trim.Call.Args[0])
	}
	if load, ok := v.(*ssa.UnOp); ok {
		if variable, ok := load.X.(*ssa.Global); ok {
			read = s.reads[variable]
		}
	} else {
		read, _ = v.(*ssa.Call)
	}
	if read == nil {
		return "", nil
	}
	name = settingName(read)
	if !namesSecretSetting.Matches(strings.ReplaceAll(name, "_", "")) || namesNoSecret.Matches(name) {
		return "", nil
	}
	return name, read
}

// settingName returns the name of the variable of the environment that call reads, or "".
func settingName(call *ssa.Call) string {
	if !getsEnv.HasFunc(engine.CalleeOf(&call.Call)) {
		return ""
	}
	name, _ := inspect.StringConst(call.Call.Args[0])
	return name
}

// examinesSetting reports whether the code possibly finds that the value v of a variable is empty. The comparison with a
// text of a request does not do this.
func (s *secretSettings) examinesSetting(v ssa.Value, depth int) bool {
	if depth == inspect.MaxTextSteps {
		return true
	}
	return slices.ContainsFunc(*v.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.DebugRef, *ssa.MakeInterface:
			return false
		case *ssa.Convert:
			return s.examinesSetting(x, depth+1)
		case *ssa.Store:
			variable, ok := x.Addr.(*ssa.Global)
			return !ok || s.reads[variable] == nil
		case *ssa.BinOp:
			sides, ok := comparedTexts(x)
			return !ok || requestSecret(sides[0]) == nil && requestSecret(sides[1]) == nil
		case *ssa.Call:
			callee := engine.CalleeOf(&x.Call)
			if staysEmpty.HasFunc(callee) {
				return s.examinesSetting(x, depth+1)
			}
			return !comparesSecrets.HasFunc(callee) && !onlyRecords(x)
		}
		return true
	})
}
