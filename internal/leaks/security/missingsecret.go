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
	getsEnv   = engine.NewFuncSet(map[string]string{"os": "Getenv"})
	makesHMAC = engine.NewFuncSet(map[string]string{"crypto/hmac": "New"})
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
//	token.SignedString([]byte(os.Getenv("JWT_SECRET")))
//
// Without the variable API_KEY, a request without the header has the correct key, because both texts are empty. Without
// JWT_SECRET, the key is empty, and each client can make a valid token. A test showed that golang-jwt v5.4.0 accepts such a
// token. The rule is silent if the package possibly examines the variable, or if the code refuses an empty text of the request.
func CheckMissingSecrets(c *inspect.Checker) {
	m := &missingSecrets{c: c, reported: make(map[string]bool)}
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			if sides, ok := comparedTexts(instr); ok {
				for i, side := range sides {
					if text := requestSecret(side); text != nil && !examinesEmpty(text, instr) {
						m.examineCompared(fn, instr, sides[1-i])
					}
				}
			}
			if call, ok := instr.(*ssa.Call); ok {
				m.examineKeys(fn, call)
			}
			return false
		})
	}
}

// missingSecrets has the state of CheckMissingSecrets for a package.
type missingSecrets struct {
	c        *inspect.Checker
	settings *secretSettings // nil before the first use, because only few packages need it
	reported map[string]bool // many handlers can use one secret
}

// examineCompared reports the secret v if it can be empty. instr compares it with a text of a request.
func (m *missingSecrets) examineCompared(fn *ssa.Function, instr ssa.Instruction, v ssa.Value) {
	name, read := m.missing(v)
	if !namesSecretSetting.Matches(strings.ReplaceAll(name, "_", "")) || namesNoSecret.Matches(name) {
		return
	}
	m.report(fn, name, read, instr.Pos(), "each client can log in if a setting is missing",
		"a request without the secret passes this comparison, because both texts are empty; stop the program if the variable is empty, or refuse an empty text",
		"two empty texts are equal here")
}

// examineKeys reports the key that call uses for a token, or for the signature of a message, if the key can be empty.
func (m *missingSecrets) examineKeys(fn *ssa.Function, call *ssa.Call) {
	callee, args := engine.CalleeOf(&call.Call), inspect.ArgsOf(&call.Call)
	switch {
	case inspect.SignsToken.HasFunc(callee) && len(args) > 1:
		m.examineKey(fn, call.Pos(), args[1], "token")
	case inspect.ParsesToken.HasFunc(callee):
		gives := inspect.TokenKeyFunction(call)
		if gives == nil {
			return
		}
		for _, b := range gives.Blocks {
			if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok && len(ret.Results) == 2 {
				m.examineKey(gives, ret.Pos(), engine.ReturnedValue(ret, 0), "token")
			}
		}
	case makesHMAC.HasFunc(callee) && comparesSignature(fn, call):
		m.examineKey(fn, call.Pos(), args[1], "signature")
	}
}

func (m *missingSecrets) examineKey(fn *ssa.Function, pos token.Pos, key ssa.Value, what string) {
	if name, read := m.missing(key); name != "" {
		m.report(fn, name, read, pos, "each client can make a valid "+what+" if a setting is missing",
			"the key of the "+what+" is empty, so each client can make a valid "+what+"; stop the program if the variable is empty",
			"the code uses the empty key here")
	}
}

// missing returns the name of the variable of the environment whose value is v, and the call that reads it, if no code of the
// package examines the variable.
func (m *missingSecrets) missing(v ssa.Value) (name string, read *ssa.Call) {
	if m.settings == nil {
		m.settings = newSecretSettings(m.c)
	}
	if name, read = m.settings.of(v); m.settings.examined[name] {
		return "", nil
	}
	return name, read
}

func (m *missingSecrets) report(fn *ssa.Function, name string, read *ssa.Call, pos token.Pos, title, effect, label string) {
	if m.reported[name] || isForTests(m.c, fn, pos) {
		return
	}
	m.reported[name] = true
	m.c.Emit(fn, report.RuleMissingSecret, pos, engine.Frame(fn).RelString(m.c.Pass.Pkg), title,
		"if the environment has no variable "+name+", "+effect,
		[]report.Evidence{
			{Pos: read.Pos(), Label: "this text is empty if the variable is missing"},
			{Pos: pos, Label: label, Kind: report.StepConflict},
		})
}

// comparesSignature reports whether fn compares the result of mac, and thus does not only sign its own messages.
func comparesSignature(fn *ssa.Function, mac *ssa.Call) bool {
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		sides, ok := comparedTexts(instr)
		return ok && (isSumOf(sides[0], mac, 0) || isSumOf(sides[1], mac, 0))
	})
}

// isSumOf reports whether v is the sum of mac, also in a different form such as "sha256=" + hex.EncodeToString(sum).
func isSumOf(v ssa.Value, mac *ssa.Call, depth int) bool {
	if depth == inspect.MaxTextSteps {
		return false
	}
	switch x := plainText(v).(type) {
	case *ssa.BinOp:
		return isSumOf(x.X, mac, depth+1) || isSumOf(x.Y, mac, depth+1)
	case *ssa.Call:
		receiver := inspect.ReceiverOf(&x.Call)
		return receiver != nil && engine.Origin(receiver) == ssa.Value(mac) ||
			slices.ContainsFunc(x.Call.Args, func(arg ssa.Value) bool { return isSumOf(arg, mac, depth+1) })
	}
	return false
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
		for _, operand := range instr.Operands(nil) {
			variable, ok := (*operand).(*ssa.Global)
			if !ok {
				continue
			}
			switch x := instr.(type) {
			case *ssa.UnOp, *ssa.DebugRef:
			case *ssa.Store:
				if x.Val == ssa.Value(variable) {
					stores[variable] += 2
				}
			default: // for example json.Unmarshal(data, &key)
				stores[variable] += 2
			}
		}
		if store, ok := instr.(*ssa.Store); ok {
			if variable, ok := store.Addr.(*ssa.Global); ok {
				stores[variable]++
				if read, ok := untrimmed(store.Val).(*ssa.Call); ok && settingName(read) != "" {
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
		if call, ok := instr.(*ssa.Call); ok && partFlow.isText(call) { // a header can have the same name
			return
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
	v = untrimmed(v)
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
	if name = settingName(read); name == "" {
		return "", nil
	}
	return name, read
}

// untrimmed returns the text that code such as strings.TrimSpace gets for v.
func untrimmed(v ssa.Value) ssa.Value {
	for range inspect.MaxTextSteps {
		v = plainText(v)
		trim, ok := v.(*ssa.Call)
		if !ok || !staysEmpty.HasFunc(engine.CalleeOf(&trim.Call)) {
			break
		}
		v = trim.Call.Args[0]
	}
	return v
}

// plainText returns the text or the bytes in v without its conversions, for example to an interface.
func plainText(v ssa.Value) ssa.Value {
	return engine.Origin(inspect.Unconverted(engine.Origin(inspect.MadeFrom(v))))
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
			if comparesSecrets.HasFunc(callee) { // bytes.Equal(secret, nil)
				return slices.ContainsFunc(x.Call.Args, func(arg ssa.Value) bool { return inspect.IsConst(plainText(arg)) })
			}
			return !makesHMAC.HasFunc(callee) && !onlyRecords(x)
		}
		return true
	})
}
