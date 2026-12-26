package security

import (
	"cmp"
	"go/token"
	"go/types"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// namesSecret matches the names of functions, fields, and parameters for a text that protects an account.
	namesSecret = inspect.NameWords{Contains: inspect.Words("password passwd apikey api_key sessionid session_id sessionkey sessiontoken session_token " +
		"csrf xsrf accesstoken access_token refreshtoken refresh_token authtoken auth_token bearer resettoken reset_token resetcode reset_code " +
		"verificationcode verification_code verifycode verify_code verificationtoken verification_token confirmationcode confirmationtoken " +
		"activationcode activationtoken recoverycode recoverytoken logincode logintoken")}
	// namesOtherData matches the names for data about a secret that is not secret itself.
	namesOtherData = inspect.NameWords{Contains: inspect.Words("salt length expir count attempt captcha verifypassword checkpassword comparepassword passwordid tokenid ttl timeout delay interval minlen maxlen size cost hash index retry retries version policy")}
	// namesProtocolID matches the names that a network protocol uses for a number that is not a secret.
	namesProtocolID = inspect.NameWords{Contains: inspect.Words("sessionid session_id")}
	// makesSecret matches the words for a function that makes a secret, and not for example for a parser of tokens.
	makesSecret = inspect.NameWords{Contains: inspect.Words("gen create make new rand issue build")}
	// makesTestData matches names such as RandomPassword. They are normally next to RandomEmail and RandomOwner, and make data
	// for tests.
	makesTestData = inspect.NameWords{Starts: inspect.Words("random"), Contains: inspect.Words("fake mock seed dummy sample demo example test bench simulat")}
	// isTestTool matches the paths of packages and the names of files that make data for tests, or that send test requests.
	isTestTool = inspect.NameWords{Contains: inspect.Words("fake mock seed dummy sample demo example bench simulat loadgen load-gen loadtest load-test stress")}
	// namesPlainSecret and namesLoginData match a field such as Token in a struct such as Session.
	namesPlainSecret = inspect.NameWords{Is: inspect.Words("token code secret")}
	namesLoginData   = inspect.NameWords{Contains: inspect.Words("session verif reset login recover confirm activation")}
	// codeTexts are parts of a message or of a key that has a one-time code.
	codeTexts = []string{"verification code", "one-time", "one time password", "reset code", "login code", "security code", "confirmation code", "activation code"}
)

// CheckPredictableSecrets reports the secrets that contain random numbers with a seed that an attacker can guess:
//
//	rand.Seed(time.Now().UnixNano())
//	func generateOTP() string { return strconv.Itoa(100000 + rand.Intn(900000)) }
//
// The name of the function, or a use of the result, must tell that the text protects an account. A plain token can also be
// the name of a short link or of a lock. The rule is silent if the code does not select a seed, because Go then uses a
// random seed.
func CheckPredictableSecrets(c *inspect.Checker) {
	texts := c.Pass.ResultOf[RandomAnalyzer].(*randomTexts)
	if texts.none() || isTestTool.Matches(pathInProject(c.Pass)) {
		return
	}
	reported := make(map[string]bool) // the places of the random numbers
	emit := func(fn *ssa.Function, g *guess, pos token.Pos, msg string) {
		place := cmp.Or(g.at, c.Pass.Fset.Position(g.random.Pos()).String())
		if reported[place] || isTestTool.Matches(filepath.Base(c.Pass.Fset.Position(pos).Filename)) {
			return
		}
		reported[place] = true
		var evidence []report.Evidence
		if g.seed != nil {
			evidence = append(evidence, report.Evidence{Pos: g.seed.Pos(), Label: "the code selects the seed here"})
		}
		label := "this random number follows from the seed"
		if g.at != "" {
			label = "the result has a random number of math/rand (" + g.at + ")"
		}
		evidence = append(evidence, report.Evidence{Pos: g.random.Pos(), Label: label})
		if pos != g.random.Pos() {
			evidence = append(evidence, report.Evidence{Pos: pos, Label: "the code uses it as a secret here"})
		}
		evidence[len(evidence)-1].Kind = report.StepConflict
		c.Emit(fn, report.RulePredictableSecret, pos, engine.Frame(fn).RelString(c.Pass.Pkg), "an attacker can guess this secret",
			msg+" with math/rand, and the code selects the seed, so an attacker who guesses the seed knows each result; use crypto/rand", evidence)
	}
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) || isForTests(c, fn, fn.Pos()) || makesTestData.Matches(engine.Frame(fn).Name()) {
			continue
		}
		if makesSecretText(fn) {
			if g := texts.result(fn).guess; g != nil && (g.at == "" || !texts.imported[inspect.CalleeName(g.random)].Named) {
				emit(fn, g, g.random.Pos(), "the function "+fn.Name()+" makes its result")
			}
		}
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			secret, what := secretIn(instr)
			for _, v := range secret {
				if g := texts.originOf(v).guess; g != nil && !g.named {
					emit(fn, g, instr.Pos(), engine.Frame(fn).Name()+" makes "+what)
					break
				}
			}
			return false
		})
	}
}

// pathInProject returns the path of the package without the host and the owner of the module, as in loadgen/client for
// github.com/person/loadgen/client.
func pathInProject(pass *analysis.Pass) string {
	if pass.Module == nil {
		return pass.Pkg.Path()
	}
	inside := strings.TrimPrefix(pass.Pkg.Path(), pass.Module.Path)
	if i := strings.LastIndexByte(engine.WithoutVersion(pass.Module.Path), '/'); i >= 0 {
		return pass.Module.Path[i+1:] + inside
	}
	return inside
}

// makesSecretText reports whether the name of fn tells that it makes a secret.
func makesSecretText(fn *ssa.Function) bool {
	name := fn.Name()
	return fn.Object() != nil && fn.Signature.Results().Len() > 0 && isSecretName(name, fn.Signature.Results().At(0).Type()) && makesSecret.Matches(name) && !makesTestData.Matches(name)
}

// isSecretName reports whether a value of type t with this name protects an account.
func isSecretName(name string, t types.Type) bool {
	if inspect.IsBasic(t, types.IsInteger) && namesProtocolID.Matches(name) {
		return false
	}
	return (namesSecret.Matches(name) || namesOneTimeCode(name)) && !namesOtherData.Matches(name)
}

// namesOneTimeCode reports whether name is for a one-time password, such as GenerateOTP, otpCode, or sms_otp. This is not
// correct for ROOTPath and HotPrice.
func namesOneTimeCode(name string) bool {
	if i := strings.Index(name, "OTP"); i >= 0 {
		return i == 0 || !unicode.IsUpper(rune(name[i-1]))
	}
	return name == "otp" || strings.HasPrefix(name, "otpCode") || strings.HasPrefix(name, "otp_") || strings.Contains(name, "Otp") || strings.Contains(name, "_otp")
}

// secretIn returns the values that instr uses as a secret, and a description of them.
func secretIn(instr ssa.Instruction) (values []ssa.Value, what string) {
	switch x := instr.(type) {
	case *ssa.Store:
		addr, ok := x.Addr.(*ssa.FieldAddr)
		if !ok || inspect.IsConst(x.Val) || !isTextOrNumber(x.Val.Type()) {
			return nil, ""
		}
		field, ok := engine.FieldVar(addr)
		if !ok {
			return nil, ""
		}
		_, owner := engine.SplitName(inspect.TypeName(addr.X.Type()))
		if isSecretName(field.Name(), field.Type()) || namesPlainSecret.Matches(field.Name()) && (isSecretName(owner, field.Type()) || namesLoginData.Matches(owner)) {
			return []ssa.Value{x.Val}, "the field " + field.Name()
		}
	case *ssa.Call:
		return secretArguments(x)
	}
	return nil, ""
}

// secretArguments returns the arguments of call that are secrets, and a description of them.
func secretArguments(call *ssa.Call) (values []ssa.Value, what string) {
	callee := engine.CalleeOf(&call.Call)
	if callee == nil {
		return nil, ""
	}
	args := argsAfterReceiver(call)
	params := callee.Signature().Params()
	if params.Len() == len(args) {
		for i, arg := range args {
			if isTextOrNumber(arg.Type()) && isSecretName(params.At(i).Name(), arg.Type()) {
				return []ssa.Value{arg}, "the argument " + params.At(i).Name() + " of " + callee.Name()
			}
		}
	}
	if inspect.IsNewError(call) {
		return nil, ""
	}
	for i, arg := range args {
		text, ok := textStart(arg)
		if !ok || !isAboutCode(text) {
			continue
		}
		values = args[i+1:]
		if callee.Pkg() != nil && callee.Pkg().Path() == "fmt" {
			values = codeValues(text, values)
		}
		values = slices.DeleteFunc(slices.Clone(values), func(v ssa.Value) bool { return !isTextOrNumber(inspect.BeforeInterface(v).Type()) })
		return values, "a one-time code"
	}
	return nil, ""
}

// codeValues returns those of values that come directly after a text about a one-time code in format. For "Your OTP %s ends
// in %d minutes", this is the first value.
func codeValues(format string, values []ssa.Value) (codes []ssa.Value) {
	for i, before := range strings.Split(format, "%") {
		if i < len(values) && isAboutCode(before) {
			codes = append(codes, values[i])
		}
	}
	return codes
}

// textStart returns the constant text at the start of v, as in "otp:"+phone.
func textStart(v ssa.Value) (string, bool) {
	v = engine.Origin(inspect.Unconverted(v))
	for {
		sum, ok := v.(*ssa.BinOp)
		if !ok || sum.Op != token.ADD {
			return inspect.StringConst(v)
		}
		v = sum.X
	}
}

// isAboutCode reports whether text is about a one-time code, as in "Your OTP is %s".
func isAboutCode(text string) bool {
	text = strings.ToLower(text)
	for _, part := range codeTexts {
		if strings.Contains(text, part) {
			return true
		}
	}
	for word := range strings.FieldsFuncSeq(text, func(r rune) bool { return !unicode.IsLetter(r) }) {
		if word == "otp" {
			return true
		}
	}
	return false
}
