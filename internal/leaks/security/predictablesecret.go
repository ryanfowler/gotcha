package security

import (
	"go/token"
	"strings"
	"unicode"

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
	// namesOneTimeCode matches the names for a one-time password, such as GenerateOTP.
	namesOneTimeCode = inspect.NameWords{MatchCase: true, Is: inspect.Words("otp"), Starts: inspect.Words("otp_ otpCode"), Contains: inspect.Words("OTP Otp _otp")}
	// namesOtherData matches the names for data about a secret that is not secret itself.
	namesOtherData = inspect.NameWords{Contains: inspect.Words("salt length expir count attempt captcha verifypassword checkpassword comparepassword passwordid tokenid")}
	// makesSecret matches the words for a function that makes a secret, and not for example for a parser of tokens.
	makesSecret = inspect.NameWords{Contains: inspect.Words("gen create make new rand issue build")}
	// makesTestData matches names such as RandomPassword. They are normally next to RandomEmail and RandomOwner, and make data
	// for tests.
	makesTestData = inspect.NameWords{Starts: inspect.Words("random"), Contains: inspect.Words("fake mock seed dummy sample demo example test bench simulat")}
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
	if texts.none() || makesTestData.Matches(c.Pass.Pkg.Name()) {
		return
	}
	reported := make(map[token.Pos]bool)
	emit := func(fn *ssa.Function, g *guess, pos token.Pos, msg string) {
		if reported[g.random.Pos()] {
			return
		}
		reported[g.random.Pos()] = true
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
			if g := texts.result(fn); g != nil && (g.at == "" || !texts.imported[inspect.CalleeName(g.random)].Named) {
				emit(fn, g, g.random.Pos(), "the function "+fn.Name()+" makes its result")
			}
		}
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			secret, what := secretIn(instr)
			for _, v := range secret {
				if g := texts.of(v); g != nil && !g.named {
					emit(fn, g, instr.Pos(), engine.Frame(fn).Name()+" makes "+what)
					break
				}
			}
			return false
		})
	}
}

// makesSecretText reports whether the name of fn tells that it makes a secret.
func makesSecretText(fn *ssa.Function) bool {
	name := fn.Name()
	return fn.Object() != nil && isSecretName(name) && makesSecret.Matches(name) && !makesTestData.Matches(name)
}

func isSecretName(name string) bool {
	return (namesSecret.Matches(name) || namesOneTimeCode.Matches(name)) && !namesOtherData.Matches(name)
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
		if isSecretName(field.Name()) || namesPlainSecret.Matches(field.Name()) && (isSecretName(owner) || namesLoginData.Matches(owner)) {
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
			if isTextOrNumber(arg.Type()) && isSecretName(params.At(i).Name()) {
				return []ssa.Value{arg}, "the argument " + params.At(i).Name() + " of " + callee.Name()
			}
		}
	}
	for i, arg := range args {
		if !hasCodeText(arg) {
			continue
		}
		values = append(values, args[i+1:]...)
		if more, ok := inspect.VariadicArgs(&call.Call); ok {
			values = append(values, more...)
		}
		return values, "a one-time code"
	}
	return nil, ""
}

// hasCodeText reports whether v is a text about a one-time code, such as "Your OTP is %s" or "otp:"+phone.
func hasCodeText(v ssa.Value) bool {
	v = engine.Origin(inspect.Unconverted(v))
	for {
		sum, ok := v.(*ssa.BinOp)
		if !ok || sum.Op != token.ADD {
			break
		}
		v = sum.X
	}
	text, ok := inspect.StringConst(v)
	if !ok {
		return false
	}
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
