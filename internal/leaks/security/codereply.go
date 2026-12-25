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
	// namesCode matches the names of a code that a person gets in a message, and namesResetToken those of the token for a
	// new password. plainCode has the names that also have different uses. The names have small letters and no underscores.
	namesCode       = inspect.NameWords{Is: inspect.Words("otp"), Ends: inspect.Words("otp otpcode verificationcode verifycode confirmationcode smscode emailcode logincode resetcode")}
	namesResetToken = inspect.NameWords{Contains: inspect.Words("resettoken recoverytoken")}
	plainCode       = inspect.Words("code token")
	// sendsCode matches the functions that send a code to a person, and startsReset those that start the change of a lost
	// password. provesCode matches the functions that get the code from the person, or that make a code for a different use.
	sendsCode   = inspect.NameWords{Contains: inspect.Words("otp code forgot login register signup signin password")}
	startsReset = inspect.NameWords{Contains: inspect.Words("forgot request send initiate recover lost")}
	provesCode  = inspect.NameWords{Contains: inspect.Words("verify validate check confirm admin delivery pickup invite")}
	// namesAppCode matches the names of functions for the codes that an app on the phone makes. RequestOTP is a different name.
	namesAppCode = inspect.NameWords{MatchCase: true, Contains: inspect.Words("TOTP Totp totp HOTP Hotp")}
	// examinesProof matches the functions that examine a code or a token that the person sends.
	examinesProof = inspect.NameWords{Contains: inspect.Words("verify validatetoken validateotp validatecode validatejwt parsetoken parsejwt parsewithclaims checkotp checkcode checktoken comparehash")}
	// namesContact has the parts of the names of an address to which a program can send a code.
	namesContact = inspect.Words("email mail phone mobile")
	// makesCode matches the names of functions that make a code, and changesCode those with a result that is not the code.
	makesCode   = inspect.NameWords{Contains: inspect.Words("gen create make new rand issue request send forgot")}
	changesCode = inspect.NameWords{Contains: inspect.Words("hash encrypt mask redact obfuscate truncate hide param query verify parse csrf error status")}
	// formatsCode matches the functions with a result that contains a random argument, and randomPackages those that make it.
	formatsCode = engine.NewFuncSet(map[string]string{
		"fmt":     "Sprint Sprintf",
		"strconv": "Itoa Format*",
		"strings": "ToUpper ToLower",
		"encoding/hex (*encoding/base64.Encoding) (*encoding/base32.Encoding)": "EncodeToString",
		"(*math/big.Int)": "Int64 Uint64 String Text Add",
	})
	randomPackages = inspect.Words("math/rand math/rand/v2 crypto/rand github.com/google/uuid")
	// namesMode matches the names of a setting that is different for developers, and of the role of an administrator.
	namesMode = inspect.NameWords{Is: inspect.Words("dev"), Starts: inspect.Words("isdev"), Contains: inspect.Words("develop debug test production release env staging sandbox mock local demo expose return show admin role"), Ends: inspect.Words("mode dev prod")}
)

// CheckCodeReplies reports the replies that contain a new code that proves who the client is:
//
//	otp := generateOTP()
//	saveOTP(req.Email, otp)
//	c.JSON(200, gin.H{"message": "OTP sent", "otp": otp})
//
// The rule is silent for a function that examines a code before, and for a reply that only a developer or an
// administrator gets.
func CheckCodeReplies(c *inspect.Checker) {
	replies := c.Pass.ResultOf[JSONAnalyzer].(*jsonReplies)
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, _ string) {
		sent := replies.sentBy(call)
		if len(sent) == 0 || isForTests(c, fn, call.Pos()) {
			return
		}
		frame := engine.Frame(fn)
		for _, v := range sent {
			for _, entry := range entriesOf(v, 0) {
				if !givesAccess(frame, entry.name) || isProvedBefore(call) || isLimited(entry.at) || isLimited(call) {
					continue
				}
				made := newCode(entry.value, 0)
				if made == nil {
					continue
				}
				c.Emit(fn, report.RuleCodeInReply, call.Pos(), frame.RelString(c.Pass.Pkg),
					"the reply contains the code that proves who the client is",
					"the reply contains the new code "+entry.name+", so a client that knows only the address of a person can use the account; send the code only in the message to the person",
					[]report.Evidence{
						{Pos: made.Pos(), Label: "the code of the person comes from here"},
						{Pos: call.Pos(), Label: "the reply contains the code", Kind: report.StepConflict},
					})
				return
			}
		}
	})
}

// givesAccess reports whether fn, a declared function, must not send a new value with this name to its client.
func givesAccess(fn *ssa.Function, name string) bool {
	if provesCode.Matches(fn.Name()) || namesAppCode.Matches(fn.Name()) {
		return false
	}
	name = strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(name))
	switch {
	case namesResetToken.Matches(name):
		return startsReset.Matches(fn.Name())
	case namesCode.Matches(name):
		return sendsCode.Matches(fn.Name()) && usesContact(fn)
	}
	return slices.Contains(plainCode, name) && containsAny(strings.ToLower(fn.Name()), []string{"forgot", "sendotp", "sendcode", "verificationcode"}) && usesContact(fn)
}

// isProvedBefore reports whether the function of reply examines a code or a token of the person before it sends reply.
func isProvedBefore(reply *ssa.Call) bool {
	return inspect.AnyInstr(reply.Parent(), func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if !ok {
			return false
		}
		callee := inspect.CalleeOf(&call.Call)
		return callee != nil && examinesProof.Matches(callee.Name()) && engine.Dominates(call, reply)
	})
}

// usesContact reports whether fn, or a function literal in it, uses the address of a person.
func usesContact(fn *ssa.Function) bool {
	return inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
		return slices.ContainsFunc(namesIn(instr), func(name string) bool { return containsAny(strings.ToLower(name), namesContact) })
	}) || slices.ContainsFunc(fn.AnonFuncs, usesContact)
}

// namesIn returns the names of the fields, the variables, and the functions that instr uses, and its constant texts
// without a space, such as the name of a parameter. A text with a space is a message.
func namesIn(instr ssa.Instruction) (names []string) {
	switch x := instr.(type) {
	case *ssa.FieldAddr:
		if field, ok := engine.FieldVar(x); ok {
			names = append(names, field.Name())
		}
	case *ssa.Field:
		if owner, ok := x.X.Type().Underlying().(*types.Struct); ok {
			names = append(names, owner.Field(x.Field).Name())
		}
	case *ssa.Call:
		if callee := inspect.CalleeOf(&x.Call); callee != nil {
			names = append(names, callee.Name())
		}
	}
	for _, operand := range instr.Operands(nil) {
		switch x := (*operand).(type) {
		case *ssa.Const:
			if text, ok := inspect.StringConst(x); ok && !strings.Contains(text, " ") {
				names = append(names, text)
			}
		case *ssa.Global, *ssa.Parameter, *ssa.FreeVar:
			names = append(names, x.Name())
		}
	}
	return names
}

// isLimited reports whether instr runs only for one value of a setting or for one role, as in this code:
//
//	if cfg.Env == "development" { reply["otp"] = otp }
func isLimited(instr ssa.Instruction) bool {
	found := false
	engine.Conditions(instr, func(branch *ssa.If, _ bool) { found = found || usesName(branch.Cond, &namesMode, 0) })
	return found
}

// usesName reports whether the code calculates v from a value whose name matches names.
func usesName(v ssa.Value, names *inspect.NameWords, depth int) bool {
	if names.Matches(inspect.VariableName(v)) {
		return true
	}
	instr, ok := engine.Origin(v).(ssa.Instruction)
	if !ok || depth > inspect.MaxTextSteps {
		return false
	}
	return slices.ContainsFunc(namesIn(instr), names.Matches) ||
		slices.ContainsFunc(instr.Operands(nil), func(operand *ssa.Value) bool { return *operand != nil && usesName(*operand, names, depth+1) })
}

// newCode returns the call that makes the code in v, or nil if v possibly comes from a request or from a database.
func newCode(v ssa.Value, depth int) *ssa.Call {
	if v == nil || depth > inspect.MaxTextSteps {
		return nil
	}
	first := func(values ...ssa.Value) *ssa.Call {
		for _, value := range values {
			if made := newCode(value, depth+1); made != nil {
				return made
			}
		}
		return nil
	}
	switch x := inspect.MadeFrom(v).(type) {
	case *ssa.Extract:
		return first(x.Tuple)
	case *ssa.Convert:
		return first(x.X)
	case *ssa.BinOp:
		return first(x.X, x.Y)
	case *ssa.Phi:
		return first(x.Edges...)
	case *ssa.Slice:
		return filledBy(x)
	case *ssa.MakeSlice:
		return filledBy(x)
	case *ssa.UnOp:
		if x.Op != token.MUL {
			return nil
		}
		if field, ok := x.X.(*ssa.FieldAddr); ok {
			return first(inspect.StoredIn(field)...)
		}
	case *ssa.Call:
		callee := inspect.CalleeOf(&x.Call)
		switch {
		case callee == nil || callee.Pkg() == nil || changesCode.Matches(callee.Name()):
			return nil
		case slices.ContainsFunc(x.Call.Args, func(arg ssa.Value) bool { return inspect.IsError(arg.Type()) }): // the code of a failure
			return nil
		case slices.Contains(randomPackages, callee.Pkg().Path()):
			return x
		case formatsCode.HasFunc(callee):
			return first(inspect.ArgsOf(&x.Call)...)
		case makesCode.Matches(callee.Name()):
			return x
		}
	}
	return nil
}

// filledBy returns the call that writes random bytes to v, or nil.
func filledBy(v ssa.Value) *ssa.Call {
	for _, ref := range *v.Referrers() {
		if call, ok := ref.(*ssa.Call); ok && inspect.CalleeName(call) == "crypto/rand.Read" {
			return call
		}
	}
	return nil
}
