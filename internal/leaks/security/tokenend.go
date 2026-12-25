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

// A token for a person without an end is valid until the server gets a new key:
//
//	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"user_id": user.ID}) // no "exp"
//	return token.SignedString(key)

var (
	// printsValues matches the functions that only print their arguments.
	printsValues = inspect.NewFuncSet(map[string]string{"log fmt log/slog (*log.Logger) (*log/slog.Logger)": "*"})
	// requiresEnd matches the functions with which a server can refuse a token without an end.
	requiresEnd = inspect.NewFuncSet(map[string]string{
		"github.com/golang-jwt/jwt/v5": "WithExpirationRequired",
		"(github.com/golang-jwt/jwt/v*.MapClaims) (github.com/dgrijalva/jwt-go/v*.MapClaims) (github.com/form3tech-oss/jwt-go/v*.MapClaims)": "VerifyExpiresAt",
	})
	// otherTokens has the parts of the names of functions whose tokens are not for the login of a person. Such a token
	// possibly has no end on purpose.
	otherTokens = inspect.Words("apikey apitoken invit verif confirm refresh subscri service device agent bottoken permanent static forever longlived webhook sharetoken mock example demo")
	// programIDs has the names, without "_" and in small letters, of parameters that identify a program to a different service.
	programIDs = inspect.Words("secretid keyid accesskey accesskeyid appid appkey clientid")
)

// CheckTokensWithoutEnd reports the tokens for the login of a person that have no end. The rule is silent if the code
// possibly adds the end later, or if the package can refuse an old token, for example because it reads when the token was
// made.
func CheckTokensWithoutEnd(c *inspect.Checker) {
	type endless struct {
		fn         *ssa.Function
		made, sign *ssa.Call
	}
	var found []endless
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		if !inspect.MakesToken.Has(name) || len(call.Call.Args) < 2 || isForOtherTokens(engine.Frame(fn)) ||
			identifiesProgram(engine.Frame(fn)) || !isForPersonWithoutEnd(call) || isForTests(c, fn, call.Pos()) {
			return
		}
		if sign := onlySigned(call); sign != nil {
			found = append(found, endless{fn, call, sign})
		}
	})
	if len(found) == 0 || slices.ContainsFunc(c.Prog.Funcs, limitsTokens) || needsEnd(c) {
		return
	}
	for _, f := range found {
		c.Emit(f.fn, report.RuleTokenWithoutEnd, f.made.Pos(), engine.Frame(f.fn).RelString(c.Pass.Pkg),
			"the token of a person has no end",
			"the claims of this token have no \"exp\", so a person who steals the token can use it forever; set \"exp\" to a time such as time.Now().Add(time.Hour).Unix()",
			[]report.Evidence{
				{Pos: f.made.Pos(), Label: "the code makes a token without an end here"},
				{Pos: f.sign.Pos(), Label: "the code signs the token here", Kind: report.StepConflict},
			})
	}
}

// isForOtherTokens reports whether the name of fn, or of its receiver, shows that its tokens are not for the login of a person.
func isForOtherTokens(fn *ssa.Function) bool {
	if recv := fn.Signature.Recv(); recv != nil && strings.Contains(strings.ToLower(inspect.TypeName(recv.Type())), "apikey") {
		return true
	}
	return containsAny(strings.ToLower(fn.Name()), otherTokens)
}

// identifiesProgram reports whether fn makes tokens with which a program uses a different service, as in
// Sign(user, secretID, secretKey). Such a program often makes a new token for each request, and the service examines "iat".
func identifiesProgram(fn *ssa.Function) bool {
	return slices.ContainsFunc(fn.Params, func(param *ssa.Parameter) bool {
		return slices.Contains(programIDs, strings.ReplaceAll(strings.ToLower(param.Name()), "_", ""))
	})
}

// isForPersonWithoutEnd reports whether made gets a map of claims that identifies a person and has no end. The code must
// name each key of the map.
func isForPersonWithoutEnd(made *ssa.Call) bool {
	boxed, ok := made.Call.Args[1].(*ssa.MakeInterface)
	if !ok {
		return false
	}
	claims, ok := engine.Origin(boxed.X).(*ssa.MakeMap)
	if !ok || !tokenClaims.Has(inspect.TypeName(claims.Type())+".exp") {
		return false
	}
	isPerson := false
	for _, use := range *claims.Referrers() {
		switch x := use.(type) {
		case *ssa.DebugRef:
		case *ssa.MakeInterface:
			if slices.ContainsFunc(*x.Referrers(), func(use ssa.Instruction) bool { return use != made && !isPrinted(use) }) {
				return false
			}
		case *ssa.MapUpdate:
			key, ok := inspect.StringConst(x.Key)
			key = strings.ReplaceAll(strings.ToLower(key), "_", "")
			if !ok || x.Map != claims || canRefuseBy(key) {
				return false
			}
			isPerson = isPerson || identifiesPerson(key)
		default:
			return false
		}
	}
	return isPerson
}

// canRefuseBy reports whether a server can refuse a token before its end because of the claim key. The key has only small
// letters and no "_".
func canRefuseBy(key string) bool {
	return slices.Contains(inspect.Words("exp sid jti version ver validuntil"), key) || containsAny(key, inspect.Words("expir session revo tokenversion"))
}

// identifiesPerson reports whether the claim key is a property of a person. The key is as for canRefuseBy.
func identifiesPerson(key string) bool {
	return slices.Contains(inspect.Words("uid role roles isadmin"), key) ||
		containsAny(key, inspect.Words("user email phone passw")) && !strings.Contains(key, "agent")
}

// isPrinted reports whether instr gives a value only to a function that prints it.
func isPrinted(instr ssa.Instruction) bool {
	call := inspect.VariadicCall(instr)
	return call != nil && printsValues.HasFunc(inspect.CalleeOf(&call.Call))
}

// onlySigned returns the call that signs the token made, or nil if other code can change the token.
func onlySigned(made *ssa.Call) *ssa.Call {
	var sign *ssa.Call
	for _, use := range *made.Referrers() {
		switch x := use.(type) {
		case *ssa.DebugRef:
		case *ssa.FieldAddr:
			if field, ok := engine.FieldVar(x); !ok || field.Name() == "Claims" {
				return nil
			}
		case *ssa.Call:
			if !inspect.SignsToken.Has(inspect.CalleeName(x)) {
				return nil
			}
			sign = x
		default:
			return nil
		}
	}
	return sign
}

// limitsTokens reports whether fn reads when a token was made or when it ends, or compares a token with the token that
// the server keeps, as in user.Token != text.
func limitsTokens(fn *ssa.Function) bool {
	return inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.Lookup:
			claims, ok := x.X.Type().Underlying().(*types.Map)
			key, _ := inspect.StringConst(x.Index)
			return ok && types.IsInterface(claims.Elem()) && (key == "iat" || key == "exp")
		case *ssa.BinOp:
			return (x.Op == token.EQL || x.Op == token.NEQ) && !inspect.IsConst(x.X) && !inspect.IsConst(x.Y) && (isKeptToken(x.X) || isKeptToken(x.Y))
		}
		return false
	})
}

// isKeptToken reports whether v is the text in a field such as Token.
func isKeptToken(v ssa.Value) bool {
	load, ok := v.(*ssa.UnOp)
	if !ok || !inspect.IsString(v.Type()) {
		return false
	}
	addr, ok := load.X.(*ssa.FieldAddr)
	if !ok {
		return false
	}
	field, ok := engine.FieldVar(addr)
	return ok && strings.Contains(strings.ToLower(field.Name()), "token")
}

// needsEnd reports whether the package, also in the value of a package variable, requires that a token has an end.
func needsEnd(c *inspect.Checker) bool {
	for _, object := range c.Pass.TypesInfo.Uses {
		if fn, ok := object.(*types.Func); ok && requiresEnd.HasFunc(fn) {
			return true
		}
	}
	return false
}
