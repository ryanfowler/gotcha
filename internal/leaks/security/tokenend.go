package security

import (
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
	makesToken = inspect.NewFuncSet(map[string]string{
		"github.com/golang-jwt/jwt/v* github.com/dgrijalva/jwt-go/v* github.com/form3tech-oss/jwt-go/v*": "NewWithClaims"})
	signsToken = inspect.NewFuncSet(map[string]string{
		"(*github.com/golang-jwt/jwt/v*.Token) (*github.com/dgrijalva/jwt-go/v*.Token) (*github.com/form3tech-oss/jwt-go/v*.Token)": "SignedString"})

	// personClaims has the parts of the keys of the claims that identify a person.
	personClaims = inspect.Words("user email uid role passw phone")
	// serverClaims has the parts of the keys of the claims with which a server can refuse a token before its end.
	serverClaims = inspect.Words("exp session sid jti version revo valid")
	// otherTokens has the parts of the names of functions whose tokens are not for the login of a person. Such a token
	// possibly has no end on purpose.
	otherTokens = inspect.Words("api invit verif confirm refresh subscri service device agent bot permanent static forever longlived webhook share mock example demo")
	// programIDs has the names, without "_" and in small letters, of parameters that identify a program to a different service.
	programIDs = inspect.Words("secretid keyid accesskey accesskeyid appid appkey clientid")
)

// CheckTokensWithoutEnd reports the tokens for the login of a person that have no end. The rule is silent if the code
// possibly adds the end later, or if it reads when the token was made: it can then refuse an old token.
func CheckTokensWithoutEnd(c *inspect.Checker) {
	type endless struct {
		fn         *ssa.Function
		made, sign *ssa.Call
	}
	var found []endless
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		if !makesToken.Has(name) || len(call.Call.Args) < 2 || containsAny(strings.ToLower(engine.Frame(fn).Name()), otherTokens) ||
			identifiesProgram(engine.Frame(fn)) || !isForPersonWithoutEnd(call) || isForTests(c, fn, call.Pos()) {
			return
		}
		if sign := onlySigned(call); sign != nil {
			found = append(found, endless{fn, call, sign})
		}
	})
	if len(found) == 0 || slices.ContainsFunc(c.Prog.Funcs, readsStart) {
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
			if slices.ContainsFunc(*x.Referrers(), func(use ssa.Instruction) bool { return use != made && inspect.VariadicCall(use) == nil }) {
				return false
			}
		case *ssa.MapUpdate:
			key, ok := inspect.StringConst(x.Key)
			key = strings.ToLower(key)
			if !ok || x.Map != claims || containsAny(key, serverClaims) {
				return false
			}
			isPerson = isPerson || containsAny(key, personClaims)
		default:
			return false
		}
	}
	return isPerson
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
			if !signsToken.Has(inspect.CalleeName(x)) {
				return nil
			}
			sign = x
		default:
			return nil
		}
	}
	return sign
}

// readsStart reports whether fn reads when a token was made.
func readsStart(fn *ssa.Function) bool {
	return inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
		read, ok := instr.(*ssa.Lookup)
		if !ok {
			return false
		}
		key, _ := inspect.StringConst(read.Index)
		return key == "iat" || key == "exp"
	})
}
