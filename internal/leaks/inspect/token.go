package inspect

import "golang.org/x/tools/go/ssa"

// The functions that make, sign, and read a JSON Web Token.
var (
	MakesToken  = NewFuncSet(map[string]string{"github.com/dgrijalva/jwt-go/v* github.com/golang-jwt/jwt/v*": "New NewWithClaims"})
	SignsToken  = NewFuncSet(map[string]string{"(*github.com/dgrijalva/jwt-go/v*.Token) (*github.com/golang-jwt/jwt/v*.Token)": "SignedString"})
	ParsesToken = NewFuncSet(map[string]string{
		"github.com/dgrijalva/jwt-go/v* github.com/golang-jwt/jwt/v* (*github.com/dgrijalva/jwt-go/v*.Parser) " +
			"(*github.com/golang-jwt/jwt/v*.Parser)": "Parse ParseWithClaims",
	})
)

// TokenKeyFunction returns the function that gives the key to call, which parses a token, or nil if it is not known.
func TokenKeyFunction(call *ssa.Call) *ssa.Function {
	for _, arg := range call.Call.Args {
		if convert, ok := arg.(*ssa.ChangeType); ok {
			arg = convert.X
		}
		switch x := arg.(type) {
		case *ssa.Function:
			return x
		case *ssa.MakeClosure:
			gives, _ := x.Fn.(*ssa.Function)
			return gives
		}
	}
	return nil
}
