package inspect

import (
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

const (
	tokenPackages = "github.com/golang-jwt/jwt/v* github.com/dgrijalva/jwt-go/v* github.com/form3tech-oss/jwt-go/v*"
	tokenTypes    = "(*github.com/golang-jwt/jwt/v*.Token) (*github.com/dgrijalva/jwt-go/v*.Token) (*github.com/form3tech-oss/jwt-go/v*.Token)"
	tokenParsers  = "(*github.com/golang-jwt/jwt/v*.Parser) (*github.com/dgrijalva/jwt-go/v*.Parser) (*github.com/form3tech-oss/jwt-go/v*.Parser)"
)

// The functions that make, sign, and read a JSON Web Token.
var (
	MakesToken  = engine.NewFuncSet(map[string]string{tokenPackages: "New NewWithClaims"})
	SignsToken  = engine.NewFuncSet(map[string]string{tokenTypes: "SignedString"})
	ParsesToken = engine.NewFuncSet(map[string]string{tokenPackages + " " + tokenParsers: "Parse ParseWithClaims"})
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
