package security

import (
	"fmt"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// The packages for JSON web tokens need the end of a token as a number of seconds since 1970:
//
//	jwt.MapClaims{"exp": time.Now().Add(time.Hour).UnixMilli()}            // valid for more than 50000 years
//	jwt.StandardClaims{ExpiresAt: time.Now().Add(time.Hour).UnixNano()}
//	jwt.MapClaims{"exp": time.Now().Add(time.Hour)}                        // not a number

// tokenClaims has the types with the claims of a token. The name is the key, or the field, of the end of the token.
var tokenClaims = inspect.NewFuncSet(map[string]string{
	"github.com/golang-jwt/jwt/v*.MapClaims github.com/dgrijalva/jwt-go/v*.MapClaims github.com/form3tech-oss/jwt-go/v*.MapClaims":                "exp",
	"github.com/golang-jwt/jwt/v*.StandardClaims github.com/dgrijalva/jwt-go/v*.StandardClaims github.com/form3tech-oss/jwt-go/v*.StandardClaims": "ExpiresAt",
})

// isTokenEnd reports whether name is the key, or the field, of the end of the token in claims.
func isTokenEnd(claims ssa.Value, name string) bool {
	if name != "exp" && name != "ExpiresAt" {
		return false // the text of a type takes time
	}
	return tokenClaims.Has(inspect.TypeName(claims.Type()) + "." + name)
}

// CheckTokenTimes reports the tokens whose end is not a number of seconds. The rule is silent if the package also reads the
// end of a token, because it can then examine the end itself.
func CheckTokenTimes(c *inspect.Checker) {
	type wrongEnd struct {
		fn  *ssa.Function
		at  token.Pos
		why string
	}
	var found []wrongEnd
	for _, fn := range c.Prog.Funcs {
		if isForTests(c, fn, fn.Pos()) {
			continue
		}
		readsEnd := inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
			at, end, reads := tokenEnd(instr)
			if why := wrongTime(end); why != "" && !c.Skip(at) {
				found = append(found, wrongEnd{fn, at, why})
			}
			return reads
		})
		if readsEnd {
			return
		}
	}
	for _, f := range found {
		c.Emit(f.fn, report.RuleWrongTokenTime, f.at, engine.Frame(f.fn).RelString(c.Pass.Pkg),
			"the end of a token is not a number of seconds",
			"the end of a token must be a number of seconds since 1970, but "+f.why,
			[]report.Evidence{{Pos: f.at, Label: "the code sets the end of the token here", Kind: report.StepConflict}})
	}
}

// tokenEnd returns the value that instr stores as the end of a token, or nil. reads reports whether the instruction, or a
// use of the address that it calculates, reads the end.
func tokenEnd(instr ssa.Instruction) (at token.Pos, end ssa.Value, reads bool) {
	switch x := instr.(type) {
	case *ssa.MapUpdate:
		if key, _ := inspect.StringConst(x.Key); isTokenEnd(x.Map, key) && !hasAPIKey(x.Map) {
			end := x.Value
			if boxed, ok := end.(*ssa.MakeInterface); ok {
				end = boxed.X
			}
			return engine.PosOf(x), end, false
		}
	case *ssa.Lookup:
		key, _ := inspect.StringConst(x.Index)
		return x.Pos(), nil, isTokenEnd(x.X, key)
	case *ssa.Field:
		record, ok := x.X.Type().Underlying().(*types.Struct)
		return x.Pos(), nil, ok && isTokenEnd(x.X, record.Field(x.Field).Name())
	case *ssa.Store:
		if addr, ok := x.Addr.(*ssa.FieldAddr); ok {
			if field, ok := engine.FieldVar(addr); ok && isTokenEnd(addr.X, field.Name()) {
				return engine.PosOf(x), x.Val, false
			}
		}
	case *ssa.FieldAddr:
		field, ok := engine.FieldVar(x)
		return x.Pos(), nil, ok && isTokenEnd(x.X, field.Name()) && slices.ContainsFunc(*x.Referrers(), func(use ssa.Instruction) bool {
			store, ok := use.(*ssa.Store)
			return !ok || store.Addr != x
		})
	}
	return token.NoPos, nil, false
}

// hasAPIKey reports whether the claims contain the name of a key for the API of a different service. Such a service selects
// the unit itself. For example, the service of Zhipu AI needs milliseconds:
//
//	jwt.MapClaims{"api_key": id, "exp": now.Add(ttl).UnixMilli(), "timestamp": now.UnixMilli()}
func hasAPIKey(claims ssa.Value) bool {
	uses := claims.Referrers()
	return uses != nil && slices.ContainsFunc(*uses, func(use ssa.Instruction) bool { // the constant nil has no uses
		update, ok := use.(*ssa.MapUpdate)
		if !ok {
			return false
		}
		key, _ := inspect.StringConst(update.Key)
		return key == "api_key"
	})
}

// wrongTime tells why end is not a number of seconds since 1970. It returns "" if end can be correct.
func wrongTime(end ssa.Value) string {
	if _, isConst := end.(*ssa.Const); end == nil || isConst {
		return "" // a constant has no known unit
	}
	for _, name := range []string{"time.Time", "time.Duration"} {
		if engine.TypeIs(end.Type(), name) {
			return "the code gives a " + name + ", which is not such a number; use the method Unix of a time.Time"
		}
	}
	if unit, ok := inspect.UnitOfNumber(end); ok && unit > 0 {
		return fmt.Sprintf("the code gives a number of %s, so the token stays valid for thousands of years; use the method Unix of a time.Time", unit)
	}
	return ""
}
