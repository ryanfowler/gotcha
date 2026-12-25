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
//
// Older code makes the token first, and then sets the claims:
//
//	token := jwt.New(jwt.SigningMethodHS256)
//	claims := token.Claims.(jwt.MapClaims)
//	claims["user_id"] = user.ID

var (
	// printsValues matches the functions that only print their arguments.
	printsValues = engine.NewFuncSet(map[string]string{"log fmt log/slog (*log.Logger) (*log/slog.Logger)": "*"})
	// requiresEnd matches the functions with which a server can refuse a token without an end.
	requiresEnd = engine.NewFuncSet(map[string]string{
		"github.com/golang-jwt/jwt/v5": "WithExpirationRequired",
		"(github.com/golang-jwt/jwt/v*.MapClaims) (*github.com/golang-jwt/jwt/v*.RegisteredClaims) (*github.com/golang-jwt/jwt/v*.StandardClaims) " +
			"(github.com/dgrijalva/jwt-go/v*.MapClaims) (*github.com/dgrijalva/jwt-go/v*.StandardClaims) " +
			"(github.com/form3tech-oss/jwt-go/v*.MapClaims) (*github.com/form3tech-oss/jwt-go/v*.StandardClaims)": "VerifyExpiresAt",
	})
	standardClaims = engine.NewFuncSet(map[string]string{
		"github.com/golang-jwt/jwt/v* github.com/dgrijalva/jwt-go/v* github.com/form3tech-oss/jwt-go/v*": "RegisteredClaims StandardClaims"})
	// readsTokenTime matches the methods of jwt/v5 that read when a token was made or when it ends.
	readsTokenTime = engine.NewFuncSet(map[string]string{
		"(github.com/golang-jwt/jwt/v*.Claims) (github.com/golang-jwt/jwt/v*.MapClaims) " +
			"(github.com/golang-jwt/jwt/v*.RegisteredClaims) (*github.com/golang-jwt/jwt/v*.RegisteredClaims)": "GetIssuedAt GetExpirationTime",
	})
	// otherTokens has the parts of the names of functions whose tokens are not for the login of a person. Such a token
	// possibly has no end on purpose.
	otherTokens = inspect.Words("apikey apitoken emailtoken invit verif confirm refresh subscri service device agent bottoken permanent static forever longlived webhook sharetoken mock example demo")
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
		if !inspect.MakesToken.Has(name) || isForOtherTokens(engine.Frame(fn)) ||
			identifiesProgram(engine.Frame(fn)) || !onlyIdentifyPerson(keysWithoutEnd(call)) || isForTests(c, fn, call.Pos()) {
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
			"the claims of this token have no \"exp\", so a person who steals the token can use it forever; set \"exp\", or the field ExpiresAt, to a time such as one hour from now",
			[]report.Evidence{
				{Pos: f.made.Pos(), Label: "the code makes a token without an end here"},
				{Pos: f.sign.Pos(), Label: "the code signs the token here", Kind: report.StepConflict},
			})
	}
}

// isForOtherTokens reports whether the name of fn, or of its receiver, shows that its tokens are not for the login of a
// person. The function main makes a token for the operator, and a client makes a token for a different service.
func isForOtherTokens(fn *ssa.Function) bool {
	if recv := fn.Signature.Recv(); recv != nil {
		path := inspect.TypeName(recv.Type())
		name := strings.ToLower(path[strings.LastIndex(path, ".")+1:])
		if strings.Contains(name, "apikey") || strings.HasSuffix(name, "client") {
			return true
		}
	}
	return fn.Name() == "main" || containsAny(strings.ToLower(fn.Name()), otherTokens)
}

// identifiesProgram reports whether fn makes tokens with which a program uses a different service, as in
// Sign(user, secretID, secretKey). Such a program often makes a new token for each request, and the service examines "iat".
func identifiesProgram(fn *ssa.Function) bool {
	return slices.ContainsFunc(fn.Params, func(param *ssa.Parameter) bool {
		return slices.Contains(programIDs, strings.ReplaceAll(strings.ToLower(param.Name()), "_", ""))
	})
}

// keysWithoutEnd returns the names of the claims in the token that made makes, without "_" and in small letters. The result
// is nil if the token has an end, or if the code does not show each claim.
func keysWithoutEnd(made *ssa.Call) []string {
	args := made.Call.Args
	if made.Call.Signature().Variadic() && !inspect.IsConst(args[len(args)-1]) {
		return nil // an option can change the claims
	}
	if made.Call.StaticCallee().Name() == "NewWithClaims" {
		return keysOfClaims(args[1], made)
	}
	var keys []string
	for _, addr := range *made.Referrers() {
		addr, ok := addr.(*ssa.FieldAddr)
		if !ok || !isClaimsField(addr) {
			continue
		}
		for _, use := range *addr.Referrers() {
			var more []string
			switch x := use.(type) {
			case *ssa.DebugRef:
				continue
			case *ssa.Store:
				more = keysOfClaims(x.Val, x)
			case *ssa.UnOp:
				more = keysOfLoaded(x)
			}
			if more == nil {
				return nil
			}
			keys = append(keys, more...)
		}
	}
	return keys
}

// isClaimsField reports whether addr is the address of the claims of a token.
func isClaimsField(addr *ssa.FieldAddr) bool {
	field, ok := engine.FieldVar(addr)
	return !ok || field.Name() == "Claims"
}

// keysOfLoaded is keysWithoutEnd for the maps that the code gets from the claims of a new token, as in
// token.Claims.(jwt.MapClaims).
func keysOfLoaded(claims *ssa.UnOp) []string {
	var keys []string
	for _, use := range *claims.Referrers() {
		if _, ok := use.(*ssa.DebugRef); ok {
			continue
		}
		assert, ok := use.(*ssa.TypeAssert)
		if !ok {
			return nil
		}
		values := []ssa.Value{assert}
		if assert.CommaOk {
			values = nil
			for _, part := range *assert.Referrers() {
				if part, ok := part.(*ssa.Extract); ok && part.Index == 0 {
					values = append(values, part)
				}
			}
		}
		for _, value := range values {
			more := keysOfMap(value, nil)
			if more == nil {
				return nil
			}
			keys = append(keys, more...)
		}
	}
	return keys
}

// keysOfClaims is keysWithoutEnd for the map or the struct claims, which the instruction user puts into a token.
func keysOfClaims(claims ssa.Value, user ssa.Instruction) []string {
	boxed, ok := claims.(*ssa.MakeInterface)
	if !ok {
		return nil
	}
	if record := recordOf(boxed.X); record != nil {
		return keysOfRecord(record, user)
	}
	if made, ok := engine.Origin(boxed.X).(*ssa.MakeMap); ok {
		return keysOfMap(made, user)
	}
	return nil
}

// keysOfMap is keysWithoutEnd for the map claims, which only the instruction user puts into a token.
func keysOfMap(claims ssa.Value, user ssa.Instruction) []string {
	if !tokenClaims.Has(inspect.TypeName(claims.Type()) + ".exp") {
		return nil
	}
	var keys []string
	for _, use := range *claims.Referrers() {
		switch x := use.(type) {
		case *ssa.DebugRef:
		case *ssa.MakeInterface:
			if isGivenToOther(x, user) {
				return nil
			}
		case *ssa.MapUpdate:
			key, ok := inspect.StringConst(x.Key)
			key = strings.ReplaceAll(strings.ToLower(key), "_", "")
			if !ok || x.Map != claims || canRefuseBy(key) {
				return nil
			}
			keys = append(keys, key)
		default:
			return nil
		}
	}
	return keys
}

// recordOf returns the local variable whose value or address v is, if it is a struct with the standard claims.
func recordOf(v ssa.Value) *ssa.Alloc {
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		if variable, ok := load.X.(*ssa.Alloc); ok && hasStandardClaims(load.Type()) {
			return variable
		}
	}
	variable, ok := engine.Origin(v).(*ssa.Alloc)
	if !ok || !hasStandardClaims(variable.Type().Underlying().(*types.Pointer).Elem()) {
		return nil
	}
	return variable
}

// isStandardClaims reports whether t, or the type to which it points, is the struct with the claims that all tokens can have.
func isStandardClaims(t types.Type) bool {
	return standardClaims.Has(inspect.TypeName(t))
}

// hasStandardClaims reports whether t is the struct with the standard claims, or embeds it. A type with a different
// method for the check of the claims does not count.
func hasStandardClaims(t types.Type) bool {
	if isStandardClaims(t) {
		return true
	}
	record, ok := t.Underlying().(*types.Struct)
	if !ok {
		return false
	}
	for _, name := range []string{"Valid", "Validate", "GetExpirationTime"} {
		object, _, _ := types.LookupFieldOrMethod(t, true, nil, name)
		if method, ok := object.(*types.Func); ok && !isStandardClaims(method.Signature().Recv().Type()) {
			return false
		}
	}
	for i := range record.NumFields() {
		if field := record.Field(i); field.Embedded() && isStandardClaims(field.Type()) {
			return true
		}
	}
	return false
}

// keysOfRecord is keysWithoutEnd for the struct in the variable record, which only the instruction user puts into a token.
func keysOfRecord(record *ssa.Alloc, user ssa.Instruction) []string {
	var keys []string
	examined := map[*ssa.Alloc]bool{}
	// hasNoEnd examines the uses of the address of a struct. from is the instruction that led to this address.
	var hasNoEnd func(addr ssa.Value, from ssa.Instruction) bool
	hasNoEnd = func(addr ssa.Value, from ssa.Instruction) bool {
		for _, use := range *addr.Referrers() {
			switch x := use.(type) {
			case *ssa.DebugRef:
			case *ssa.UnOp:
				if _, isPointer := x.Type().Underlying().(*types.Pointer); isPointer || sharesClaims(x, from, user) {
					return false // the code can change the embedded claims
				}
			case *ssa.MakeInterface:
				if isGivenToOther(x, user) {
					return false
				}
			case *ssa.Store:
				if x == from {
					continue
				}
				if x.Addr != addr {
					return false
				}
				if k, ok := x.Val.(*ssa.Const); ok && k.Value == nil {
					continue
				}
				variable := recordOf(x.Val)
				if variable == nil || examined[variable] {
					return false // the code gives the claims of one variable to more than one
				}
				examined[variable] = true
				if !hasNoEnd(variable, x) {
					return false
				}
			case *ssa.FieldAddr:
				field, ok := engine.FieldVar(x)
				if !ok {
					return false
				}
				if isStandardClaims(field.Type()) {
					if !hasNoEnd(x, x) {
						return false
					}
					continue
				}
				name := strings.ReplaceAll(strings.ToLower(field.Name()), "_", "")
				if canRefuseBy(name) || name == "id" && isStandardClaims(addr.Type()) { // the identifier of a token, "jti"
					return false
				}
				for _, use := range *x.Referrers() {
					switch store := use.(type) {
					case *ssa.DebugRef, *ssa.UnOp:
					case *ssa.Store:
						if store.Addr != x {
							return false
						}
						keys = append(keys, name)
					default:
						return false
					}
				}
			default:
				return false
			}
		}
		return true
	}
	examined[record] = true
	if !hasNoEnd(record, nil) {
		return nil
	}
	return keys
}

// sharesClaims reports whether the copy of a struct has a pointer to the standard claims, and the copy has a use that can
// change them. The instructions from and user do not change them.
func sharesClaims(copied *ssa.UnOp, from, user ssa.Instruction) bool {
	record, ok := copied.Type().Underlying().(*types.Struct)
	if !ok {
		return false
	}
	hasPointer := false
	for i := range record.NumFields() {
		_, isPointer := record.Field(i).Type().Underlying().(*types.Pointer)
		hasPointer = hasPointer || isPointer && isStandardClaims(record.Field(i).Type())
	}
	return hasPointer && slices.ContainsFunc(*copied.Referrers(), func(use ssa.Instruction) bool {
		switch x := use.(type) {
		case *ssa.DebugRef:
			return false
		case *ssa.MakeInterface:
			return isGivenToOther(x, user)
		}
		return use != from
	})
}

// isGivenToOther reports whether claims has a use that is not the instruction user, and that does not only print the claims.
func isGivenToOther(claims *ssa.MakeInterface, user ssa.Instruction) bool {
	return slices.ContainsFunc(*claims.Referrers(), func(use ssa.Instruction) bool { return use != user && !isPrinted(use) })
}

// canRefuseBy reports whether a server can refuse a token before its end because of the claim key. The key has only small
// letters and no "_".
func canRefuseBy(key string) bool {
	return slices.Contains(inspect.Words("exp sid jti version ver validuntil"), key) || containsAny(key, inspect.Words("expir session revo tokenversion"))
}

// onlyIdentifyPerson reports whether one of the claims keys identifies a person, and none identifies the token. An "id" next
// to a "user_id" is probably the identifier of the token, with which the server can refuse it. A token with an address to
// which the browser returns keeps the state of a login that is not complete.
func onlyIdentifyPerson(keys []string) bool {
	if slices.ContainsFunc(keys, func(key string) bool { return key == "uri" || key == "nonce" || strings.Contains(key, "redirect") }) {
		return false
	}
	hasUserID := slices.Contains(keys, "userid") || slices.Contains(keys, "uid")
	return slices.ContainsFunc(keys, identifiesPerson) && !(hasUserID && slices.Contains(keys, "id"))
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
			if isClaimsField(x) && made.Call.StaticCallee().Name() == "NewWithClaims" {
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
		case *ssa.UnOp:
			addr, ok := x.X.(*ssa.FieldAddr)
			if !ok || !isStandardClaims(addr.X.Type()) {
				return false
			}
			field, ok := engine.FieldVar(addr)
			return ok && (field.Name() == "IssuedAt" || field.Name() == "ExpiresAt")
		case *ssa.Call:
			return readsTokenTime.HasFunc(inspect.CalleeOf(&x.Call))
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
