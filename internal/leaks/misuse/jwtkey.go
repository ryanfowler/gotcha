package misuse

import (
	"fmt"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// signingKeys has the type of the key for each family of methods.
var signingKeys = map[string]string{
	"HMAC":   "[]byte",
	"RSA":    "*crypto/rsa.PrivateKey",
	"RSAPSS": "*crypto/rsa.PrivateKey",
	"ECDSA":  "*crypto/ecdsa.PrivateKey",
	// Ed25519 accepts each crypto.Signer, so this type is only for the message.
	"Ed25519": "crypto/ed25519.PrivateKey",
}

// CheckTokenKeys reports the keys that the package jwt always refuses.
//
// Each signing method of the package jwt signs with a key of only one type. The compiler cannot examine it, because the
// parameter has the type any:
//
//	jwt.NewWithClaims(jwt.SigningMethodES256, claims).SignedString([]byte(secret)) // always fails
func CheckTokenKeys(c *inspect.Checker) {
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		switch {
		case inspect.SignsToken.Has(name):
			checkSigningKey(c, fn, call)
		case inspect.ParsesToken.Has(name):
			checkKeyFunction(c, call)
		}
	})
}

func checkSigningKey(c *inspect.Checker, fn *ssa.Function, call *ssa.Call) {
	key, ok := call.Call.Args[1].(*ssa.MakeInterface)
	made, isCall := engine.Origin(call.Call.Args[0]).(*ssa.Call)
	if !ok || !isCall || !inspect.MakesToken.HasFunc(inspect.CalleeOf(&made.Call)) {
		return
	}
	method, ok := made.Call.Args[0].(*ssa.MakeInterface)
	if !ok {
		return
	}
	_, family, _ := strings.Cut(inspect.TypeName(method.X.Type()), ".SigningMethod")
	needs, known := signingKeys[family]
	if !known {
		return
	}
	if _, ok := types.Unalias(key.X.Type()).(*types.TypeParam); ok || changesMethod(made) || family == "Ed25519" && inspect.HasMethod(key.X.Type(), "Sign") {
		return
	}
	has := types.TypeString(types.Unalias(key.X.Type()), nil)
	if types.Identical(key.X.Type(), types.NewSlice(types.Typ[types.Byte])) {
		has = "[]byte" // []uint8 is a different name for the same type
	}
	if needs == has {
		return
	}
	c.Emit(fn, report.RuleTokenKey, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg), tokenKeyTitle,
		fmt.Sprintf("SignedString always fails here, because the signing method needs a key of the type %s, and this key has the type %s; use a key of the correct type, or a different signing method", needs, has),
		[]report.Evidence{
			{Pos: made.Pos(), Label: "the code selects the signing method here"},
			{Pos: call.Pos(), Label: "the code gives a key of the type " + has + " here", Kind: report.StepConflict},
		})
}

// changesMethod reports whether the code gives the field Method of token a new value.
func changesMethod(token *ssa.Call) bool {
	return slices.ContainsFunc(*token.Referrers(), func(ref ssa.Instruction) bool {
		addr, ok := ref.(*ssa.FieldAddr)
		if !ok {
			return false
		}
		field, ok := engine.FieldVar(addr)
		return ok && field.Name() == "Method" && slices.ContainsFunc(*addr.Referrers(), func(use ssa.Instruction) bool {
			store, ok := use.(*ssa.Store)
			return ok && store.Addr == addr
		})
	})
}

const tokenKeyTitle = "the signing method of a token refuses this type of key"

// checkKeyFunction examines the function that gives the key to call, which parses a token. No method accepts a string.
func checkKeyFunction(c *inspect.Checker, call *ssa.Call) {
	gives := inspect.TokenKeyFunction(call)
	if gives == nil || gives.Signature.Results().Len() != 2 {
		return
	}
	for _, b := range gives.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || inspect.UnreachableBlock(b) || !engine.IsNilConst(engine.ReturnedValue(ret, 1)) {
			continue
		}
		key, ok := engine.ReturnedValue(ret, 0).(*ssa.MakeInterface)
		if !ok || types.Unalias(key.X.Type()) != types.Typ[types.String] {
			continue
		}
		c.Emit(gives, report.RuleTokenKey, ret.Pos(), engine.Frame(gives).RelString(c.Pass.Pkg), tokenKeyTitle,
			"the parser always refuses the token, because this function gives a string as the key, and no signing method accepts a string; convert it to []byte",
			[]report.Evidence{
				{Pos: call.Pos(), Label: "the code parses the token here"},
				{Pos: ret.Pos(), Label: "the function gives a string here", Kind: report.StepConflict},
			})
	}
}
