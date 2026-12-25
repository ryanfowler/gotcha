package security

import (
	"go/types"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// usesIV matches the functions that encrypt with an initialization vector or a nonce. Their argument with the index 1 is
// this value. NewCTR and NewOFB also decrypt, but the code that encrypts then uses the same value.
var usesIV = engine.NewFuncSet(map[string]string{
	"crypto/cipher":        "NewCBCEncrypter NewCFBEncrypter NewCTR NewOFB",
	"(crypto/cipher.AEAD)": "Seal",
})

// CheckConstantIVs reports an encryption that uses the same initialization vector for each message:
//
//	cipher.NewCBCEncrypter(block, []byte("1234567890123456"))
//
// The rule does not report a vector of zeros, which is correct for a key that encrypts only one message. It is silent in
// code for tests.
func CheckConstantIVs(c *inspect.Checker) {
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		if !usesIV.Has(name) || len(call.Call.Args) < 2 {
			return
		}
		iv := call.Call.Args[1]
		if part, ok := engine.Origin(iv).(*ssa.Slice); ok {
			if _, isSlice := part.X.Type().Underlying().(*types.Slice); isSlice {
				if changesElements(part) {
					return
				}
				iv = part.X // []byte(text)[:aes.BlockSize]
			}
		}
		constant, text := constantBytes(c, iv)
		if constant == nil || strings.Trim(text, "\x00") == "" || isForTests(c, fn, call.Pos()) {
			return
		}
		evidence := []report.Evidence{{Pos: call.Pos(), Label: "the code encrypts with this value here", Kind: report.StepConflict}}
		if constant.Pos().IsValid() {
			evidence = append([]report.Evidence{{Pos: constant.Pos(), Label: "the value is a constant"}}, evidence...)
		}
		c.Emit(fn, report.RuleConstantIV, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"an encryption uses the same initialization vector for each message",
			"the initialization vector or the nonce is a constant, so an attacker can compare the encrypted messages, or can read them for some modes; make a new value with crypto/rand for each message, and store it with the message",
			evidence)
	})
}
