package leaks

import (
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// usesIV matches the functions that encrypt with an initialization vector or a nonce. Their argument with the index 1 is
// this value. NewCTR and NewOFB also decrypt, but the code that encrypts then uses the same value.
var usesIV = newFuncSet(map[string]string{
	"crypto/cipher":        "NewCBCEncrypter NewCFBEncrypter NewCTR NewOFB",
	"(crypto/cipher.AEAD)": "Seal",
})

// checkConstantIVs reports an encryption that uses the same initialization vector for each message:
//
//	cipher.NewCBCEncrypter(block, []byte("1234567890123456"))
//
// The rule does not report a vector of zeros, which is correct for a key that encrypts only one message. It is silent in
// code for tests.
func (c *checker) checkConstantIVs() {
	c.eachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		if !usesIV.has(name) || len(call.Call.Args) < 2 {
			return
		}
		iv := call.Call.Args[1]
		if part, ok := engine.Origin(iv).(*ssa.Slice); ok {
			iv = part.X // []byte(text)[:aes.BlockSize]
		}
		constant, text := c.constantBytes(iv)
		if constant == nil || strings.Trim(text, "\x00") == "" || c.isForTests(fn, call.Pos()) {
			return
		}
		evidence := []report.Evidence{{Pos: call.Pos(), Label: "the code encrypts with this value here", Kind: report.StepConflict}}
		if constant.Pos().IsValid() {
			evidence = append([]report.Evidence{{Pos: constant.Pos(), Label: "the value is a constant"}}, evidence...)
		}
		c.emit(fn, report.RuleConstantIV, call.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
			"an encryption uses the same initialization vector for each message",
			"the initialization vector or the nonce is a constant, so an attacker can compare the encrypted messages, or can read them for some modes; make a new value with crypto/rand for each message, and store it with the message",
			evidence)
	})
}
