package leaks

import (
	"go/token"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// hashesFast matches the functions of the standard library that calculate a hash in a short time.
	hashesFast = newFuncSet(map[string]string{
		"crypto/md5 crypto/sha1": "Sum",
		"crypto/sha256":          "Sum256 Sum224",
		"crypto/sha512":          "Sum512 Sum384 Sum512_256 Sum512_224",
	})
	// makesFastHash matches the functions that make a hash.Hash for such a hash.
	makesFastHash = newFuncSet(map[string]string{
		"crypto/md5 crypto/sha1": "New",
		"crypto/sha256":          "New New224",
		"crypto/sha512":          "New New384 New512_256 New512_224",
	})
	// namesFastHash matches the names of functions of a program that calculate such a hash. A name such as Sha512Crypt is that
	// of a slow hash.
	namesFastHash = nameWords{contains: words("md5 sha1 sha256 sha512")}
	namesSlowHash = nameWords{contains: words("crypt pbkdf hmac scrypt argon")}
)

// checkWeakPasswordHashes reports the passwords in a database that have a hash such as MD5:
//
//	user.Password = fmt.Sprintf("%x", md5.Sum([]byte(body.Password)))
//	if user.Password != sha256Hex(body.Password) {
func (c *checker) checkWeakPasswordHashes() {
	reported := make(map[*ssa.Function]bool) // a function can use one hash many times
	examine := func(fn *ssa.Function, pos token.Pos, value ssa.Value, uses string) {
		hash := fastHashIn(value, 0)
		if hash == nil || reported[fn] {
			return
		}
		reported[fn] = true
		name := calleeName(hash)
		if name == "(hash.Hash).Sum" {
			name = calleeName(engine.Origin(hash.Call.Value).(*ssa.Call)) // md5.New
		}
		name = name[strings.LastIndexByte(name, '/')+1:]
		c.emit(fn, report.RuleWeakPasswordHash, pos, engine.Frame(fn).RelString(c.pass.Pkg),
			"a fast hash does not protect the passwords in the database",
			uses+" a password with the result of "+name+", which is a fast hash, so an attacker with a copy of the database can try billions of passwords in a second; use bcrypt.GenerateFromPassword",
			[]report.Evidence{
				{Pos: hash.Pos(), Label: "the code calculates the hash here"},
				{Pos: pos, Label: "the database has the password with this hash", Kind: report.StepConflict},
			})
	}
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		anyInstr(fn, func(instr ssa.Instruction) bool {
			if store, ok := instr.(*ssa.Store); ok && isPasswordOfRow(store.Addr) {
				examine(fn, store.Pos(), store.Val, "the code stores")
			}
			return false
		})
	}
	c.eachPasswordComparison(examine)
}

// fastHashIn returns the call that calculates a fast hash, if v is this hash, possibly in a text form.
func fastHashIn(v ssa.Value, depth int) *ssa.Call {
	if depth == maxTextSteps {
		return nil
	}
	switch x := engine.Origin(v).(type) {
	case *ssa.Convert:
		return fastHashIn(x.X, depth+1)
	case *ssa.Slice:
		array, ok := x.X.(*ssa.Alloc)
		if !ok {
			return fastHashIn(x.X, depth+1)
		}
		for _, ref := range *array.Referrers() { // sum[:] for sum := md5.Sum(data)
			if store, ok := ref.(*ssa.Store); ok && store.Addr == ssa.Value(array) {
				return fastHashIn(store.Val, depth+1)
			}
		}
	case *ssa.Extract:
		if call, ok := x.Tuple.(*ssa.Call); ok && x.Index == 0 {
			return fastHashFrom(call, depth)
		}
	case *ssa.Call:
		return fastHashFrom(x, depth)
	}
	return nil
}

// fastHashFrom returns the call that calculates a fast hash, if the first result of call is always this hash, or an empty
// value with an error.
func fastHashFrom(call *ssa.Call, depth int) (hash *ssa.Call) {
	callee := calleeOf(&call.Call)
	if callee == nil {
		return nil
	}
	switch name := callee.FullName(); {
	case hashesFast.has(name):
		return call
	case name == "(hash.Hash).Sum":
		if made, ok := engine.Origin(call.Call.Value).(*ssa.Call); ok && makesFastHash.hasFunc(calleeOf(&made.Call)) {
			return call
		}
		return nil
	case encodesBytes.has(name):
		args := argsOf(&call.Call)
		if name == "fmt.Sprintf" && len(args) != 2 {
			return nil // the text has more parts, such as a slow hash
		}
		return fastHashIn(args[len(args)-1], depth+1)
	case namesSlowHash.matches(callee.Name()):
		return nil
	case namesFastHash.matches(callee.Name()):
		return call
	}
	function := call.Call.StaticCallee()
	if function == nil {
		return nil
	}
	found := false
	for _, block := range function.Blocks {
		if unreachableBlock(block) || len(block.Instrs) == 0 {
			continue
		}
		result, ok := block.Instrs[len(block.Instrs)-1].(*ssa.Return)
		if !ok || len(result.Results) == 0 {
			continue
		}
		val := engine.ReturnedValue(result, 0)
		if isConst(val) {
			continue
		}
		found = true
		if hash = fastHashIn(val, depth+1); hash == nil {
			return nil
		}
	}
	if !found {
		return nil
	}
	return hash
}
