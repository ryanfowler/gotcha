package security

import (
	"go/token"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// hashesFast matches the functions of the standard library that calculate a hash in a short time.
	hashesFast = inspect.NewFuncSet(map[string]string{
		"crypto/md5 crypto/sha1": "Sum",
		"crypto/sha256":          "Sum256 Sum224",
		"crypto/sha512":          "Sum512 Sum384 Sum512_256 Sum512_224",
	})
	// makesFastHash matches the functions that make a hash.Hash for such a hash.
	makesFastHash = inspect.NewFuncSet(map[string]string{
		"crypto/md5 crypto/sha1": "New",
		"crypto/sha256":          "New New224",
		"crypto/sha512":          "New New384 New512_256 New512_224",
	})
	// namesFastHash matches the names of functions of a program that calculate such a hash. A name such as Sha512Crypt is that
	// of a slow hash.
	namesFastHash = inspect.NameWords{Contains: inspect.Words("md5 sha1 sha256 sha512")}
	namesSlowHash = inspect.NameWords{Contains: inspect.Words("crypt pbkdf hmac scrypt argon")}
)

// CheckWeakPasswordHashes reports the passwords in a database that have a hash such as MD5:
//
//	user.Password = fmt.Sprintf("%x", md5.Sum([]byte(body.Password)))
//	if user.Password != sha256Hex(body.Password) {
func CheckWeakPasswordHashes(c *inspect.Checker) {
	reported := make(map[*ssa.Function]bool) // a function can use one hash many times
	examine := func(fn *ssa.Function, pos token.Pos, value ssa.Value, uses string) {
		hash := fastHashIn(value, 0)
		if hash == nil || reported[fn] {
			return
		}
		reported[fn] = true
		name := inspect.CalleeName(hash)
		if name == "(hash.Hash).Sum" {
			name = inspect.CalleeName(engine.Origin(hash.Call.Value).(*ssa.Call)) // md5.New
		}
		name = name[strings.LastIndexByte(name, '/')+1:]
		c.Emit(fn, report.RuleWeakPasswordHash, pos, engine.Frame(fn).RelString(c.Pass.Pkg),
			"a fast hash does not protect the passwords in the database",
			uses+" a password with the result of "+name+", which is a fast hash, so an attacker with a copy of the database can try billions of passwords in a second; use bcrypt.GenerateFromPassword",
			[]report.Evidence{
				{Pos: hash.Pos(), Label: "the code calculates the hash here"},
				{Pos: pos, Label: "the database has the password with this hash", Kind: report.StepConflict},
			})
	}
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
			if store, ok := instr.(*ssa.Store); ok && isPasswordOfRow(store.Addr) {
				examine(fn, store.Pos(), store.Val, "the code stores")
			}
			return false
		})
	}
	eachPasswordComparison(c, examine)
}

// fastHashIn returns the call that calculates a fast hash, if v is this hash, possibly in a text form.
func fastHashIn(v ssa.Value, depth int) *ssa.Call {
	if depth == inspect.MaxTextSteps {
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
	callee := inspect.CalleeOf(&call.Call)
	if callee == nil {
		return nil
	}
	switch name := callee.FullName(); {
	case hashesFast.Has(name):
		return call
	case name == "(hash.Hash).Sum":
		if made, ok := engine.Origin(call.Call.Value).(*ssa.Call); ok && makesFastHash.HasFunc(inspect.CalleeOf(&made.Call)) {
			return call
		}
		return nil
	case encodesBytes.Has(name):
		args := inspect.ArgsOf(&call.Call)
		if name == "fmt.Sprintf" && len(args) != 2 {
			return nil // the text has more parts, such as a slow hash
		}
		return fastHashIn(args[len(args)-1], depth+1)
	case namesSlowHash.Matches(callee.Name()):
		return nil
	case namesFastHash.Matches(callee.Name()):
		return call
	}
	function := call.Call.StaticCallee()
	if function == nil {
		return nil
	}
	found := false
	for _, block := range function.Blocks {
		if inspect.UnreachableBlock(block) || len(block.Instrs) == 0 {
			continue
		}
		result, ok := block.Instrs[len(block.Instrs)-1].(*ssa.Return)
		if !ok || len(result.Results) == 0 {
			continue
		}
		val := engine.ReturnedValue(result, 0)
		if inspect.IsConst(val) {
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
