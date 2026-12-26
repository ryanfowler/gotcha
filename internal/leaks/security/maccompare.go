package security

import (
	"go/token"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// encodesBytes matches the functions that give their last argument in a different form.
	encodesBytes = engine.NewFuncSet(map[string]string{
		"encoding/hex (*encoding/base64.Encoding)": "EncodeToString",
		"strings": "ToLower ToUpper",
		"fmt":     "Sprintf",
	})
	// readsHeader matches the methods that read a header of a request.
	readsHeader = engine.NewFuncSet(map[string]string{
		"(net/http.Header)":                   "Get",
		"(*github.com/gin-gonic/gin.Context)": "GetHeader",
		"(*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx) (github.com/gofiber/fiber/v3.Ctx)": "Get",
	})
	// checksClient has the parts of the names of functions that check a client or its message, in small letters.
	checksClient = inspect.Words("verif valid signature checksig checkhmac webhook jwt auth")
	// checksOwnData has the parts of the names of functions that check data that the program itself keeps.
	checksOwnData = inspect.Words("audit")
	// changesText matches the functions that give their first text argument in a different form.
	changesText = engine.NewFuncSet(map[string]string{
		"strings":      "TrimPrefix TrimSpace ToLower ToUpper",
		"encoding/hex": "DecodeString",
	})
)

// CheckMACComparisons reports the comparisons of a message authentication code (MAC) that do not use a constant time:
//
//	hex.EncodeToString(mac.Sum(nil)) == r.Header.Get("X-Signature")
//
// Only a client that sends many messages can measure the time. The rule is thus silent if neither the name of the function
// nor the other value shows a client, as in a tool that searches a key offline.
func CheckMACComparisons(c *inspect.Checker) {
	reported := make(map[string]bool) // one condition can compare a signature with many others
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		check := func(pos token.Pos, how string, a, b ssa.Value) {
			sent, guessed := isHeader(a) || isHeader(b), ""
			if !sent {
				if guessed = clientName(fn, a, b); guessed == "" {
					return
				}
			}
			if mac := comparedMAC(a, b); mac != nil && !reported[c.At(pos)] && !isForTests(c, fn, pos) {
				reported[c.At(pos)] = true
				reportMACComparison(c, fn, pos, how, mac).Guess(guessed)
			}
		}
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			switch x := instr.(type) {
			case *ssa.BinOp:
				if x.Op == token.EQL || x.Op == token.NEQ {
					check(x.Pos(), "the operator "+x.Op.String(), x.X, x.Y)
				}
			case *ssa.Call:
				if name := inspect.CalleeName(x); name == "bytes.Equal" || name == "strings.EqualFold" {
					check(x.Pos(), name, x.Call.Args[0], x.Call.Args[1])
				}
			}
			return false
		})
	}
}

// comparedMAC returns the call that calculates one of the values a and b, if this value is a MAC, and the other value can
// come from an attacker.
func comparedMAC(a, b ssa.Value) *ssa.Call {
	if isFixed(a) || isFixed(b) {
		return nil // for example a test for an empty text
	}
	first, second := macIn(a, 0), macIn(b, 0)
	switch {
	case first == nil:
		return second
	case second == nil:
		return first
	}
	return nil // the code calculated both values
}

// checksClientIn reports whether the name of the function that contains fn shows that it checks a client.
func checksClientIn(fn *ssa.Function) bool {
	name := strings.ToLower(engine.Frame(fn).Name())
	return containsAny(name, checksClient) && !containsAny(name, checksOwnData)
}

// clientName returns the name that tells that a client sent one of the values a and b, which fn compares, or "".
func clientName(fn *ssa.Function, a, b ssa.Value) string {
	switch {
	case checksClientIn(fn):
		return engine.Frame(fn).Name()
	case isNamedForClient(a):
		return inspect.PathOf(a)
	case isNamedForClient(b):
		return inspect.PathOf(b)
	}
	return ""
}

// isNamedForClient reports whether v has a name that tells that a client sent it: the field Signature of a message, or
// the parameter header.
func isNamedForClient(v ssa.Value) bool {
	switch x := engine.Origin(v).(type) {
	case *ssa.Parameter:
		return strings.Contains(strings.ToLower(x.Name()), "header")
	case *ssa.UnOp:
		if addr, ok := x.X.(*ssa.FieldAddr); ok {
			field, ok := engine.FieldVar(addr)
			return ok && strings.Contains(strings.ToLower(field.Name()), "signature")
		}
	}
	return false
}

// isHeader reports whether v is the text of a header of a request, possibly in a different form.
func isHeader(v ssa.Value) bool {
	for range inspect.MaxTextSteps {
		switch x := engine.Origin(v).(type) {
		case *ssa.Slice:
			v = x.X
		case *ssa.Convert:
			v = x.X
		case *ssa.Extract:
			v = x.Tuple
		case *ssa.Call:
			callee := engine.CalleeOf(&x.Call)
			if changesText.HasFunc(callee) {
				v = x.Call.Args[0]
				continue
			}
			return readsHeader.HasFunc(callee) && !isOfResponse(x)
		default:
			return false
		}
	}
	return false
}

// isOfResponse reports whether call reads the header of a response that the program got from a server.
func isOfResponse(call *ssa.Call) bool {
	if len(call.Call.Args) == 0 {
		return false // the method of an interface
	}
	load, ok := engine.Origin(call.Call.Args[0]).(*ssa.UnOp)
	if !ok {
		return false
	}
	addr, ok := load.X.(*ssa.FieldAddr)
	return ok && inspect.TypeIs(addr.X.Type(), "net/http.Response")
}

func reportMACComparison(c *inspect.Checker, fn *ssa.Function, pos token.Pos, how string, mac *ssa.Call) *claim.Finding {
	return c.Emit(fn, report.RuleTimingCompare, pos, engine.Frame(fn).RelString(c.Pass.Pkg),
		"the time of this comparison tells an attacker a part of the correct signature",
		how+" stops at the first different byte, so the time tells an attacker how many bytes of the signature are correct; use hmac.Equal",
		[]report.Evidence{
			{Pos: mac.Pos(), Label: "the code calculates the signature here"},
			{Pos: pos, Label: "the comparison stops at the first different byte", Kind: report.StepConflict},
		})
}

// isFixed reports whether v is a constant, or a value that the code calculates with a hash.
func isFixed(v ssa.Value) bool {
	switch x := engine.Origin(v).(type) {
	case *ssa.Const:
		return true
	case *ssa.Convert:
		return inspect.IsConst(x.X)
	case *ssa.Slice:
		_, isGlobal := x.X.(*ssa.Global)
		return isGlobal || isFixedSlice(x)
	case *ssa.Call:
		if inspect.CalleeName(x) != "(hash.Hash).Sum" {
			return false
		}
		hash, known := engine.Origin(x.Call.Value).(*ssa.Call)
		return !known || inspect.CalleeName(hash) != "crypto/hmac.New"
	}
	return false
}

// macIn returns the call that calculates a MAC, if v is this MAC, possibly in a text form.
func macIn(v ssa.Value, depth int) *ssa.Call {
	if depth == inspect.MaxTextSteps {
		return nil
	}
	switch x := engine.Origin(v).(type) {
	case *ssa.Convert:
		return macIn(x.X, depth+1)
	case *ssa.Slice:
		return macIn(x.X, depth+1)
	case *ssa.BinOp:
		if inspect.IsConst(x.X) && x.Op == token.ADD { // "sha256=" + signature
			return macIn(x.Y, depth+1)
		}
	case *ssa.Extract:
		if call, ok := x.Tuple.(*ssa.Call); ok {
			return macFrom(call, x.Index, depth)
		}
	case *ssa.Call:
		name := inspect.CalleeName(x)
		if name == "(hash.Hash).Sum" {
			hash, ok := engine.Origin(x.Call.Value).(*ssa.Call)
			if ok && inspect.CalleeName(hash) == "crypto/hmac.New" && !isSalt(hash.Call.Args[1]) {
				return x
			}
			return nil
		}
		if encodesBytes.Has(name) {
			args := inspect.ArgsOf(&x.Call)
			if name == "fmt.Sprintf" {
				format, _ := inspect.StringConst(args[0])
				if len(args) != 2 || !slices.Contains([]string{"%x", "%X", "%s", "sha256=%x", "sha256=%s", "sha1=%x"}, format) {
					return nil
				}
			}
			return macIn(args[len(args)-1], depth+1)
		}
		return macFrom(x, 0, depth)
	}
	return nil
}

// isSalt reports whether v has the name of a salt. An HMAC with a salt that is not secret is only a hash, as for the host
// names in a file known_hosts.
func isSalt(v ssa.Value) bool {
	name := ""
	switch x := engine.Origin(v).(type) {
	case *ssa.Parameter:
		name = x.Name()
	case *ssa.UnOp:
		if addr, ok := x.X.(*ssa.FieldAddr); ok {
			if field, ok := engine.FieldVar(addr); ok {
				name = field.Name()
			}
		}
	}
	return strings.EqualFold(name, "salt")
}

// isFixedSlice reports whether x is a slice of a local array whose elements are only initialized with constants and
// never modified.
func isFixedSlice(x *ssa.Slice) bool {
	alloc, ok := x.X.(*ssa.Alloc)
	if !ok {
		return false
	}
	for _, ref := range *alloc.Referrers() {
		switch ref := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.Slice:
			if ref != x {
				return false
			}
		case *ssa.IndexAddr:
			if ref.X != alloc {
				return false
			}
			for _, use := range *ref.Referrers() {
				switch use := use.(type) {
				case *ssa.DebugRef:
				case *ssa.Store:
					if use.Addr != ssa.Value(ref) || !inspect.IsConst(use.Val) {
						return false
					}
				default:
					return false
				}
			}
		default:
			return false
		}
	}
	for _, ref := range *x.Referrers() {
		switch ref := ref.(type) {
		case *ssa.DebugRef, *ssa.Convert:
		case *ssa.Call:
			if builtin, ok := ref.Call.Value.(*ssa.Builtin); ok {
				if builtin.Name() == "len" || builtin.Name() == "cap" {
					continue
				}
				return false
			}
			if name := inspect.CalleeName(ref); name != "bytes.Equal" && name != "crypto/hmac.Equal" {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// macFrom returns the call that calculates a MAC in the function that call calls, if its result with this index is
// always this MAC, or an empty value with an error.
func macFrom(call *ssa.Call, index, depth int) (mac *ssa.Call) {
	callee := call.Call.StaticCallee()
	if callee == nil {
		return nil
	}
	found := false
	for _, block := range callee.Blocks {
		if inspect.UnreachableBlock(block) || len(block.Instrs) == 0 {
			continue
		}
		result, ok := block.Instrs[len(block.Instrs)-1].(*ssa.Return)
		if !ok || index >= len(result.Results) {
			continue
		}
		val := engine.ReturnedValue(result, index)
		if inspect.IsConst(val) {
			continue
		}
		found = true
		if mac = macIn(val, depth+1); mac == nil {
			return nil
		}
	}
	if !found {
		return nil
	}
	return mac
}
