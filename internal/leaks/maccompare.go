package leaks

import (
	"go/token"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// encodesBytes matches the functions that give their last argument in a different form.
var encodesBytes = newFuncSet(map[string]string{
	"encoding/hex (*encoding/base64.Encoding)": "EncodeToString",
	"strings": "ToLower ToUpper",
	"fmt":     "Sprintf",
})

// checkMACComparisons reports the comparisons of a message authentication code (MAC) that do not use a constant time:
//
//	hex.EncodeToString(mac.Sum(nil)) == r.Header.Get("X-Signature")
func (c *checker) checkMACComparisons() {
	reported := make(map[string]bool) // one condition can compare a signature with many others
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		check := func(pos token.Pos, how string, a, b ssa.Value) {
			if mac := comparedMAC(a, b); mac != nil && !reported[c.at(pos)] {
				reported[c.at(pos)] = true
				c.reportMACComparison(fn, pos, how, mac)
			}
		}
		anyInstr(fn, func(instr ssa.Instruction) bool {
			switch x := instr.(type) {
			case *ssa.BinOp:
				if x.Op == token.EQL || x.Op == token.NEQ {
					check(x.Pos(), "the operator "+x.Op.String(), x.X, x.Y)
				}
			case *ssa.Call:
				if name := calleeName(x); name == "bytes.Equal" || name == "strings.EqualFold" {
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

func (c *checker) reportMACComparison(fn *ssa.Function, pos token.Pos, how string, mac *ssa.Call) {
	c.emit(fn, report.RuleTimingCompare, pos, engine.Frame(fn).RelString(c.pass.Pkg),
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
		return isConst(x.X)
	case *ssa.Slice:
		_, literal := x.X.(*ssa.Alloc)
		return literal
	case *ssa.Call:
		if calleeName(x) != "(hash.Hash).Sum" {
			return false
		}
		_, known := engine.Origin(x.Call.Value).(*ssa.Call)
		return !known // the caller can give an HMAC
	}
	return false
}

// macIn returns the call that calculates a MAC, if v is this MAC, possibly in a text form.
func macIn(v ssa.Value, depth int) *ssa.Call {
	if depth == maxTextSteps {
		return nil
	}
	switch x := engine.Origin(v).(type) {
	case *ssa.Convert:
		return macIn(x.X, depth+1)
	case *ssa.Slice:
		return macIn(x.X, depth+1)
	case *ssa.BinOp:
		if isConst(x.X) && x.Op == token.ADD { // "sha256=" + signature
			return macIn(x.Y, depth+1)
		}
	case *ssa.Extract:
		if call, ok := x.Tuple.(*ssa.Call); ok {
			return macFrom(call, x.Index, depth)
		}
	case *ssa.Call:
		name := calleeName(x)
		if name == "(hash.Hash).Sum" {
			hash, ok := engine.Origin(x.Call.Value).(*ssa.Call)
			if ok && calleeName(hash) == "crypto/hmac.New" && !isSalt(hash.Call.Args[1]) {
				return x
			}
			return nil
		}
		if encodesBytes.has(name) {
			args := argsOf(&x.Call)
			if name == "fmt.Sprintf" {
				format, _ := stringConst(args[0])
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

// macFrom returns the call that calculates a MAC in the function that call calls, if its result with this index is
// always this MAC, or an empty value with an error.
func macFrom(call *ssa.Call, index, depth int) (mac *ssa.Call) {
	callee := call.Call.StaticCallee()
	if callee == nil {
		return nil
	}
	for _, block := range callee.Blocks {
		result, ok := block.Instrs[len(block.Instrs)-1].(*ssa.Return)
		if !ok || isConst(result.Results[index]) {
			continue
		}
		if mac = macIn(result.Results[index], depth+1); mac == nil {
			return nil
		}
	}
	return mac
}
