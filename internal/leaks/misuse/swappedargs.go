package misuse

import (
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// argumentPairs are the functions with two arguments that code can exchange, with the names of the first and the
// second argument. Usually the kind of a constant argument shows the order. The names of the variables show the order
// for a hash and a password.
var argumentPairs = map[string][2]string{
	"strings.Split":       {"text", "separator"},
	"strings.SplitN":      {"text", "separator"},
	"strings.SplitAfter":  {"text", "separator"},
	"strings.TrimPrefix":  {"text", "prefix"},
	"strings.TrimSuffix":  {"text", "suffix"},
	"strings.CutPrefix":   {"text", "prefix"},
	"strings.CutSuffix":   {"text", "suffix"},
	"regexp.MatchString":  {"pattern", "text"},
	"time.Parse":          {"layout", "text"},
	"path/filepath.Match": {"pattern", "name"},
	"path.Match":          {"pattern", "name"},

	"golang.org/x/crypto/bcrypt.CompareHashAndPassword": {"hash", "password"},

	// These two are the arguments after the text.
	"strconv.ParseInt":  {"base", "number of bits"},
	"strconv.ParseUint": {"base", "number of bits"},
}

// CheckSwappedArguments reports a call whose two arguments have the wrong order:
//
//	parts := strings.Split(",", list) // must be strings.Split(list, ",")
func CheckSwappedArguments(c *inspect.Checker) {
	inspect.EachCallInMap(c, argumentPairs, func(fn *ssa.Function, call *ssa.Call, name string, names [2]string) {
		if len(call.Call.Args) < 2 || inspect.UnreachableBlock(call.Block()) {
			return
		}
		pair := call.Call.Args[len(call.Call.Args)-2:]
		if name == "strings.SplitN" {
			pair = call.Call.Args
		}
		if !isSwapped(name, pair[0], pair[1]) {
			return
		}
		f := c.Emit(fn, report.RuleSwappedArguments, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"the arguments of "+engine.CalleeOf(&call.Call).Name()+" have the wrong order",
			name+" expects first the "+names[0]+" and then the "+names[1]+
				", but this call gives them in the opposite order; exchange the two arguments",
			[]report.Evidence{{Pos: call.Pos(), Label: "this call gives first the " + names[1] + " and then the " + names[0], Kind: report.StepConflict}})
		if strings.HasSuffix(name, ".CompareHashAndPassword") {
			f.Guess(inspect.VariableName(beforeConversion(pair[0])))
		}
	})
}

// These match a layout of the package time, and a regular expression or a file pattern that is not also a plain text.
var (
	layoutText  = inspect.NameWords{MatchCase: true, Contains: inspect.Words("2006 15:04")}
	patternText = inspect.NameWords{MatchCase: true, Starts: inspect.Words("^"), Contains: inspect.Words(`.* \d \w \s`)}
	globText    = inspect.NameWords{MatchCase: true, Starts: inspect.Words("*"), Contains: inspect.Words("*."), Ends: inspect.Words("*")}
)

// repeatsSet reports whether text has a set of characters that a regular expression repeats, such as [a-z]+.
func repeatsSet(text string) bool {
	parts := strings.Split(text, "]")
	for i, part := range parts[:len(parts)-1] {
		_, set, ok := strings.Cut(part, "[")
		if next := parts[i+1]; ok && set != "" && (strings.HasPrefix(next, "+") || strings.HasPrefix(next, "*")) {
			return true
		}
	}
	return false
}

// hashName matches the names of variables with the hash of a password, and passwordName matches the names of variables
// with a password. A name such as passwordHash matches both.
var (
	hashName     = inspect.NameWords{Contains: inspect.Words("hash encrypt digest")}
	passwordName = inspect.NameWords{Contains: inspect.Words("pass pwd plain")}
	noHashName   = inspect.NameWords{Contains: inspect.Words("unhash un_hash nothash not_hash tohash to_hash plain")}
)

// isSwapped reports whether the arguments are on the wrong side: the text is constant, and the separator or the pattern
// is not, or the variable for the hash has the name of a password, and the other one has the name of a hash.
func isSwapped(name string, first, second ssa.Value) bool {
	a, firstConst := inspect.StringConst(first)
	b, secondConst := inspect.StringConst(second)
	switch name {
	case "regexp.MatchString":
		return !firstConst && secondConst && (patternText.Matches(b) || repeatsSet(b))
	case "path.Match", "path/filepath.Match":
		return !firstConst && secondConst && globText.Matches(b)
	case "golang.org/x/crypto/bcrypt.CompareHashAndPassword":
		return isPasswordThenHash(beforeConversion(first), beforeConversion(second))
	case "strconv.ParseInt", "strconv.ParseUint":
		base, _ := inspect.IntConst(first)
		bits, _ := inspect.IntConst(second)
		return bits == 10 && (base == 32 || base == 64) // the base 16 is possible for a number with 10 bits
	case "time.Parse":
		return !firstConst && secondConst && layoutText.Matches(b)
	}
	// A long constant can be a text that the code splits.
	return firstConst && !secondConst && a != "" && len(a) <= 3 && strings.Trim(a, " ,;:/|.-_=&\n\t\\") == ""
}

// isPasswordThenHash reports whether the names show that first is a password and that second is its hash. A field
// such as user.Password often has the hash, and the other argument can be a digest of the password that the user gave.
// Thus, if first is a field, second must be a field too.
func isPasswordThenHash(first, second ssa.Value) bool {
	if isField(first) && !isField(second) {
		return false
	}
	a, b := inspect.VariableName(first), inspect.VariableName(second)
	return passwordName.Matches(a) && !hashName.Matches(a) && hashName.Matches(b) && !noHashName.Matches(b)
}

// beforeConversion returns the value before conversions such as []byte(text).
func beforeConversion(v ssa.Value) ssa.Value {
	for {
		switch x := v.(type) {
		case *ssa.Convert:
			v = x.X
		case *ssa.ChangeType:
			v = x.X
		default:
			return v
		}
	}
}

// isField reports whether v is the value of a field.
func isField(v ssa.Value) bool {
	if load, ok := v.(*ssa.UnOp); ok {
		_, ok = load.X.(*ssa.FieldAddr)
		return ok
	}
	_, ok := v.(*ssa.Field)
	return ok
}
