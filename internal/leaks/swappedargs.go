package leaks

import (
	"regexp"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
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

// checkSwappedArguments reports a call whose two arguments have the wrong order:
//
//	parts := strings.Split(",", list) // must be strings.Split(list, ",")
func (c *checker) checkSwappedArguments() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok || unreachableBlock(b) {
					continue
				}
				callee := calleeOf(&call.Call)
				if callee == nil || len(call.Call.Args) < 2 {
					continue
				}
				names, ok := argumentPairs[callee.FullName()]
				pair := call.Call.Args[len(call.Call.Args)-2:]
				if callee.FullName() == "strings.SplitN" {
					pair = call.Call.Args
				}
				if !ok || !isSwapped(callee.FullName(), pair[0], pair[1]) {
					continue
				}
				c.emit(fn, report.RuleSwappedArguments, call.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
					"the arguments of "+callee.Name()+" have the wrong order",
					callee.FullName()+" expects first the "+names[0]+" and then the "+names[1]+
						", but this call gives them in the opposite order; exchange the two arguments",
					[]report.Evidence{{Pos: call.Pos(), Label: "this call gives first the " + names[1] + " and then the " + names[0], Kind: report.StepConflict}})
			}
		}
	}
}

// layoutText matches a layout of the package time, and patternText matches a regular expression or a file pattern that
// is not also a plain text.
var (
	layoutText  = regexp.MustCompile(`2006|15:04`)
	patternText = regexp.MustCompile(`^\^|\.\*|\[[^\]]+\][+*]|\\[dws]`)
	globText    = regexp.MustCompile(`^\*|\*$|\*\.`)
)

// hashName matches the names of variables with the hash of a password, and passwordName matches the names of variables
// with a password. A name such as passwordHash matches both.
var (
	hashName     = regexp.MustCompile(`(?i)hash|encrypt|digest`)
	passwordName = regexp.MustCompile(`(?i)pass|pwd|plain`)
	noHashName   = regexp.MustCompile(`(?i)un_?hash|not_?hash|to_?hash|plain`)
)

// isSwapped reports whether the arguments are on the wrong side: the text is constant, and the separator or the pattern
// is not, or the variable for the hash has the name of a password, and the other one has the name of a hash.
func isSwapped(name string, first, second ssa.Value) bool {
	a, firstConst := stringConst(first)
	b, secondConst := stringConst(second)
	switch name {
	case "regexp.MatchString":
		return !firstConst && secondConst && patternText.MatchString(b)
	case "path.Match", "path/filepath.Match":
		return !firstConst && secondConst && globText.MatchString(b)
	case "golang.org/x/crypto/bcrypt.CompareHashAndPassword":
		return isPasswordThenHash(beforeConversion(first), beforeConversion(second))
	case "strconv.ParseInt", "strconv.ParseUint":
		base, _ := intConstVal(first)
		bits, _ := intConstVal(second)
		return bits == 10 && (base == 32 || base == 64) // the base 16 is possible for a number with 10 bits
	case "time.Parse":
		return !firstConst && secondConst && layoutText.MatchString(b)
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
	a, b := variableName(first), variableName(second)
	return passwordName.MatchString(a) && !hashName.MatchString(a) && hashName.MatchString(b) && !noHashName.MatchString(b)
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
