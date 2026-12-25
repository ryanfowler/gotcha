package inspect

import (
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// IsCmdMethod reports whether a call runs one of the named methods of an exec.Cmd.
func IsCmdMethod(call *ssa.CallCommon, names ...string) bool {
	callee := engine.CalleeOf(call)
	return callee != nil && slices.Contains(names, callee.Name()) && callee.FullName() == "(*os/exec.Cmd)."+callee.Name()
}

// MethodCall returns the name of the method that a call runs, and its receiver. It returns
// "" if the call runs something else.
func MethodCall(call *ssa.CallCommon) (name string, on ssa.Value) {
	callee := engine.CalleeOf(call)
	if callee == nil || callee.Signature().Recv() == nil {
		return "", nil
	}
	return callee.Name(), ReceiverOf(call)
}

// IsEmbedded reports whether an address is that of an embedded field.
func IsEmbedded(field *ssa.FieldAddr) bool {
	v, ok := engine.FieldVar(field)
	return ok && v.Embedded()
}

// CalleeName returns the full name of the function that call calls, or "" if it is not known.
func CalleeName(call *ssa.Call) string {
	if callee := engine.CalleeOf(&call.Call); callee != nil {
		return callee.FullName()
	}
	return ""
}

// A namedCall is a call of a function or method that the code calls by name.
type namedCall struct {
	in   *ssa.Function
	call *ssa.Call
	name string // the full name of the callee
}

// EachInstr calls visit for each instruction of each non-skipped function.
func (c *Checker) EachInstr(visit func(fn *ssa.Function, instr ssa.Instruction)) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				visit(fn, instr)
			}
		}
	}
}

// EachNamedCall calls visit for each call of a function or method that the code calls by name.
// To compare the name with many names, use an engine.FuncSet.
func (c *Checker) EachNamedCall(visit func(fn *ssa.Function, call *ssa.Call, name string)) {
	if c.namedCalls == nil {
		c.namedCalls = []namedCall{} // not nil, also without calls
		c.EachInstr(func(fn *ssa.Function, instr ssa.Instruction) {
			if call, ok := instr.(*ssa.Call); ok && engine.CalleeOf(&call.Call) != nil {
				c.namedCalls = append(c.namedCalls, namedCall{fn, call, c.FullName(engine.CalleeOf(&call.Call))})
			}
		})
	}
	for _, x := range c.namedCalls {
		visit(x.in, x.call, x.name)
	}
}

// FullName is like fn.FullName, but builds the text only once for each function. To compare the name with
// constant names, use engine.FuncIs, which does not need the text.
func (c *Checker) FullName(fn *types.Func) string {
	name, ok := c.fullNames[fn]
	if !ok {
		name = fn.FullName()
		c.fullNames[fn] = name
	}
	return name
}

func TypeName(t types.Type) string {
	if ptr, ok := types.Unalias(t).(*types.Pointer); ok {
		t = ptr.Elem()
	}
	return types.TypeString(types.Unalias(t), nil)
}

// TypeIs reports whether one of names is the TypeName of t. It does not build that text.
func TypeIs(t types.Type, names ...string) bool {
	if ptr, ok := types.Unalias(t).(*types.Pointer); ok {
		t = ptr.Elem()
	}
	t = types.Unalias(t)
	return slices.ContainsFunc(names, func(name string) bool { return engine.TypeIs(t, name) })
}

// ReceiverOf returns the receiver of the method that call calls. For a function it is the first argument, or nil.
func ReceiverOf(call *ssa.CallCommon) ssa.Value {
	if call.IsInvoke() {
		return call.Value
	}
	if len(call.Args) == 0 {
		return nil
	}
	return call.Args[0]
}

func IsBuiltin(call *ssa.CallCommon, name string) bool {
	builtin, ok := call.Value.(*ssa.Builtin)
	return ok && builtin.Name() == name
}

// CanFollow reports whether second can run after first in the same call of their function.
func CanFollow(first, second ssa.Instruction) bool {
	return engine.Reaches(first, second, Never, nil)
}

// LiteralOf returns the function that v is, or nil if it is not known.
func LiteralOf(v ssa.Value) *ssa.Function {
	switch x := engine.Origin(v).(type) {
	case *ssa.MakeClosure:
		return x.Fn.(*ssa.Function)
	case *ssa.Function:
		return x
	}
	return nil
}

// NameWords describes names by their words. A name matches if it has one word at the given place.
type NameWords struct {
	MatchCase bool     // if false, upper and lower case are the same
	Is        []string // the full names
	Starts    []string
	Contains  []string
	Ends      []string
}

// Words returns the words of list. Spaces separate them.
func Words(list string) []string { return strings.Fields(list) }

func (w NameWords) Matches(name string) bool {
	equal := strings.EqualFold
	if w.MatchCase {
		equal = func(a, b string) bool { return a == b }
	}
	return slices.ContainsFunc(w.Is, func(word string) bool { return equal(name, word) }) ||
		slices.ContainsFunc(w.Starts, func(word string) bool {
			return len(name) >= len(word) && equal(name[:len(word)], word)
		}) ||
		slices.ContainsFunc(w.Ends, func(word string) bool {
			return len(name) >= len(word) && equal(name[len(name)-len(word):], word)
		}) ||
		slices.ContainsFunc(w.Contains, func(word string) bool {
			for i := range len(name) - len(word) + 1 {
				// The fast comparison of the first characters ignores the case.
				if name[i]|0x20 == word[0]|0x20 && equal(name[i:i+len(word)], word) {
					return true
				}
			}
			return false
		})
}

// StartsWithFold reports whether s starts with one of the words. Upper and lower case are the same.
func StartsWithFold(s string, words ...string) bool {
	return NameWords{Starts: words}.Matches(s)
}

// CutPrefixFold is like strings.CutPrefix, but upper and lower case are the same.
func CutPrefixFold(s, prefix string) (rest string, ok bool) {
	if !StartsWithFold(s, prefix) {
		return s, false
	}
	return s[len(prefix):], true
}

const (
	Digits       = "0123456789"
	LowerLetters = "abcdefghijklmnopqrstuvwxyz"
	Letters      = LowerLetters + "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	WordBytes    = Letters + Digits + "_"
)

// MadeOf reports whether text has at least one character, and only characters of the given ones.
func MadeOf(text, characters string) bool {
	return text != "" && strings.Trim(text, characters) == ""
}

// FirstWord returns the letters, digits, and underscores at the start of text.
func FirstWord(text string) string {
	return text[:len(text)-len(strings.TrimLeft(text, WordBytes))]
}

// IsUpper, IsLower, isDigit and IsWordByte report the kind of an ASCII character.
func IsUpper(c byte) bool { return 'A' <= c && c <= 'Z' }

func IsLower(c byte) bool { return 'a' <= c && c <= 'z' }

func isDigit(c byte) bool { return '0' <= c && c <= '9' }

func IsWordByte(c byte) bool { return IsUpper(c) || IsLower(c) || isDigit(c) || c == '_' }

// testWords has the first words of a name such as mock_server.
var testWords = Words("test tests mock mocks fake fakes")

// IsTestPackage reports whether path is that of a package with helpers for tests, such as internal/testutil,
// http_mock, or test_helper, or that of a server for tests, such as api-test-server. They usually write to a new folder.
func IsTestPackage(path string) bool {
	for element := range strings.SplitSeq(path, "/") {
		first, _, more := strings.Cut(element, "_")
		if more && slices.Contains(testWords, first) {
			return true
		}
		word := element[strings.LastIndexByte(element, '_')+1:]
		if StartsWithFold(word, "test", "mock", "fake") && !strings.ContainsAny(word, "0123456789.-") {
			return true
		}
		words := strings.Split(element, "-") // api-test-server
		if n := len(words); n > 1 && words[n-1] == "server" && slices.Contains(testWords, words[n-2]) {
			return true
		}
	}
	return false
}

// NamesAmount matches the names of an amount in a database that many requests change, such as Balance or StockQuantity.
var NamesAmount = NameWords{Ends: Words("balance stock quantity inventory credit credits points coins")}
