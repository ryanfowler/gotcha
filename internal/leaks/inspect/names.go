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
	callee := CalleeOf(call)
	return callee != nil && slices.Contains(names, callee.Name()) && callee.FullName() == "(*os/exec.Cmd)."+callee.Name()
}

// A FuncSet is a set of functions and methods.
type FuncSet struct {
	names     map[string][]string // the names by owner, as in NewFuncSet
	versioned []versionedOwner
	last      []string // all names of functions, without their owners
}

// A versionedOwner is an owner whose package can have any major version. The version is between
// the two parts of the owner.
type versionedOwner struct {
	before, after string
	names         []string
}

// anyVersion stands in an owner for any major version, such as /v4, and also for no version.
const anyVersion = "/v*"

// NewFuncSet returns the set of the given functions. A key has the owners: packages, such as
// "net/http", or receivers, such as "(*net/http.Client)". The value has the names of the functions.
// Spaces separate the owners and the names. An owner can contain anyVersion. A name with the end
// "*" stands for all names with this start.
func NewFuncSet(functions map[string]string) FuncSet {
	s := FuncSet{names: make(map[string][]string)}
	for owners, list := range functions {
		names := strings.Fields(list)
		s.last = append(s.last, names...)
		for owner := range strings.FieldsSeq(owners) {
			if before, after, ok := strings.Cut(owner, anyVersion); ok {
				s.versioned = append(s.versioned, versionedOwner{before, after, names})
			} else {
				s.names[owner] = append(s.names[owner], names...)
			}
		}
	}
	return s
}

// Has reports whether the set has the function with the given full name, such as "fmt.Errorf" or
// "(*net/http.Client).Do".
func (s FuncSet) Has(fullName string) bool {
	owner, name := SplitName(fullName)
	if hasName(s.names[owner], name) {
		return true
	}
	return slices.ContainsFunc(s.versioned, func(o versionedOwner) bool {
		rest, ok := strings.CutPrefix(owner, o.before)
		if !ok {
			return false
		}
		version, ok := strings.CutSuffix(rest, o.after)
		return ok && (version == "" || isMajorVersion(version)) && hasName(o.names, name)
	})
}

// HasFunc is like has for the full name of fn, but it usually does not build this name. No set has
// a nil function.
func (s FuncSet) HasFunc(fn *types.Func) bool {
	return fn != nil && hasName(s.last, fn.Name()) && s.Has(fn.FullName())
}

// SplitName splits the full name of a function into its owner and its own name.
func SplitName(fullName string) (owner, name string) {
	i := strings.LastIndexByte(fullName, '.')
	if i < 0 {
		return "", fullName
	}
	return fullName[:i], fullName[i+1:]
}

// hasName reports whether names, as in NewFuncSet, contain name.
func hasName(names []string, name string) bool {
	return slices.ContainsFunc(names, func(n string) bool {
		if start, ok := strings.CutSuffix(n, "*"); ok {
			return strings.HasPrefix(name, start)
		}
		return n == name
	})
}

// WithoutVersion returns the path of a package without the major version at its end.
func WithoutVersion(path string) string {
	if i := strings.LastIndexByte(path, '/'); i >= 0 && isMajorVersion(path[i:]) {
		return path[:i]
	}
	return path
}

// isMajorVersion reports whether element is the part of a package path for a major version, such as "/v4".
func isMajorVersion(element string) bool {
	number, ok := strings.CutPrefix(element, "/v")
	return ok && MadeOf(number, Digits)
}

// MethodCall returns the name of the method that a call runs, and its receiver. It returns
// "" if the call runs something else.
func MethodCall(call *ssa.CallCommon) (name string, on ssa.Value) {
	callee := CalleeOf(call)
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

// Each signing method of the package jwt signs with a key of only one type. The compiler cannot examine it, because the
// parameter has the type any:
//
//	jwt.NewWithClaims(jwt.SigningMethodES256, claims).SignedString([]byte(secret)) // always fails

var (
	MakesToken  = NewFuncSet(map[string]string{"github.com/dgrijalva/jwt-go/v* github.com/golang-jwt/jwt/v*": "New NewWithClaims"})
	SignsToken  = NewFuncSet(map[string]string{"(*github.com/dgrijalva/jwt-go/v*.Token) (*github.com/golang-jwt/jwt/v*.Token)": "SignedString"})
	ParsesToken = NewFuncSet(map[string]string{
		"github.com/dgrijalva/jwt-go/v* github.com/golang-jwt/jwt/v* (*github.com/dgrijalva/jwt-go/v*.Parser) " +
			"(*github.com/golang-jwt/jwt/v*.Parser)": "Parse ParseWithClaims",
	})
)

// KeyFunction returns the function that gives the key to call, which parses a token, or nil if it is not known.
func KeyFunction(call *ssa.Call) *ssa.Function {
	for _, arg := range call.Call.Args {
		if convert, ok := arg.(*ssa.ChangeType); ok {
			arg = convert.X
		}
		switch x := arg.(type) {
		case *ssa.Function:
			return x
		case *ssa.MakeClosure:
			gives, _ := x.Fn.(*ssa.Function)
			return gives
		}
	}
	return nil
}

// CalleeName returns the full name of the function that call calls, or "" if it is not known.
func CalleeName(call *ssa.Call) string {
	if callee := CalleeOf(&call.Call); callee != nil {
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

// EachNamedCall calls visit for each call of a function or method that the code calls by name.
// To compare the name with many names, use a FuncSet.
func (c *Checker) EachNamedCall(visit func(fn *ssa.Function, call *ssa.Call, name string)) {
	if c.namedCalls == nil {
		c.namedCalls = []namedCall{} // not nil, also without calls
		for _, fn := range c.Prog.Funcs {
			if c.Skip(fn.Pos()) {
				continue
			}
			for _, b := range fn.Blocks {
				for _, instr := range b.Instrs {
					if call, ok := instr.(*ssa.Call); ok && CalleeOf(&call.Call) != nil {
						c.namedCalls = append(c.namedCalls, namedCall{fn, call, c.FullName(CalleeOf(&call.Call))})
					}
				}
			}
		}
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

// noWrite matches the first words of the SQL statements that do not change data.
var noWrite = NameWords{Is: Words("select pragma set analyze vacuum show lock notify explain")}

// IsReadStatement reports whether an SQL statement does not change data.
func IsReadStatement(statement string) bool {
	first := FirstWord(strings.TrimSpace(statement))
	if !strings.EqualFold(first, "with") {
		return noWrite.Matches(first)
	}
	// The statement comes after the parts in parentheses: WITH a AS (...), b AS (...) SELECT ...
	statement, _, _ = strings.Cut(statement, ";")
	_, rest, ok := strings.Cut(statement, ")")
	for ; ok; _, rest, ok = strings.Cut(rest, ")") {
		if strings.EqualFold(FirstWord(strings.TrimSpace(rest)), "select") {
			return true
		}
	}
	return false
}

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
	return engine.Reaches(first, second, func(ssa.Instruction) bool { return false }, nil)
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

// FullNameOf returns the full name of the function that call calls, or "".
func FullNameOf(call *ssa.CallCommon) string {
	if callee := CalleeOf(call); callee != nil {
		return callee.FullName()
	}
	return ""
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
