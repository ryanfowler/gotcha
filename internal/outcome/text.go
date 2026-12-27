package outcome

import (
	"go/constant"
	"go/token"
	"go/types"
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file tells which answers the functions of package strings can give about a text from outside of the program:
//
//	func split(path string) (bucket, object string) {
//		path = strings.TrimPrefix(path, "/")
//		i := strings.Index(path, "/") // each number from -1
//		if i < 0 {
//			return path, "" // also "", because strings.Index("", "/") is -1
//		}
//		return path[:i], path[i+1:]
//	}
//
// A part of a text from outside does not have each value: path[:i] never contains a "/", and strings.TrimSpace(path) is never " ". Thus the
// search takes an example of a text for which the condition has the wanted result, and asks if the part can be this text. sources.text has the
// example. It is nil for a question that is not about one text.

// textIndexes has the functions that give the place of a part in a text, or -1.
var textIndexes = map[string]func(text, part string) int{"strings.Index": strings.Index, "strings.LastIndex": strings.LastIndex}

// textTests has the functions that tell something about a text.
var textTests = map[string]func(text, part string) bool{
	"strings.Contains": strings.Contains, "strings.HasPrefix": strings.HasPrefix, "strings.HasSuffix": strings.HasSuffix,
	"strings.EqualFold": strings.EqualFold,
}

// nameOf returns the name of a function with its package, or "" for nil.
func nameOf(fn *ssa.Function) string {
	if fn == nil {
		return ""
	}
	return fn.String()
}

// fixedText returns the constant text of v. A parameter has one if the search knows the call and its argument.
func (s *sources) fixedText(v ssa.Value) (string, bool) {
	if x, isParameter := v.(*ssa.Parameter); isParameter {
		if arg, up, known := s.argument(x); known && arg != nil {
			defer func(before *stack) { s.calls = before }(s.calls)
			s.calls = up
			return s.fixedText(arg)
		}
	}
	return constantString(v)
}

// isAnswer reports whether want permits only one text for v, and cond has the result holds for this text. cond is a question such as
// strings.Contains(v, "/") or strings.Index(v, "/") < 0.
func (s *sources) isAnswer(cond ssa.Value, holds bool, v ssa.Value, want []test) bool {
	i := slices.IndexFunc(want, func(t test) bool { return t.op == token.EQL && t.value != nil && t.value.Kind() == constant.String })
	if i < 0 {
		return false
	}
	text := constant.StringVal(want[i].value)
	cond, holds = engine.PeelNot(cond, holds)
	compare, isCompare := cond.(*ssa.BinOp)
	if isCompare {
		cond = compare.X
	}
	call, ok := cond.(*ssa.Call)
	if !ok || len(call.Call.Args) != 2 || !sameExpression(call.Call.Args[0], v) {
		return false
	}
	part, ok := s.fixedText(call.Call.Args[1])
	if !ok {
		return false
	}
	name := nameOf(call.Call.StaticCallee())
	if isTrue := textTests[name]; isTrue != nil && !isCompare {
		return isTrue(text, part) == holds
	}
	if index := textIndexes[name]; index != nil && isCompare {
		limit, ok := compare.Y.(*ssa.Const)
		return ok && constant.Compare(constant.MakeInt64(int64(index(text, part))), compare.Op, limit.Value) == holds
	}
	return false
}

// eachText is the example for a value that must be able to have each text.
var eachText = new(string)

func (s *sources) withText(text *string, f func() bool) bool {
	defer func(before *string) { s.text = before }(s.text)
	s.text = text
	return f()
}

// maxText is the largest length of an example.
const maxText = 1024

// textFor returns an example for v, a text or a character of one, that fulfills the tests. It returns eachText if it does not find one, and nil
// if v is a different value.
func textFor(v ssa.Value, want []test) *string {
	isTest, texts := isCharacter(v), []string{"x", "y", ""}
	for _, t := range want {
		if t.value == nil {
			continue
		}
		switch t.value.Kind() {
		case constant.String:
			isTest = true
			text := constant.StringVal(t.value)
			texts = append(texts, text, text+"x")
		case constant.Int:
			if n, ok := constant.Int64Val(t.value); ok && n > 0 && n < unicode.MaxRune && isCharacter(v) {
				texts = append(texts, string(rune(n)), string(rune(n+1)), string(rune(n-1)))
			}
		}
	}
	if !isTest {
		return nil
	}
	for _, text := range texts {
		value := constant.MakeString(text)
		if isCharacter(v) {
			if text == "" {
				continue
			}
			r, _ := utf8.DecodeRuneInString(text)
			value = constant.MakeInt64(int64(r))
		}
		if fits(value, want) == Possible {
			return &text
		}
	}
	return eachText
}

// textOfLength returns an example for v, a text, whose length fulfills the tests. It returns nil if v is a list of different elements.
func textOfLength(v ssa.Value, want []test) *string {
	if !isCharacters(v.Type()) {
		return nil
	}
	for _, n := range lengthsFor(want) {
		if fits(constant.MakeInt64(int64(n)), want) == Possible {
			text := strings.Repeat("x", n)
			return &text
		}
	}
	return eachText
}

// lengthsFor returns the numbers near the constants of the tests that can be the length of an example.
func lengthsFor(want []test) []int {
	lengths := []int{1, 0}
	for _, t := range want {
		if t.value == nil || t.value.Kind() != constant.Int {
			continue
		}
		if n, ok := constant.Int64Val(t.value); ok && n > 0 && n < maxText {
			lengths = append(lengths, int(n), int(n)+1, int(n)-1)
		}
	}
	return lengths
}

// isCharacters reports whether t is a string or a []byte.
func isCharacters(t types.Type) bool {
	list, ok := t.Underlying().(*types.Slice)
	return isString(t) || ok && types.Identical(list.Elem().Underlying(), types.Typ[types.Byte])
}

// isCharacter reports whether v is a character of a text.
func isCharacter(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.Index:
		return isCharacters(x.X.Type())
	case *ssa.Lookup:
		return isCharacters(x.X.Type())
	case *ssa.Extract:
		next, ok := x.Tuple.(*ssa.Next)
		return ok && next.IsString && x.Index == 2
	case *ssa.UnOp:
		addr, ok := x.X.(*ssa.IndexAddr)
		return ok && x.Op == token.MUL && isCharacters(addr.X.Type())
	}
	return false
}

// partOf reports whether x, a part of a list or of a text, can be the example. outside tells this about the complete list. The place of a part
// often depends on the text, as in name[strings.LastIndex(name, "/")+1:]. Only the number of the characters that a function read tells nothing
// about them.
func (s *sources) partOf(x *ssa.Slice, outside func(ssa.Value) bool) bool {
	if s.text == nil || !isCharacters(x.X.Type()) {
		return outside(x.X)
	}
	low, isLowKnown := boundOf(x.Low)
	high, isHighKnown := boundOf(x.High)
	if !isLowKnown || !isHighKnown || low < 0 || low > maxText {
		return false
	}
	if x.High != nil && high >= 0 && (s.text == eachText || int64(len(*s.text)) != high-low) {
		return false
	}
	return s.withText(changed(s.text, func(text string) string { return strings.Repeat("x", int(low)) + text }), func() bool { return outside(x.X) })
}

// boundOf returns the constant place v of a part, and 0 for nil. n is -1 if a function that reads into a []byte gives the place: a different
// function possibly finds the place in the text. ok is false for each other place.
func boundOf(v ssa.Value) (n int64, ok bool) {
	switch x := v.(type) {
	case nil:
		return 0, true
	case *ssa.Const:
		return x.Int64(), true
	case *ssa.Extract:
		call, _ := resultOf(x)
		return -1, call != nil && x.Index == 0 && isInteger(x.Type()) && givesError(call.Call.Signature()) && readsInto(call)
	}
	return 0, false
}

// readsInto reports whether call gives a []byte to a method of an interface or to a function of the standard library.
func readsInto(call *ssa.Call) bool {
	return (call.Call.IsInvoke() || fromStandard(call.Call.StaticCallee())) && slices.ContainsFunc(call.Call.Args, func(arg ssa.Value) bool {
		return !isString(arg.Type()) && isCharacters(arg.Type())
	})
}

func changed(text *string, change func(string) string) *string {
	if text == nil || text == eachText {
		return text
	}
	out := change(*text)
	return &out
}

// textCall is outsideCall for a function of package strings.
func (s *sources) textCall(call *ssa.Call, seen map[ssa.Value]bool) bool {
	name, args := nameOf(call.Call.StaticCallee()), call.Call.Args
	outside := func(text *string) bool { return s.withText(text, func() bool { return s.wide(args[0], seen) }) }
	fits := func(is func(string) bool) bool { return s.text == nil || s.text != eachText && is(*s.text) }
	switch name {
	case "strings.TrimSpace":
		return fits(func(text string) bool { return strings.TrimSpace(text) == text }) && outside(s.text)
	case "strings.Fields":
		return fits(func(text string) bool { return slices.Equal(strings.Fields(text), []string{text}) }) && outside(s.text)
	case "strings.Split", "strings.TrimPrefix", "strings.TrimSuffix":
		part, ok := s.fixedText(args[1])
		switch {
		case name == "strings.Split":
			return fits(func(text string) bool { return ok && part != "" && !strings.Contains(text, part) }) && outside(s.text)
		case !ok:
			return false
		case name == "strings.TrimPrefix":
			return outside(changed(s.text, func(text string) string { return part + text }))
		}
		return outside(changed(s.text, func(text string) string { return text + part }))
	}
	isTrue := textTests[name]
	if isTrue == nil {
		return false
	}
	part, ok := s.fixedText(args[1])
	if !ok {
		return false
	}
	// Both answers must be possible.
	return every([]bool{true, false}, func(answer bool) bool {
		return slices.ContainsFunc([]string{part, part + "x", "x" + part, "x" + part + "x", "x", "y", ""}, func(text string) bool {
			return isTrue(text, part) == answer && s.withText(&text, func() bool { return s.wide(args[0], maps.Clone(seen)) })
		})
	})
}

// textIndex tells if call, which finds the place index of a part in a text, can give a number for the tests.
func (s *sources) textIndex(call *ssa.Call, index func(text, part string) int, want []test) source {
	part, ok := s.fixedText(call.Call.Args[1])
	if !ok || part == "" {
		return give(Unclear)
	}
	texts := []string{"x", "y", ""}
	for _, n := range lengthsFor(want) {
		texts = append(texts, strings.Repeat("x", n)+part, strings.Repeat("y", n)+part)
	}
	for _, text := range texts {
		if fits(constant.MakeInt64(int64(index(text, part))), want) == Possible && s.withText(&text, func() bool { return s.outside(call.Call.Args[0]) }) {
			return give(Possible)
		}
	}
	return give(Unclear)
}

// canRead reports whether call, which reads a line from a reader, can give the example. Other functions can give each text.
func (s *sources) canRead(call *ssa.Call) bool {
	if s.text == nil {
		return true
	}
	switch nameOf(call.Call.StaticCallee()) {
	case "(*bufio.Scanner).Text", "(*bufio.Scanner).Bytes", "(*bufio.Reader).ReadLine":
		return s.text != eachText && !strings.ContainsAny(*s.text, "\r\n")
	case "(*bufio.Reader).ReadString", "(*bufio.Reader).ReadBytes", "(*bufio.Reader).ReadSlice":
		end, ok := call.Call.Args[1].(*ssa.Const)
		return ok && s.text != eachText && strings.IndexByte(*s.text, byte(end.Int64())) == len(*s.text)-1 && *s.text != ""
	}
	return true
}
