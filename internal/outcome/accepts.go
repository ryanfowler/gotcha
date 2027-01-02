package outcome

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"go/constant"
	"go/token"
	"go/types"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file is about texts with a constant part. A function that reads a value from such a text possibly never succeeds, see refused.go:
//
//	port, err := strconv.Atoi("x" + name)

// acceptsText tells if fn, one of the readers, or of the functions that need a name, can give no error for the text in args. The answer is
// Possible if the program does not show a constant part of the text, or if a text with samples in the place of the other parts has no error.
// It is Impossible only if no text can have these constant parts and no error. sourceOf gives the source of a part of the text.
func acceptsText(fn *ssa.Function, args []ssa.Value, sourceOf func(ssa.Value) ssa.Value) Possibility {
	at := textOf(fn)
	if i, ok := nameParams[fn.String()]; ok {
		at = i
	}
	arg := argument(at, fn, args)
	if arg == nil {
		return Possible
	}
	text := &partialText{sourceOf: sourceOf}
	pieces := text.of(arg)
	if text.tooLong {
		return Unclear
	}
	if every(pieces, func(p piece) bool { return p.hole != nil }) {
		return Possible
	}
	holes := holesOf(pieces)
	form, ok := formOf(fn, args, sourceOf)
	if !ok {
		return Unclear
	}
	if form.reads == nil {
		return Possible
	}
	found, isComplete := form.fills(pieces, holes)
	switch {
	case found:
		return Possible
	case isComplete && (form.isComplete || len(holes) == 0) || slices.ContainsFunc(pieces, form.refuses) || form.isWrongStart != nil && form.isWrongStart(pieces[0].text):
		return Impossible
	}
	return Unclear
}

// maxPartialText is the largest number of bytes and pieces of a text. Both can double with each line, as in s += s.
const maxPartialText = 1 << 16

// piece is a part of a text: a constant, or a hole, whose text the program does not show.
type piece struct {
	text     string
	hole     ssa.Value // nil for a constant
	isNumber bool      // the hole has the digits of an integer
}

// holesOf returns one piece for each different hole.
func holesOf(pieces []piece) []piece {
	var holes []piece
	for _, p := range pieces {
		if p.hole != nil && !slices.Contains(holes, p) {
			holes = append(holes, p)
		}
	}
	return holes
}

// partialText finds the pieces of a text.
type partialText struct {
	sourceOf func(ssa.Value) ssa.Value
	known    map[ssa.Value][]piece // the results for the parts that the search already examined
	tooLong  bool
}

func (t *partialText) of(v ssa.Value) []piece {
	v = t.sourceOf(v)
	pieces, ok := t.known[v]
	if ok || t.tooLong {
		return pieces
	}
	pieces = t.find(v)
	size := len(pieces)
	for _, p := range pieces {
		size += len(p.text)
	}
	if t.tooLong = t.tooLong || size > maxPartialText; t.tooLong {
		return nil // the values that use this one must not copy it again
	}
	if t.known == nil {
		t.known = make(map[ssa.Value][]piece)
	}
	t.known[v] = pieces
	return pieces
}

// find is of for a value that is not in known.
func (t *partialText) find(v ssa.Value) []piece {
	switch x := v.(type) {
	case *ssa.Const:
		if text, ok := constantString(x); ok {
			return []piece{{text: text}}
		}
	case *ssa.Call:
		if pieces, ok := t.format(x); ok {
			return pieces
		}
	case *ssa.Convert:
		return t.of(x.X)
	case *ssa.ChangeType:
		return t.of(x.X)
	case *ssa.BinOp:
		if x.Op == token.ADD {
			return slices.Concat(t.of(x.X), t.of(x.Y))
		}
	}
	return []piece{{hole: v}}
}

// format is find for a call of fmt.Sprintf. ok is false for a different call, and for a format that it does not know.
func (t *partialText) format(call *ssa.Call) (pieces []piece, ok bool) {
	if !engine.SSAFuncIs(call.Call.StaticCallee(), "fmt.Sprintf") {
		return nil, false
	}
	format, ok := constantString(call.Call.Args[0])
	if !ok {
		return nil, false
	}
	var args []ssa.Value
	if list, isList := call.Call.Args[1].(*ssa.Slice); isList {
		args = variadicOf(list)
	} else if !engine.IsNilConst(call.Call.Args[1]) {
		return nil, false
	}
	for _, arg := range args {
		at := strings.IndexByte(format, '%')
		if at < 0 || at+1 == len(format) || !strings.Contains("sdv", format[at+1:at+2]) {
			return nil, false // a different form
		}
		if at > 0 {
			pieces = append(pieces, piece{text: format[:at]})
		}
		format = format[at+2:]
		made, ok := arg.(*ssa.MakeInterface)
		switch {
		case ok && types.Identical(made.X.Type(), types.Typ[types.String]): // it has no method String
			pieces = append(pieces, t.of(made.X)...)
		case ok && types.Identical(made.X.Type(), made.X.Type().Underlying()) && isInteger(made.X.Type()):
			pieces = append(pieces, piece{hole: made.X, isNumber: true})
		default:
			pieces = append(pieces, piece{hole: arg})
		}
	}
	if strings.Contains(format, "%") {
		return nil, false
	}
	return append(pieces, piece{text: format}), true // also an empty text has a piece
}

// textForm is what gotcha knows about the texts that a function accepts.
type textForm struct {
	reads   func(text string) bool // reports whether the function accepts the text, or nil if it can accept each one
	samples []string               // the texts for a hole
	// isComplete is true if some combination of samples is correct for each text that has a correct combination.
	isComplete bool
	// letters has all characters of the texts that the function accepts, or is empty if this is not known.
	letters string
	// isWrongStart reports whether the function accepts no text that starts with start. It can be nil.
	isWrongStart func(start string) bool
}

func (f textForm) refuses(p piece) bool {
	return f.letters != "" && strings.ContainsFunc(p.text, func(r rune) bool { return !strings.ContainsRune(f.letters, r) })
}

// maxFilled is the number of bytes of all the texts that fills makes.
const maxFilled = 1 << 17

// fills reports whether the function accepts the text with samples in its holes. isComplete is true if the search examined each combination.
func (f textForm) fills(pieces, holes []piece) (found, isComplete bool) {
	left := maxFilled
	chosen := make(map[piece]string)
	accepts := func() bool {
		var text strings.Builder
		for _, p := range pieces {
			if p.hole != nil {
				text.WriteString(chosen[p])
			} else {
				text.WriteString(p.text)
			}
		}
		left -= text.Len() + 1
		return f.reads(text.String())
	}
	fits := func(hole piece, sample string) bool {
		n, err := strconv.Atoi(sample)
		return !hole.isNumber || err == nil && strconv.Itoa(n) == sample
	}
	var choose func(i int) bool
	choose = func(i int) bool {
		if i == len(holes) {
			return accepts()
		}
		return slices.ContainsFunc(f.samples, func(sample string) bool {
			chosen[holes[i]] = sample
			return left > 0 && fits(holes[i], sample) && choose(i+1)
		})
	}
	// One sample for all the holes is often correct, as in a.b.c.d/24.
	if len(holes) > 1 && slices.ContainsFunc(f.samples, func(sample string) bool {
		for _, hole := range holes {
			chosen[hole] = sample
		}
		return every(holes, func(hole piece) bool { return fits(hole, sample) }) && accepts()
	}) {
		return true, true
	}
	return choose(0), left > 0
}

const digits = "0123456789"

// letterDigits has the digits of the bases up to 36 in small letters.
const letterDigits = digits + "abcdefghijklmnopqrstuvwxyz"

var (
	boolWords      = []string{"1", "t", "T", "TRUE", "true", "True", "0", "f", "F", "FALSE", "false", "False"}
	addressSamples = []string{
		"", "0", "8", "0.0", "0.0.0", "127.0.0.1", ".0", ".0.0", ".0.0.0", "/8", "0/8", "0.0/8", "0.0.0/8", "127.0.0.1/8",
		".0/8", ".0.0/8", ".0.0.0/8", ":", "::", "::/8",
	}
	durationSamples = []string{"", "0", "1", "s", "0s", "1h", "m"}
	floatSamples    = []string{"", "0", "a", "nf", "in", "n", "0x", "p0", "0p0", "0x0p0"}
	jsonSamples     = []string{"", "0", "{", "[", "}", "]", "}}", "}]", "]}", "0}", "0]", "0}}", `"`, `""`, `"}`, `"]`, `"}}`, `{"`, `{"a":`, `{"a":"`, `["`, `"a":0`}
	urlSamples      = []string{"", "0", "a", "127.0.0.1", "00", "/", "://a", "http://a", "::1", "::1]"}
	wholeSamples    = []string{"", "0", "1", "10", "-"} // for a number with a known base from 2 to 36. Only -9223372036854775808 needs the sign
)

// formOf returns the form of the text that fn, one of the readers or of the functions that need a name, accepts with the other arguments in
// args. ok is false if it is not known.
func formOf(fn *ssa.Function, args []ssa.Value, sourceOf func(ssa.Value) ssa.Value) (form textForm, ok bool) {
	number := func(i int) (n int, ok bool) {
		k, ok := sourceOf(args[i]).(*ssa.Const)
		if !ok || k.Value == nil {
			return 0, false
		}
		n64, _ := constant.Int64Val(k.Value)
		return int(n64), true
	}
	// whole is the form of an integer. If the base or the size is not known, the program possibly gives each one.
	whole := func(parse func(text string, base, bits int) error) textForm {
		bits, isKnown := number(2)
		if !isKnown {
			bits = 64
		}
		base, isKnown := number(1)
		if isKnown && base != 0 {
			return textForm{reads: func(text string) bool { return parse(text, base, bits) == nil }, samples: wholeSamples, isComplete: true}
		}
		// The start can select the base, as in 0x10.
		samples := append(slices.Clone(wholeSamples), "0x", "x", "0b", "b", "0o", "o")
		return textForm{samples: samples, letters: "+-_" + letterDigits + strings.ToUpper(letterDigits), reads: func(text string) bool {
			return parse(text, 0, bits) == nil || !isKnown && slices.ContainsFunc([]int{2, 8, 10, 16, 36}, func(base int) bool { return parse(text, base, bits) == nil })
		}}
	}
	// by returns the function that reports whether read gives no error.
	by := func(read func(text string) error) func(string) bool {
		return func(text string) bool { return read(text) == nil }
	}
	switch fn.String() {
	case "encoding/json.Unmarshal":
		return textForm{reads: func(text string) bool { return json.Valid([]byte(text)) }, samples: jsonSamples, isWrongStart: isNoStartOfJSON}, true
	case "encoding/hex.DecodeString":
		return textForm{reads: by(func(text string) error { _, err := hex.DecodeString(text); return err }), samples: wholeSamples, isComplete: true}, true
	case "net.ParseCIDR":
		return textForm{reads: by(func(text string) error { _, _, err := net.ParseCIDR(text); return err }), samples: addressSamples, letters: digits + "abcdefABCDEF:./"}, true
	case "net/url.Parse":
		return textForm{reads: by(func(text string) error { _, err := url.Parse(text); return err }), samples: urlSamples}, true
	case "net/url.ParseRequestURI":
		return textForm{reads: by(func(text string) error { _, err := url.ParseRequestURI(text); return err }), samples: urlSamples}, true
	case "strconv.Atoi":
		return textForm{reads: by(func(text string) error { _, err := strconv.Atoi(text); return err }), samples: wholeSamples, isComplete: true}, true
	case "strconv.ParseBool":
		reads := by(func(text string) error { _, err := strconv.ParseBool(text); return err })
		return textForm{reads: reads, samples: partsOfWords(boolWords), isComplete: true}, true
	case "strconv.ParseFloat":
		bits, isKnown := number(1)
		if !isKnown {
			bits = 64
		}
		reads := by(func(text string) error { _, err := strconv.ParseFloat(text, bits); return err })
		return textForm{reads: reads, samples: floatSamples, letters: digits + "+-._xXpPabcdefABCDEFinftyINFTY"}, true
	case "strconv.ParseInt":
		return whole(func(text string, base, bits int) error { _, err := strconv.ParseInt(text, base, bits); return err }), true
	case "strconv.ParseUint":
		return whole(func(text string, base, bits int) error { _, err := strconv.ParseUint(text, base, bits); return err }), true
	case "time.Parse":
		layout, ok := constantString(sourceOf(args[0]))
		if !ok {
			return textForm{}, true
		}
		return textForm{reads: by(func(text string) error { _, err := time.Parse(layout, text); return err }), samples: samplesOfTime(layout)}, true
	case "time.ParseDuration":
		return textForm{reads: by(func(text string) error { _, err := time.ParseDuration(text); return err }), samples: durationSamples, letters: digits + "+-.hmsuµμn"}, true
	}
	if _, ok := nameParams[fn.String()]; ok {
		return textForm{reads: func(text string) bool { return text != "" }, samples: []string{"a"}, isComplete: true}, true
	}
	return textForm{}, false
}

// isNoStartOfJSON reports whether no correct JSON starts with the text.
func isNoStartOfJSON(text string) bool {
	var value any
	var wrong *json.SyntaxError
	return errors.As(json.Unmarshal([]byte(text), &value), &wrong) && wrong.Error() != "unexpected end of JSON input"
}

// partsOfWords returns all parts of the words, also the empty one.
func partsOfWords(words []string) []string {
	parts := []string{""}
	for _, word := range words {
		for i := range len(word) {
			for end := i + 1; end <= len(word); end++ {
				parts = append(parts, word[i:end])
			}
		}
	}
	slices.Sort(parts)
	return slices.Compact(parts)
}

// maxTimeFields is the number of fields of a layout for which samplesOfTime returns all the parts.
const maxTimeFields = 24

// samplesOfTime returns the parts of a time with the layout: first the fields, such as "2004", and then the parts with more than one field,
// such as "2004-01". The year has 366 days, so a constant "-02-29" is also possible.
func samplesOfTime(layout string) []string {
	text := time.Date(2004, 1, 2, 15, 4, 5, 0, time.UTC).Format(layout)
	kind := func(r rune) int {
		switch {
		case unicode.IsDigit(r):
			return 0
		case unicode.IsLetter(r):
			return 1
		}
		return 2
	}
	var fields []string
	last := -1
	for _, r := range text {
		if k := kind(r); k != last || k == 2 {
			fields, last = append(fields, ""), k
		}
		fields[len(fields)-1] += string(r)
	}
	samples := []string{"", "0", "1"} // also a part of a field, as in "20" + year
	for size := 1; size <= len(fields) && len(fields) <= maxTimeFields; size++ {
		for i := range len(fields) - size + 1 {
			samples = append(samples, strings.Join(fields[i:i+size], ""))
		}
	}
	return append(samples, "04")
}
