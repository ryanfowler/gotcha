package outcome

import (
	"encoding/hex"
	"encoding/json"
	"go/constant"
	"go/token"
	"go/types"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file is about texts with a constant part. A function that reads a value from such a text possibly never succeeds, see refused.go:
//
//	port, err := strconv.Atoi("x" + name)

// samples are the texts for the parts that the program does not know. A text with one of them shows that a run can succeed.
var samples = []string{"", "0", "a", "127.0.0.1"}

// acceptsText reports whether fn, one of the readers, or of the functions that need a name, can give no error for the text in args. A
// text without a constant part can have each value. sourceOf gives the source of a part of the text.
func acceptsText(fn *ssa.Function, args []ssa.Value, sourceOf func(ssa.Value) ssa.Value) bool {
	at := textOf(fn)
	if i, ok := nameParams[fn.String()]; ok {
		at = i
	}
	text := argument(at, fn, args)
	if text == nil {
		return true
	}
	if part, ok := (&sampleText{sourceOf: sourceOf}).of(text); !ok || !part.isConstant {
		return true
	}
	return slices.ContainsFunc(samples, func(sample string) bool {
		complete, ok := (&sampleText{sample: sample, sourceOf: sourceOf}).of(text)
		return !ok || reads(fn, args, complete.text)
	})
}

// maxSampleText is the length of the longest text that a sampleText makes. The length can double with each line, as in s += s.
const maxSampleText = 1 << 16

// sampleText makes a text with the sample in the place of each part that is not constant.
type sampleText struct {
	sample   string
	sourceOf func(ssa.Value) ssa.Value
	known    map[ssa.Value]textPart // the results for the parts that the search already examined
	tooLong  bool
}

type textPart struct {
	text       string
	isConstant bool // it has a constant part
}

// of returns the text v. ok is false if the text is too long.
func (s *sampleText) of(v ssa.Value) (part textPart, ok bool) {
	part = s.part(v)
	return part, !s.tooLong
}

func (s *sampleText) part(v ssa.Value) textPart {
	v = s.sourceOf(v)
	part, ok := s.known[v]
	if ok || s.tooLong {
		return part
	}
	if part = s.find(v); len(part.text) > maxSampleText {
		s.tooLong = true
	}
	if s.known == nil {
		s.known = make(map[ssa.Value]textPart)
	}
	s.known[v] = part
	return part
}

// find is part for a value that is not in known.
func (s *sampleText) find(v ssa.Value) textPart {
	switch x := v.(type) {
	case *ssa.Const:
		if text, ok := constantString(x); ok {
			return textPart{text, true}
		}
	case *ssa.Call:
		return s.format(x)
	case *ssa.Convert:
		return s.part(x.X)
	case *ssa.ChangeType:
		return s.part(x.X)
	case *ssa.BinOp:
		if x.Op == token.ADD {
			left, right := s.part(x.X), s.part(x.Y)
			return textPart{left.text + right.text, left.isConstant || right.isConstant}
		}
	}
	return textPart{s.sample, false}
}

// format is part for a call of fmt.Sprintf.
func (s *sampleText) format(call *ssa.Call) textPart {
	unknown := textPart{s.sample, false}
	if !engine.SSAFuncIs(call.Call.StaticCallee(), "fmt.Sprintf") {
		return unknown
	}
	format, _ := constantString(call.Call.Args[0])
	list, ok := call.Call.Args[1].(*ssa.Slice)
	if !ok {
		return unknown
	}
	var text textPart
	for _, arg := range variadicOf(list) {
		at := strings.IndexByte(format, '%')
		if at < 0 || at+1 == len(format) || !strings.Contains("sdv", format[at+1:at+2]) {
			return unknown // a different form
		}
		part := unknown
		if made, ok := arg.(*ssa.MakeInterface); ok && types.Identical(made.X.Type(), types.Typ[types.String]) { // it has no method String
			part = s.part(made.X)
		}
		text = textPart{text.text + format[:at] + part.text, text.isConstant || part.isConstant || at > 0}
		format = format[at+2:]
	}
	if strings.Contains(format, "%") {
		return unknown
	}
	return textPart{text.text + format, text.isConstant || format != ""}
}

// reads reports whether fn, one of the readers, gives no error for the text. It is false if this is not known.
func reads(fn *ssa.Function, args []ssa.Value, text string) bool {
	number := func(i int) int {
		if k, ok := args[i].(*ssa.Const); ok && k.Value != nil {
			n, _ := constant.Int64Val(k.Value)
			return int(n)
		}
		return -1 // strconv accepts no such base or size
	}
	var err error
	switch fn.String() {
	case "encoding/json.Unmarshal":
		return json.Valid([]byte(text))
	case "encoding/hex.DecodeString":
		_, err = hex.DecodeString(text)
	case "net.ParseCIDR":
		_, _, err = net.ParseCIDR(text)
	case "net/url.Parse":
		_, err = url.Parse(text)
	case "net/url.ParseRequestURI":
		_, err = url.ParseRequestURI(text)
	case "strconv.Atoi":
		_, err = strconv.Atoi(text)
	case "strconv.ParseBool":
		_, err = strconv.ParseBool(text)
	case "strconv.ParseFloat":
		_, err = strconv.ParseFloat(text, 64)
	case "strconv.ParseInt":
		_, err = strconv.ParseInt(text, number(1), number(2))
	case "strconv.ParseUint":
		_, err = strconv.ParseUint(text, number(1), number(2))
	case "time.Parse":
		layout, ok := constantString(args[0])
		if !ok {
			return false
		}
		_, err = time.Parse(layout, text)
	case "time.ParseDuration":
		_, err = time.ParseDuration(text)
	default:
		_, isNamed := nameParams[fn.String()]
		return isNamed && text != ""
	}
	return err == nil
}
