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
	if _, isConstant := textWith(text, "", sourceOf); !isConstant {
		return true
	}
	return slices.ContainsFunc(samples, func(sample string) bool {
		complete, _ := textWith(text, sample, sourceOf)
		return reads(fn, args, complete)
	})
}

// textWith returns the text v with the sample in the place of each part that is not constant, and whether v has a constant part.
func textWith(v ssa.Value, sample string, sourceOf func(ssa.Value) ssa.Value) (text string, isConstant bool) {
	switch x := sourceOf(v).(type) {
	case *ssa.Const:
		if text, ok := constantString(x); ok {
			return text, true
		}
	case *ssa.Call:
		return formatWith(x, sample, sourceOf)
	case *ssa.Convert:
		return textWith(x.X, sample, sourceOf)
	case *ssa.ChangeType:
		return textWith(x.X, sample, sourceOf)
	case *ssa.BinOp:
		if x.Op == token.ADD {
			left, first := textWith(x.X, sample, sourceOf)
			right, second := textWith(x.Y, sample, sourceOf)
			return left + right, first || second
		}
	}
	return sample, false
}

// formatWith is textWith for the result of a call, which has constant parts if it is fmt.Sprintf with a constant format.
func formatWith(call *ssa.Call, sample string, sourceOf func(ssa.Value) ssa.Value) (text string, isConstant bool) {
	if !engine.SSAFuncIs(call.Call.StaticCallee(), "fmt.Sprintf") {
		return sample, false
	}
	format, _ := constantString(call.Call.Args[0])
	list, ok := call.Call.Args[1].(*ssa.Slice)
	if !ok {
		return sample, false
	}
	for _, arg := range variadicOf(list) {
		at := strings.IndexByte(format, '%')
		if at < 0 || at+1 == len(format) || !strings.Contains("sdv", format[at+1:at+2]) {
			return sample, false // a different form
		}
		part, known := sample, false
		if made, ok := arg.(*ssa.MakeInterface); ok && types.Identical(made.X.Type(), types.Typ[types.String]) { // it has no method String
			part, known = textWith(made.X, sample, sourceOf)
		}
		text, isConstant = text+format[:at]+part, isConstant || known || at > 0
		format = format[at+2:]
	}
	if strings.Contains(format, "%") {
		return sample, false
	}
	return text + format, isConstant || format != ""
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
