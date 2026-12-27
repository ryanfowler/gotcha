package outcome

import (
	"encoding/hex"
	"encoding/json"
	"go/constant"
	"go/token"
	"net"
	"net/url"
	"slices"
	"strconv"
	"time"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file is about texts with a constant part. A function that reads a value from such a text possibly never succeeds:
//
//	port, err := strconv.Atoi("x" + name)

// samples are the texts for the parts that the program does not know. A text with one of them shows that a run can succeed.
var samples = []string{"", "0", "a", "127.0.0.1"}

// acceptsText reports whether fn, one of the readers, can give no error for the text in args. A text without a constant part can have each
// value.
func acceptsText(fn *ssa.Function, args []ssa.Value) bool {
	text := argument(textOf(fn), fn, args)
	if text == nil {
		return true
	}
	if _, isConstant := textWith(text, ""); !isConstant {
		return true
	}
	return slices.ContainsFunc(samples, func(sample string) bool {
		complete, _ := textWith(text, sample)
		return reads(fn, args, complete)
	})
}

// isRejected reports whether cond needs, for the result holds, the success of a call that possibly accepts no text of this form.
func isRejected(cond ssa.Value, holds bool) bool {
	cond, holds = engine.PeelNot(cond, holds)
	test, ok := errorTestOf(cond)
	if !ok || !test.isNil || holds != (test.op == token.EQL) {
		return false
	}
	call := callOf(lastValue(test.err))
	return call != nil && call.Call.StaticCallee() != nil && !acceptsText(call.Call.StaticCallee(), call.Call.Args)
}

// textWith returns the text v with the sample in the place of each part that is not constant, and whether v has a constant part.
func textWith(v ssa.Value, sample string) (text string, isConstant bool) {
	switch x := v.(type) {
	case *ssa.Const:
		return constantString(x)
	case *ssa.Convert:
		return textWith(x.X, sample)
	case *ssa.ChangeType:
		return textWith(x.X, sample)
	case *ssa.BinOp:
		if x.Op == token.ADD {
			left, first := textWith(x.X, sample)
			right, second := textWith(x.Y, sample)
			return left + right, first || second
		}
	}
	return sample, false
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
		return false
	}
	return err == nil
}
