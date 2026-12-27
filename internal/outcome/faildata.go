package outcome

import (
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// This file is about texts from outside of the program, such as the content of a file, or the answer of a server. Nobody knows such a text,
// thus a function that reads a value from it can fail:
//
//	data, err := os.ReadFile(name)
//	if err != nil {
//		return err
//	}
//	return json.Unmarshal(data, &config)

// readers are the functions of the standard library that give an error for some texts, whatever their other arguments are. The value is the
// index of the parameter with the text.
var readers = map[string]int{
	"encoding/json.Unmarshal":                  0,
	"encoding/xml.Unmarshal":                   0,
	"encoding/hex.DecodeString":                0,
	"(*encoding/base64.Encoding).DecodeString": 1,
	"crypto/x509.ParseCertificate":             0,
	"net.ParseCIDR":                            0,
	"net/url.Parse":                            0,
	"net/url.ParseRequestURI":                  0,
	"strconv.Atoi":                             0,
	"strconv.ParseBool":                        0,
	"strconv.ParseFloat":                       0,
	"strconv.ParseInt":                         0,
	"strconv.ParseUint":                        0,
	"time.Parse":                               1,
	"time.ParseDuration":                       0,
}

// textSources are the functions of the standard library whose first result is a complete text that the program did not make, if the function
// can fail: a reader of a text in the memory never fails.
var textSources = []string{
	"os.ReadFile", "io.ReadAll", "io/ioutil.ReadFile", "io/ioutil.ReadAll",
	"(*os/exec.Cmd).Output", "(*os/exec.Cmd).CombinedOutput",
}

// textIndex returns the index of the parameter with the text if fn is one of the readers, or -1.
func textIndex(fn *ssa.Function) int {
	if fromStandard(fn) {
		if i, ok := readers[fn.String()]; ok {
			return i
		}
	}
	return -1
}

// isData reports whether v, an argument of the call that the view examines, is a complete text from outside of the program that the function
// did not use before.
func (w *view) isData(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.Convert:
		return w.isData(x.X)
	case *ssa.ChangeType:
		return w.isData(x.X)
	case *ssa.Parameter:
		return !w.checked && w.asks(facts.FailureNeed{Kind: facts.NeedsData}, x) && w.isFirstUse(x)
	case *ssa.Call:
		return trimsText(x) && w.isData(x.Call.Args[0])
	case *ssa.Extract:
		call, ok := x.Tuple.(*ssa.Call)
		return ok && x.Index == 0 && engine.SSAFuncIs(call.Call.StaticCallee(), textSources...) && !readsNothing(call) &&
			w.canFail(&call.Call) && w.isFirstUse(x)
	}
	return false
}

// readsNothing reports whether the source reads from an io.LimitReader with a limit that is never positive. Its text is always empty.
func readsNothing(source *ssa.Call) bool {
	return slices.ContainsFunc(source.Call.Args, func(arg ssa.Value) bool {
		reader, ok := engine.Origin(arg).(*ssa.Call)
		if !ok || !engine.SSAFuncIs(reader.Call.StaticCallee(), "io.LimitReader") {
			return false
		}
		limit, ok := reader.Call.Args[1].(*ssa.Const)
		return ok && limit.Int64() <= 0
	})
}

// trimsText reports whether the call only removes the space around a text.
func trimsText(call *ssa.Call) bool {
	return engine.SSAFuncIs(call.Call.StaticCallee(), "strings.TrimSpace", "bytes.TrimSpace")
}

// isFirstUse reports whether no other use of the text can come before the call that the view examines. Such a use possibly examines the
// text, or changes it.
func (w *view) isFirstUse(text ssa.Value) bool {
	var call ssa.Instruction
	var others []ssa.Instruction
	var visit func(v ssa.Value)
	visit = func(v ssa.Value) {
		for _, ref := range *v.Referrers() {
			switch x := ref.(type) {
			case *ssa.DebugRef:
				continue
			case *ssa.Convert:
				visit(x)
				continue
			case *ssa.ChangeType:
				visit(x)
				continue
			case *ssa.Call:
				if trimsText(x) {
					visit(x)
					continue
				}
				if &x.Call == w.call {
					call = x
					continue
				}
			}
			others = append(others, ref)
		}
	}
	visit(text)
	if call == nil {
		return false
	}
	var from *ssa.BasicBlock // the text is a new one after this block
	if made, ok := text.(ssa.Instruction); ok {
		from = made.Block()
	}
	return !slices.ContainsFunc(others, func(use ssa.Instruction) bool {
		if use.Block() == call.Block() && engine.Dominates(use, call) {
			return true
		}
		return slices.ContainsFunc(use.Block().Succs, func(next *ssa.BasicBlock) bool {
			return next != from && reachesWithout(next, call.Block(), from)
		})
	})
}

// reachesWithout reports whether a path leads from the block start to the block end, and not through the block without.
func reachesWithout(start, end, without *ssa.BasicBlock) bool {
	seen := map[*ssa.BasicBlock]bool{without: true}
	for work := []*ssa.BasicBlock{start}; len(work) > 0; {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		if seen[b] {
			continue
		}
		if b == end {
			return true
		}
		seen[b] = true
		work = append(work, b.Succs...)
	}
	return false
}
