package outcome

import (
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// This file finds the HTTP responses whose status a server selects.

// givesResponse reports whether a server gave the response v: it is the result of a function of the standard library, of an interface, or of
// a function that gives such a response and does not examine it.
func (f *failures) givesResponse(v ssa.Value, depth int) bool {
	result, ok := v.(*ssa.Extract)
	if !ok {
		return false
	}
	call, ok := result.Tuple.(*ssa.Call)
	if !ok {
		return false
	}
	callee := call.Call.StaticCallee()
	if callee == nil || fromStandard(callee) {
		return true
	}
	if len(callee.Blocks) > 0 {
		return depth < maxStatusCalls && f.forwardsResponse(callee, result.Index, depth+1)
	}
	var fact facts.ForwardsResponse
	obj := objectOf(callee)
	return obj != nil && f.r.pass.ImportObjectFact(obj, &fact) && fact.Result == result.Index
}

// forwardsResponse reports whether each response that fn gives as its result with the index comes from a server, and fn does not examine it.
func (f *failures) forwardsResponse(fn *ssa.Function, index, depth int) bool {
	found := false
	return every(fn.Blocks, func(b *ssa.BasicBlock) bool {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || b == fn.Recover {
			return true
		}
		given := engine.ReturnedValue(ret, index)
		if engine.IsNilConst(given) {
			return true
		}
		found = true
		return f.givesResponse(given, depth)
	}) && found && !engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		if field, ok := instr.(*ssa.FieldAddr); ok && isResponse(field.X) {
			variable, ok := engine.FieldVar(field)
			return !ok || variable.Name() != "Body"
		}
		call, ok := instr.(ssa.CallInstruction)
		return ok && slices.ContainsFunc(call.Common().Args, isResponse)
	})
}

// exportResponses exports the facts about the functions that give the response of a server.
func (f *failures) exportResponses() {
	for fn := range f.ways {
		obj, ok := fn.Object().(*types.Func)
		if !ok || fn.Synthetic != "" || obj.Origin() != obj || obj.Pkg() != f.r.pass.Pkg || f.r.standard() {
			continue
		}
		for i := range fn.Signature.Results().Len() {
			if engine.TypeIs(fn.Signature.Results().At(i).Type(), "*net/http.Response") && f.forwardsResponse(fn, i, 1) {
				f.r.pass.ExportObjectFact(obj, &facts.ForwardsResponse{Result: i})
				break
			}
		}
	}
}
