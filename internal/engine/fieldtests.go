package engine

import (
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"maps"
	"slices"
	"strconv"

	"golang.org/x/tools/go/ssa"
)

// FieldTests holds the results of the tests of fields and of package variables that code needs to run, such as
// h.mode == 1. The key names the field or the variable. The tests of a field are in order.
type FieldTests map[string][]string

// TestsBefore returns the tests of fields that lead to instr in its function, without those of
// the field that instr itself loads or stores. A function of the package can also make the test, or give the value for it.
func (p *Program) TestsBefore(instr ssa.Instruction) FieldTests {
	b := instr.Block()
	if b == nil {
		return nil
	}
	Work(b.Parent(), 1)
	bt := p.blockTests(b)
	if len(bt) == 0 {
		return nil
	}
	used := ""
	switch x := instr.(type) {
	case *ssa.UnOp:
		used = testedPlace(x)
	case *ssa.Store:
		used = placeName(x.Addr)
	}
	tests := make(FieldTests, len(bt))
	for place, all := range bt {
		if place != used {
			tests[place] = slices.Clone(all)
		}
	}
	if len(tests) == 0 {
		return nil
	}
	return tests
}

func (p *Program) blockTests(b *ssa.BasicBlock) FieldTests {
	if b == nil {
		return nil
	}
	if known, ok := p.fieldTests.Load(b); ok {
		return known.(FieldTests)
	}
	var parent FieldTests
	if idom := b.Idom(); idom != nil && idom != b {
		parent = p.blockTests(idom)
	}
	var added FieldTests
	if branch, holds := entryCondition(b); branch != nil {
		visitNecessary(branch, holds, func(br *ssa.If, h bool) {
			add := func(place, test string) {
				if place == "" {
					return
				}
				if added == nil {
					added = make(FieldTests)
				}
				added[place] = append(added[place], test)
			}
			cond, h := returnedTest(br.Cond, h)
			value := returnedValue(testedValue(cond))
			if place := testedPlace(value); place != "" {
				add(place, testText(cond, h))
			} else if call, ok := value.(*ssa.Call); ok {
				// The test depends on each place that the function reads.
				places := p.placesRead(FuncValue(call.Call.Value), maxGetters)
				if len(places) == 0 {
					return
				}
				test := call.String() + testText(cond, h)
				for _, place := range places {
					add(place, test)
				}
			}
		})
	}
	res := parent
	if len(added) > 0 {
		res = make(FieldTests, len(parent)+len(added))
		for place, all := range parent {
			res[place] = all
		}
		for place, all := range added {
			merged := append(slices.Clone(res[place]), all...)
			slices.Sort(merged)
			res[place] = slices.Compact(merged)
		}
	}
	p.fieldTests.Store(b, res)
	return res
}

// visitNecessary visits branch and the conditions around the only assignment that gives a variable the value that a condition needs:
//
//	size := 0
//	if h.on {
//		size = len(h.name)
//	}
//	if size > 0 { // also needs h.on
func visitNecessary(branch *ssa.If, holds bool, visit func(branch *ssa.If, holds bool)) {
	var seen []*ssa.Phi
	var visitAll func(branch *ssa.If, holds bool)
	visitAll = func(branch *ssa.If, holds bool) {
		visit(branch, holds)
		cond, holds := PeelNot(branch.Cond, holds)
		x, ok := testedValue(cond).(*ssa.Phi)
		if !ok || slices.Contains(seen, x) {
			return
		}
		seen = append(seen, x)
		var from *ssa.BasicBlock
		for i, edge := range x.Edges {
			if k, ok := edge.(*ssa.Const); ok && excludes(cond, k, holds) {
				continue
			}
			if from != nil {
				return
			}
			from = x.Block().Preds[i]
		}
		if from == nil || x.Block().Dominates(from) {
			return
		}
		end := lastInstr(from)
		if last, ok := end.(*ssa.If); ok && from.Succs[0] != from.Succs[1] {
			visitAll(last, from.Succs[0] == x.Block())
		}
		Conditions(end, visitAll)
	}
	visitAll(branch, holds)
}

// excludes reports whether cond does not have the result holds if the value that it tests is k.
func excludes(cond ssa.Value, k *ssa.Const, holds bool) bool {
	compared, ok := cond.(*ssa.BinOp)
	if !ok {
		return k.Value != nil && k.Value.Kind() == constant.Bool && constant.BoolVal(k.Value) != holds
	}
	x, isConst := compared.X.(*ssa.Const)
	y := k
	if !isConst {
		x = k
		if y, isConst = compared.Y.(*ssa.Const); !isConst {
			return false
		}
	}
	switch {
	case x.IsNil() && y.IsNil():
		return (compared.Op == token.EQL) != holds
	case x.Value == nil || y.Value == nil || x.Value.Kind() != y.Value.Kind():
		return false
	}
	return constant.Compare(x.Value, compared.Op, y.Value) != holds
}

// maxGetters is the number of calls through which TestsBefore follows a value.
const maxGetters = 3

// testedValue returns the value that cond compares with a different one, or cond.
func testedValue(cond ssa.Value) ssa.Value {
	compared, ok := cond.(*ssa.BinOp)
	if !ok {
		return cond
	}
	if _, isSecond := compared.X.(*ssa.Const); isSecond {
		return compared.Y
	}
	return compared.X
}

// testText returns the text of the comparison of the value that testedValue returns, with the result holds.
func testText(cond ssa.Value, holds bool) string {
	text := ""
	if compared, ok := cond.(*ssa.BinOp); ok {
		if _, isSecond := compared.X.(*ssa.Const); isSecond {
			text = compared.X.String() + compared.Op.String()
		} else {
			text = compared.Op.String() + compared.Y.String()
		}
	}
	return text + " " + strconv.FormatBool(holds)
}

// returnedTest is PeelNot for a condition that a function of the package possibly calculates in one expression without its parameters.
func returnedTest(cond ssa.Value, holds bool) (ssa.Value, bool) {
	for range maxGetters {
		cond, holds = PeelNot(cond, holds)
		result, ok := expressionOf(cond)
		if !ok {
			break
		}
		if testedValue(result) != result && usesParameter(result) {
			break
		}
		cond = result
	}
	return PeelNot(cond, holds)
}

// returnedValue returns the field or the variable whose value v gets from functions that only return it, or v.
func returnedValue(v ssa.Value) ssa.Value {
	result := v
	for range maxGetters {
		next, ok := expressionOf(result)
		if !ok {
			break
		}
		if result = next; testedPlace(result) != "" {
			return result
		}
	}
	return v
}

func usesParameter(compared ssa.Value) bool {
	x, ok := compared.(*ssa.BinOp)
	if !ok {
		return false
	}
	_, first := x.X.(*ssa.Parameter)
	_, second := x.Y.(*ssa.Parameter)
	return first || second
}

// expressionOf returns the only result of the function that v calls, if the function has only one block and no known effect on the
// choice of the result.
func expressionOf(v ssa.Value) (ssa.Value, bool) {
	call, ok := v.(*ssa.Call)
	if !ok {
		return nil, false
	}
	callee := FuncValue(call.Call.Value)
	if callee == nil || len(callee.Blocks) != 1 {
		return nil, false
	}
	ret, ok := lastInstr(callee.Blocks[0]).(*ssa.Return)
	if !ok || len(ret.Results) != 1 {
		return nil, false
	}
	return ret.Results[0], true
}

// placesRead returns the names of the fields and the variables that fn reads, in order. depth limits the calls through which it looks.
func (p *Program) placesRead(fn *ssa.Function, depth int) []string {
	if fn == nil || depth == 0 || len(fn.Blocks) == 0 {
		return nil
	}
	key := readsKey{fn, depth}
	if known, ok := p.reads.Load(key); ok {
		return known.([]string)
	}
	var places []string
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.UnOp:
				if place := placeName(x.X); place != "" && x.Op == token.MUL {
					places = append(places, place)
				}
			case *ssa.Call:
				if place := testedPlace(x); place != "" {
					places = append(places, place)
				}
				places = append(places, p.placesRead(FuncValue(x.Call.Value), depth-1)...)
			}
		}
	}
	slices.Sort(places)
	places = slices.Clip(slices.Compact(places))
	p.reads.Store(key, places)
	return places
}

type readsKey struct {
	fn    *ssa.Function
	depth int
}

// testedPlace returns the name of the field or the package variable that v loads, also with sync/atomic, or "".
func testedPlace(v ssa.Value) string {
	switch x := v.(type) {
	case *ssa.UnOp:
		return placeName(x.X)
	case *ssa.Call:
		if !x.Call.IsInvoke() && len(x.Call.Args) == 1 && len(blocksOf(x.Call.StaticCallee())) == 0 {
			return placeName(x.Call.Args[0]) // (*atomic.Bool).Load
		}
	}
	return ""
}

func blocksOf(fn *ssa.Function) []*ssa.BasicBlock {
	if fn == nil {
		return nil
	}
	return fn.Blocks
}

func placeName(addr ssa.Value) string {
	switch x := addr.(type) {
	case *ssa.FieldAddr:
		if key, ok := ResolveFieldKey(x); ok {
			return key.PkgPath + "." + key.String()
		}
	case *ssa.Global:
		if x.Object() != nil && x.Pkg != nil {
			return x.Pkg.Pkg.Path() + "." + x.Name()
		}
	}
	return ""
}

// PlacesSet returns the names of the fields and the package variables, as in FieldTests, to which fn possibly gives a value, in
// order. Each use of the address counts, apart from a load. A new channel does not count: a test of it asks if other code closed it.
func PlacesSet(fn *ssa.Function) []string {
	var places []string
	note := func(addr ssa.Value, use ssa.Instruction) {
		switch x := use.(type) {
		case *ssa.DebugRef, *ssa.UnOp, *ssa.FieldAddr, *ssa.IndexAddr:
			return
		case *ssa.Store:
			if _, isNew := x.Val.(*ssa.MakeChan); isNew && x.Addr == addr {
				return
			}
		case *ssa.Call:
			if testedPlace(x) != "" && CalledName(x.Common()) == "Load" {
				return
			}
		}
		if place := placeName(addr); place != "" {
			places = append(places, place)
		}
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if field, ok := instr.(*ssa.FieldAddr); ok {
				for _, use := range *field.Referrers() {
					note(field, use)
				}
			}
			for _, op := range instr.Operands(nil) {
				if g, ok := (*op).(*ssa.Global); ok {
					note(g, instr)
				}
			}
			if store, ok := instr.(*ssa.Store); ok {
				places = append(places, fieldsOf(store.Val.Type())...)
			}
		}
	}
	slices.Sort(places)
	return slices.Compact(places)
}

// fieldsOf returns the names of the fields that a store of a struct of the type t changes.
func fieldsOf(t types.Type) []string {
	named, ok := types.Unalias(t).(*types.Named)
	if !ok || named.Obj().Pkg() == nil {
		return nil
	}
	st, ok := named.Underlying().(*types.Struct)
	if !ok {
		return nil
	}
	var names []string
	for field := range st.Fields() {
		names = append(names, named.Obj().Pkg().Path()+"."+named.Obj().Name()+"."+field.Name())
	}
	return names
}

// With returns the tests of both t and o.
func (t FieldTests) With(o FieldTests) FieldTests {
	if len(o) == 0 {
		return t
	}
	if len(t) == 0 {
		return o
	}
	out := maps.Clone(o)
	for key, tests := range t {
		all := slices.Concat(tests, o[key])
		slices.Sort(all)
		out[key] = slices.Compact(all)
	}
	return out
}

// Differ reports whether t and o need different results of the tests of one field. Possibly
// the field then never has a value for both.
func (t FieldTests) Differ(o FieldTests) bool {
	for key, tests := range t {
		if others, ok := o[key]; ok && !slices.Equal(tests, others) {
			return true
		}
	}
	return false
}

// Equal reports whether t and o have the same results of the same tests.
func (t FieldTests) Equal(o FieldTests) bool {
	return maps.EqualFunc(t, o, slices.Equal[[]string])
}

// NilField returns the address of the field that must be nil for cond to have the result holds.
func NilField(cond ssa.Value, holds bool) (*ssa.FieldAddr, bool) {
	cond, holds = PeelNot(cond, holds)
	cmp, ok := cond.(*ssa.BinOp)
	if !ok || !(cmp.Op == token.EQL && holds || cmp.Op == token.NEQ && !holds) {
		return nil, false
	}
	value := cmp.X
	if IsNilConst(value) {
		value = cmp.Y
	} else if !IsNilConst(cmp.Y) {
		return nil, false
	}
	var addr ssa.Value
	switch x := value.(type) {
	case *ssa.UnOp:
		addr = x.X
	case *ssa.Call:
		if m := CalleeOf(&x.Call); m != nil && m.Pkg() != nil && m.Pkg().Path() == "sync/atomic" && m.Name() == "Load" {
			addr = x.Call.Args[0] // (*atomic.Pointer[T]).Load
		}
	}
	field, ok := addr.(*ssa.FieldAddr)
	return field, ok
}

// VariableTests is TestsBefore for the local variables and the parameters of the functions around instr. In arguments, the caller can give
// the values of parameters. The key names a variable only in this process. If isChanging returns true for a value, its test does not count.
func VariableTests(instr ssa.Instruction, arguments map[*ssa.Parameter]ssa.Value, isChanging func(v ssa.Value) bool) FieldTests {
	resolve := func(v ssa.Value) ssa.Value {
		for range maxGetters * 4 {
			var next ssa.Value
			switch x := v.(type) {
			case *ssa.FreeVar:
				next, _ = CapturedValue(x)
			case *ssa.Parameter:
				next = arguments[x]
			case *ssa.UnOp:
				if x.Op != token.MUL {
					return v
				}
				switch x.X.(type) {
				case *ssa.Alloc, *ssa.FreeVar:
				default:
					return v
				}
				var ok bool
				if next, ok = SoleValue(x.X); !ok {
					variable, _ := Variable(x.X)
					if variable == nil {
						return v
					}
					return variable
				}
			}
			if next == nil {
				return v
			}
			v = next
		}
		return v
	}
	var tests FieldTests
	Conditions(instr, func(branch *ssa.If, holds bool) {
		cond := branch.Cond
		for range maxGetters {
			cond, holds = PeelNot(cond, holds)
			next := resolve(cond)
			if next == cond {
				break
			}
			cond = next
		}
		value := resolve(testedValue(cond))
		if isConst(value) || isChanging(value) {
			return
		}
		tests = tests.With(FieldTests{fmt.Sprintf("%p", value): {testText(cond, holds)}})
	})
	return tests
}

func isConst(v ssa.Value) bool {
	_, ok := v.(*ssa.Const)
	return ok
}
