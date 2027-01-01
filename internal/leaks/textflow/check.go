package textflow

import (
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
)

// minText is the smallest length of a text that can be dangerous. A shorter one has no place for other SQL or a path.
const minText = 4

// A decision is an if statement that decides whether a block runs. The block needs the result holds.
type decision struct {
	branch *ssa.If
	holds  bool
}

// decisionsOf returns the decisions about b: one step leads to b in each run, and the other step can end the function, or
// come back to the statement, without b.
func (f *Flow) decisionsOf(b *ssa.BasicBlock) (all []decision) {
	if known, ok := f.decisions[b]; ok {
		return known
	}
	blocks := b.Parent().Blocks
	engine.Work(b.Parent(), len(blocks))
	// avoids has the blocks from which a run can come to the end of the function without b.
	avoids, leads := make([]bool, len(blocks)), make([]bool, len(blocks))
	var work []*ssa.BasicBlock
	for _, end := range blocks {
		if len(end.Succs) == 0 && end != b {
			avoids[end.Index] = true
			work = append(work, end)
		}
	}
	back := func(reached []bool) {
		for len(work) > 0 {
			next := work[len(work)-1]
			work = work[:len(work)-1]
			for _, pred := range next.Preds {
				if !reached[pred.Index] && pred != b {
					reached[pred.Index] = true
					work = append(work, pred)
				}
			}
		}
	}
	back(avoids)
	work = append(work, b)
	back(leads)
	surely := func(succ *ssa.BasicBlock) bool { return succ == b || leads[succ.Index] && !avoids[succ.Index] }
	for _, from := range blocks {
		if branch, ok := from.Instrs[len(from.Instrs)-1].(*ssa.If); ok && surely(from.Succs[0]) != surely(from.Succs[1]) {
			all = append(all, decision{branch, surely(from.Succs[0])})
		}
	}
	f.decisions[b] = all
	return all
}

// allDecisionsOf returns the decisions about b, and those about the blocks of these decisions, and so on.
func (f *Flow) allDecisionsOf(b *ssa.BasicBlock) (all []decision) {
	seen := map[*ssa.BasicBlock]bool{b: true}
	for work := []*ssa.BasicBlock{b}; len(work) > 0; {
		next := work[len(work)-1]
		work = work[:len(work)-1]
		for _, d := range f.decisionsOf(next) {
			all = append(all, d)
			if from := d.branch.Block(); !seen[from] {
				seen[from] = true
				work = append(work, from)
			}
		}
	}
	return all
}

// A check finds the code that can refuse the text of an origin.
type check struct {
	origin   Origin
	isBefore func(ssa.Instruction) bool // reports whether an instruction can run before the last step, which uses the text
	seen     map[visit]bool             // the places that depends already examined
	inPhi    map[*ssa.Phi]bool          // the values that limits examines now
	inBranch map[*ssa.If]bool           // the statements that examines examines now
	values   int                        // the number of values that depends and limits examined
}

// IsFree reports whether a client can select each text, or each text apart from some known ones, and it gets to the end of
// the way. This is false if a condition on the way possibly depends on the text.
func (o Origin) IsFree() bool {
	last := o.steps
	for last.next != nil {
		last = last.next
	}
	before := engine.Before(last.instr)
	isBefore := func(instr ssa.Instruction) bool { return instr.Parent() != last.instr.Parent() || before(instr) }
	c := &check{origin: o, isBefore: isBefore, inPhi: make(map[*ssa.Phi]bool), inBranch: make(map[*ssa.If]bool)}
	examined := make(map[decision]bool)
	refuses := func(d decision) bool {
		if examined[d] {
			return false
		}
		examined[d] = true
		return c.limits(d.branch.Cond, d.holds)
	}
	for step := o.steps; step != nil; step = step.next {
		if step.avoid {
			for _, d := range o.flow.decisionsOf(step.instr.Block()) {
				if refuses(decision{d.branch, !d.holds}) {
					return false
				}
			}
			continue
		}
		if d, ok := edgeDecision(step.instr.Block(), step.to); ok && refuses(d) || slices.ContainsFunc(o.flow.allDecisionsOf(step.instr.Block()), refuses) {
			return false
		}
		if step.next == nil && c.stopsBefore(step.instr) {
			return false
		}
	}
	return true
}

// edgeDecision returns the decision for the step from the block from to the block to, if from ends with an if statement.
func edgeDecision(from, to *ssa.BasicBlock) (d decision, ok bool) {
	branch, ok := from.Instrs[len(from.Instrs)-1].(*ssa.If)
	if !ok || to == nil || from.Succs[0] == from.Succs[1] {
		return decision{}, false
	}
	return decision{branch, from.Succs[0] == to}, true
}

// stopsBefore reports whether a function that possibly panics gets the text before the instruction at runs.
func (c *check) stopsBefore(at ssa.Instruction) bool {
	return engine.AnyInstr(at.Parent(), func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if !ok || call == at || call.Call.Signature().Results().Len() > 0 {
			return false
		}
		fn := call.Call.StaticCallee()
		return fn != nil && fn.Pkg == at.Parent().Pkg && engine.AnyInstr(fn, func(instr ssa.Instruction) bool { _, ok := instr.(*ssa.Panic); return ok }) &&
			engine.Dominates(call, at) && c.anyDepends(call.Call.Args)
	})
}

// limits reports whether the condition cond with the result holds possibly excludes texts that a client wants to send. It is
// false if the condition excludes only some known texts, such as the empty one, or examines only a part of the text.
func (c *check) limits(cond ssa.Value, holds bool) bool {
	if c.values++; c.values > maxValues {
		return true // not known
	}
	switch x := cond.(type) {
	case *ssa.Const:
		return false
	case *ssa.UnOp:
		if x.Op == token.NOT {
			return c.limits(x.X, !holds)
		}
	case *ssa.BinOp:
		return c.limitsCompared(x, holds)
	case *ssa.Phi:
		return c.limitsPhi(x, holds)
	case *ssa.Extract:
		switch tuple := x.Tuple.(type) {
		case *ssa.Next, *ssa.TypeAssert:
			return false
		case *ssa.Lookup:
			return c.depends(tuple.Index, "")
		case *ssa.Call:
			if c.isStep(tuple) || x.Index == 1 && cutsPart.HasFunc(engine.CalleeOf(&tuple.Call)) && c.permits(tuple, holds) {
				return false // the call gives the text only with this result, or it examines only a part
			}
		}
	case *ssa.Call:
		if callee := engine.CalleeOf(&x.Call); (testsPart.HasFunc(callee) || holds && engine.FuncIs(callee, "strings.Contains")) && c.permits(x, holds) {
			return false
		}
	}
	return c.dependsNew(cond)
}

// permits reports whether a client can still select the text if test, which looks for a constant part in the text, has the result holds.
func (c *check) permits(test *ssa.Call, holds bool) bool {
	part, ok := inspect.StringConst(test.Call.Args[1])
	return ok && c.isText(test.Call.Args[0]) && !(c.origin.inHost && holds && c.limitsHost(engine.CalleeOf(&test.Call), test.Call.Args[0], part))
}

// limitsCompared is limits for a comparison.
func (c *check) limitsCompared(x *ssa.BinOp, holds bool) bool {
	if x.Op != token.EQL && x.Op != token.NEQ {
		return !c.isLength(x.X) && !c.isLength(x.Y) && c.dependsNew(x)
	}
	equal := (x.Op == token.EQL) == holds
	for _, sides := range [][2]ssa.Value{{x.X, x.Y}, {x.Y, x.X}} {
		if !inspect.IsConst(sides[1]) {
			continue
		}
		if number, ok := inspect.IntConst(sides[1]); ok && c.isLength(sides[0]) && (!equal || number >= minText || number > 0 && !isTextLength(sides[0])) {
			return false
		}
		if engine.IsNilConst(sides[1]) {
			switch from := sides[0].(type) {
			case *ssa.Extract:
				if call, ok := from.Tuple.(*ssa.Call); ok && c.isStep(call) {
					return false
				}
			case *ssa.Call:
				if c.isStep(from) {
					return false
				}
			}
		} else if !equal && c.isText(sides[0]) {
			return false
		}
	}
	return c.dependsNew(x)
}

// limitsPhi is limits for a value that depends on the way to it, as in found := false; for ... { if a == text { found = true } }.
func (c *check) limitsPhi(x *ssa.Phi, holds bool) bool {
	if c.inPhi[x] {
		return true // this way gives no new value
	}
	c.inPhi[x] = true
	defer delete(c.inPhi, x)
	for i, edge := range x.Edges {
		if value, ok := edge.(*ssa.Const); ok && engine.IsTrue(value) != holds {
			continue
		}
		if !c.limits(edge, holds) && !c.edgeLimits(x, i, func(d decision) bool { return c.limits(d.branch.Cond, d.holds) }) {
			return false
		}
	}
	return true
}

// edgeLimits reports whether limits is true for a decision about the step to x that gives it the value with the index i.
func (c *check) edgeLimits(x *ssa.Phi, i int, limits func(decision) bool) bool {
	pred := x.Block().Preds[i]
	if d, ok := edgeDecision(pred, x.Block()); ok && limits(d) {
		return true
	}
	return slices.ContainsFunc(c.origin.flow.decisionsOf(pred), limits)
}

// examines reports whether the two results of d tell something about the text, as in !valid(text), and not as in text == "". A value that
// the code sets only after one of the results then also depends on the text.
func (c *check) examines(d decision) bool {
	if c.inBranch[d.branch] {
		return false // this way gives nothing new
	}
	c.inBranch[d.branch] = true
	defer delete(c.inBranch, d.branch)
	return c.limits(d.branch.Cond, true) && c.limits(d.branch.Cond, false)
}

// isLength reports whether v is the length of a text or a list, which tells nothing about the characters of the text.
func (c *check) isLength(v ssa.Value) bool {
	call, ok := inspect.Unconverted(v).(*ssa.Call)
	return ok && inspect.IsBuiltin(&call.Call, "len") && (isTextLength(call) || !c.isReport(call.Call.Args[0], make(map[ssa.Value]bool)))
}

// isTextLength reports whether v, the result of len, is the length of a text.
func isTextLength(v ssa.Value) bool {
	return inspect.IsString(inspect.Unconverted(v).(*ssa.Call).Call.Args[0].Type())
}

// isReport reports whether the list or map v possibly gets elements only if a condition finds something in the text, as in
// if !valid(text) { problems = append(problems, "...") }.
func (c *check) isReport(v ssa.Value, seen map[ssa.Value]bool) bool {
	if seen[v] {
		return false
	}
	seen[v] = true
	switch x := v.(type) {
	case *ssa.Phi:
		for i, edge := range x.Edges {
			if c.edgeLimits(x, i, c.examines) || c.isReport(edge, seen) {
				return true
			}
		}
	case *ssa.Call:
		return inspect.IsBuiltin(&x.Call, "append") && c.isReport(x.Call.Args[0], seen)
	case *ssa.MakeMap:
		return slices.ContainsFunc(*x.Referrers(), func(ref ssa.Instruction) bool {
			update, ok := ref.(*ssa.MapUpdate)
			return ok && c.isBefore(update) && c.isExamined(update)
		})
	case *ssa.UnOp:
		return !c.isTextAt(x, elementPath)
	}
	return false
}

// isExamined reports whether at runs only after a condition that examines the text.
func (c *check) isExamined(at ssa.Instruction) bool {
	return slices.ContainsFunc(c.origin.flow.decisionsOf(at.Block()), c.examines)
}

// isStep reports whether the text comes through call.
func (c *check) isStep(call *ssa.Call) bool {
	for step := c.origin.steps; step != nil; step = step.next {
		if step.instr == ssa.Instruction(call) {
			return step.next != nil // the last step uses the text
		}
	}
	return false
}

// limitsHost reports whether the result true of test, a function of the package strings, permits only some hosts. text contains the
// text of the client, and part is the second argument.
func (c *check) limitsHost(test *types.Func, text ssa.Value, part string) bool {
	switch test.Name() {
	case "HasPrefix", "CutPrefix":
		if _, host, ok := strings.Cut(part, "://"); ok {
			return strings.ContainsAny(host, "/?#") // https://example.com is also the start of https://example.com.evil.example
		}
		return !strings.HasPrefix("https://", part) && !strings.HasPrefix("http://", part)
	case "HasSuffix", "CutSuffix":
		at, ok := text.(ssa.Instruction)
		return ok && text != c.origin.source && slices.ContainsFunc(c.origin.flow.OriginsOf(text, "", at), Origin.isChanged)
	}
	return false // the part can be in the path
}

// isText reports whether v contains the text itself.
func (c *check) isText(v ssa.Value) bool { return c.isTextAt(v, "") }

// isTextAt is isText for the value at path in v.
func (c *check) isTextAt(v ssa.Value, path Path) bool {
	if v == c.origin.source {
		return true
	}
	at, ok := v.(ssa.Instruction)
	if !ok || c.values > maxValues {
		return false
	}
	found := c.origin.flow.search(v, path, at)
	c.values += len(found.seen)
	return slices.ContainsFunc(found.origins, func(o Origin) bool { return c.isSame(o.source) && o.path.overlaps(c.origin.path) })
}

// isSame reports whether v is the source of the text, or a call that possibly gives the same text.
func (c *check) isSame(v ssa.Value) bool {
	_, isCall := v.(*ssa.Call)
	return v == c.origin.source || isCall && isSameText(v, c.origin.source)
}

// isSameText reports whether a and b are the same value, or possibly get the same value from two equal calls or reads.
func isSameText(a, b ssa.Value) bool { return isSameSeen(a, b, make(map[[2]ssa.Value]bool)) }

// isSameSeen is isSameText. seen has the pairs that the search already compared. The first difference ends the search, so they are the same.
func isSameSeen(a, b ssa.Value, seen map[[2]ssa.Value]bool) bool {
	a, b = engine.Origin(a), engine.Origin(b)
	pair := [2]ssa.Value{a, b}
	if a == b || seen[pair] || isElement(a) || isElement(b) || engine.SameAddress(a, b) {
		return true
	}
	seen[pair] = true
	switch x := a.(type) {
	case *ssa.Const:
		y, ok := b.(*ssa.Const)
		return ok && elementAt(x) == elementAt(y)
	case *ssa.BinOp:
		y, ok := b.(*ssa.BinOp)
		return ok && x.Op == y.Op && isSameSeen(x.X, y.X, seen) && isSameSeen(x.Y, y.Y, seen)
	case *ssa.Call:
		y, ok := b.(*ssa.Call)
		return ok && engine.CalleeOf(&x.Call) != nil && inspect.CalleeName(x) == inspect.CalleeName(y) && isSameSeen(x.Call.Value, y.Call.Value, seen) &&
			slices.EqualFunc(x.Call.Args, y.Call.Args, func(a, b ssa.Value) bool { return isSameSeen(a, b, seen) })
	}
	return false
}

// isElement reports whether v is possibly each element of a list, as in for _, key := range keys { r.FormValue(key) }.
func isElement(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.Phi, *ssa.Extract, *ssa.Lookup:
		return true
	case *ssa.UnOp:
		_, ok := x.X.(*ssa.IndexAddr)
		return ok
	}
	return false
}

func (c *check) anyDepends(values []ssa.Value) bool {
	return slices.ContainsFunc(values, func(v ssa.Value) bool { return c.depends(v, "") })
}

// dependsNew is depends for the start of a new search.
func (c *check) dependsNew(v ssa.Value) bool {
	seen := c.seen
	c.seen = make(map[visit]bool)
	defer func() { c.seen = seen }()
	return c.depends(v, "")
}

// depends reports whether the text possibly has an effect on the value at path in v.
func (c *check) depends(v ssa.Value, path Path) bool {
	if c.isSame(v) {
		return path.overlaps(c.origin.path)
	}
	place := visit{v, path}
	if v == nil || c.seen[place] {
		return false
	}
	if c.values++; c.values > maxValues || path.isTooLong() {
		return true // not known
	}
	if c.seen == nil {
		c.seen = make(map[visit]bool)
	}
	c.seen[place] = true
	engine.Work(v.Parent(), 1)
	switch x := v.(type) {
	case *ssa.Parameter, *ssa.Alloc, *ssa.MakeMap, *ssa.MakeSlice:
		return c.isStored(v, path, 0)
	case *ssa.FreeVar:
		bound, ok := engine.CapturedValue(x)
		return ok && c.depends(bound, path)
	case *ssa.UnOp:
		return c.depends(x.X, path)
	case *ssa.FieldAddr:
		return c.depends(x.X, fieldPath(x.X.Type(), x.Field)+path)
	case *ssa.Field:
		return c.depends(x.X, fieldPath(x.X.Type(), x.Field)+path)
	case *ssa.IndexAddr:
		return c.dependsElement(x.X, x.Index, path)
	case *ssa.Index:
		return c.dependsElement(x.X, x.Index, path)
	case *ssa.Lookup:
		return c.dependsElement(x.X, x.Index, path)
	case *ssa.Slice:
		return c.depends(x.X, path.inPartOf(x.Low))
	case *ssa.Phi:
		for i, edge := range x.Edges {
			if c.depends(edge, path) || c.edgeLimits(x, i, c.examines) {
				return true
			}
		}
		return false
	case *ssa.Extract:
		if next, ok := x.Tuple.(*ssa.Next); ok {
			loop, ok := next.Iter.(*ssa.Range)
			return ok && c.depends(loop.X, map[int]Path{0: "", 1: keyPath, 2: elementPath}[x.Index]+path)
		}
		return c.depends(x.Tuple, path)
	case *ssa.Call:
		return c.dependsCall(x, path)
	case ssa.Instruction:
		return slices.ContainsFunc(x.Operands(nil), func(operand *ssa.Value) bool { return *operand != nil && c.depends(*operand, "") })
	}
	return false
}

// dependsElement is depends for the element of list with the given index.
func (c *check) dependsElement(list, index ssa.Value, path Path) bool {
	return c.depends(list, elementAt(index)+path) || c.depends(index, "")
}

// dependsCall is depends for the result of call.
func (c *check) dependsCall(call *ssa.Call, path Path) bool {
	for step := c.origin.steps; step != nil; step = step.next {
		if step.instr == ssa.Instruction(call) && step.part.isOtherElement(path) {
			return false // two elements are two parts of a text, and a client can select each of them
		}
	}
	callee := engine.CalleeOf(&call.Call)
	switch {
	case GivesText.HasFunc(callee):
		return false // a different text
	case c.origin.inHost && (engine.FuncIs(callee, "(*net/url.URL).IsAbs", "(*net/url.URL).Port") || parsesURL.HasFunc(callee) && path != "" && path != hostPath):
		return false // a different part of the URL, such as the scheme
	case inspect.IsBuiltin(&call.Call, "append"):
		inList, inAdded := path.inAppend(call.Call.Args[0])
		return c.depends(call.Call.Args[0], inList) || c.depends(call.Call.Args[1], inAdded)
	case readsBuilt.HasFunc(callee):
		return c.depends(call.Call.Args[0], builtPath)
	}
	for i, arg := range call.Call.Args {
		if slices.ContainsFunc(c.origin.flow.partsOf(callee, i), func(part string) bool { return c.depends(arg, Path(part)) }) {
			return true
		}
	}
	return c.depends(call.Call.Value, "")
}

// isStored reports whether the text possibly has an effect on a value that the function stores at path in the variable
// with the given address.
func (c *check) isStored(addr ssa.Value, path Path, depth int) bool {
	if addr.Referrers() == nil || depth == inspect.MaxTextSteps {
		return false
	}
	part := func(at ssa.Value, first Path) bool {
		rest, ok := path.within(first)
		return (ok || path == "") && c.isStored(at, rest, depth+1)
	}
	gets := func(call *ssa.Call, arg ssa.Value) bool { // as in row.Scan(&id) and db.First(&user, name)
		// The call that gives the text, as in c.Bind(&input), does not store it in c.
		return call != nil && !c.isStep(call) && slices.ContainsFunc(append([]ssa.Value{call.Call.Value}, inspect.ArgsOf(&call.Call)...), func(other ssa.Value) bool {
			return other != arg && other != addr && c.depends(other, "")
		})
	}
	return slices.ContainsFunc(*addr.Referrers(), func(ref ssa.Instruction) bool {
		switch ref.(type) {
		case *ssa.Store, *ssa.MapUpdate, *ssa.Call:
			if !c.isBefore(ref) {
				return false
			}
		}
		switch x := ref.(type) {
		case *ssa.Store:
			return x.Addr == addr && (c.depends(x.Val, path) || c.isExamined(x))
		case *ssa.FieldAddr:
			return part(x, fieldPath(x.X.Type(), x.Field))
		case *ssa.IndexAddr:
			return x.X == addr && part(x, elementAt(x.Index))
		case *ssa.MapUpdate:
			return x.Map == addr && !path.isOtherElement(elementAt(x.Key)) && (c.depends(x.Value, "") || c.depends(x.Key, "") || c.isExamined(x))
		case *ssa.Call:
			if path == builtPath && writesBuilt.HasFunc(engine.CalleeOf(&x.Call)) {
				return c.depends(x.Call.Args[1], "")
			}
			return isAddress(addr) && gets(x, addr)
		case *ssa.MakeInterface:
			return isAddress(addr) && slices.ContainsFunc(*x.Referrers(), func(use ssa.Instruction) bool {
				call, ok := use.(*ssa.Call)
				if !ok {
					call = inspect.VariadicCall(use)
				}
				return gets(call, x)
			})
		}
		return false
	})
}

func isAddress(v ssa.Value) bool {
	_, ok := v.Type().Underlying().(*types.Pointer)
	return ok
}
