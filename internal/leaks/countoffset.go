package leaks

import (
	"go/constant"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	countsRows = regexp.MustCompile(`^\(\*(gorm\.io|github\.com/jinzhu)/gorm\.DB\)\.Count$`)
	// copiesQuery matches the methods that give a copy of the query, so that later conditions do not change the original.
	copiesQuery = regexp.MustCompile(`^\(\*gorm\.io/gorm\.DB\)\.(Session|WithContext|Debug|Begin)$`)
)

const gormV2 = "(*gorm.io/gorm.DB)."

// checkCounts reports the counts of gorm that run with the offset of a page:
//
//	db.Offset(offset).Limit(10).Find(&users).Count(&total)
//
//	q := db.Model(&User{}).Where("active = ?", true)
//	q.Offset(offset).Limit(10).Find(&users) // changes q in gorm v2
//	q.Count(&total)
//
// The database gives one row for a count, and the offset skips it.
func (c *checker) checkCounts() {
	c.eachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		if !countsRows.MatchString(name) || !readsTotal(call) {
			return
		}
		offset := offsetBefore(call.Call.Args[0], call, strings.HasPrefix(name, gormV2), make(map[ssa.Value]bool))
		if offset == nil || anyInstr(fn, func(instr ssa.Instruction) bool {
			return groupsRows(instr) && canFollow(instr, call) || removesOffset(instr) && canFollow(offset, instr) && canFollow(instr, call)
		}) {
			return
		}
		c.emit(fn, report.RuleCountAfterOffset, call.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
			"the count is wrong on each page after the first page",
			"the count keeps the offset from "+c.at(offset.Pos())+", which skips the only row of the result, so the total is wrong on each page after the first page; call Count before Offset",
			[]report.Evidence{
				{Pos: offset.Pos(), Label: "the query gets the offset here"},
				{Pos: call.Pos(), Label: "the count runs with this offset", Kind: report.StepConflict},
			})
	})
}

// readsTotal reports whether the function can read the total of count, before a later statement replaces it.
func readsTotal(count *ssa.Call) bool {
	total, ok := argsOf(&count.Call)[1].(*ssa.Alloc)
	if !ok {
		return true
	}
	var reads, writes []ssa.Instruction
	var collect func(v ssa.Value)
	collect = func(v ssa.Value) {
		for _, ref := range *v.Referrers() {
			switch ref := ref.(type) {
			case *ssa.DebugRef:
			case *ssa.MakeInterface: // version 1 has a parameter of type any
				collect(ref)
			case *ssa.Store:
				if ref.Addr == v {
					writes = append(writes, ref)
				} else {
					reads = append(reads, ref)
				}
			case *ssa.Call:
				if countsRows.MatchString(calleeName(ref)) {
					writes = append(writes, ref)
				} else {
					reads = append(reads, ref)
				}
			default:
				reads = append(reads, ref)
			}
		}
	}
	collect(total)
	return slices.ContainsFunc(reads, func(read ssa.Instruction) bool {
		if _, load := read.(*ssa.UnOp); !load {
			return true // the address goes to other code, which can read the total later
		}
		return canFollow(count, read) && !slices.ContainsFunc(writes, func(later ssa.Instruction) bool {
			return later != ssa.Instruction(count) && engine.Dominates(count, later) && engine.Dominates(later, read)
		})
	})
}

// offsetBefore returns the call that gives an offset to the query db before the call count, or nil if there is none.
// If shared is true, a different use of the same query can also give the offset.
func offsetBefore(db ssa.Value, count *ssa.Call, shared bool, seen map[ssa.Value]bool) *ssa.Call {
	db = engine.Origin(db)
	if instr, ok := db.(ssa.Instruction); seen[db] || ok && instr.Parent() != count.Parent() {
		return nil // the order of the statements in different functions is not known
	}
	seen[db] = true
	if phi, ok := db.(*ssa.Phi); ok {
		if offset := offsetFrom(phi, count, shared, 0); offset != nil {
			return offset
		}
		for _, edge := range phi.Edges {
			if offset := offsetBefore(edge, count, shared, seen); offset != nil && !sameChoice(offset, count) {
				return offset
			}
		}
		return nil
	}
	call, ok := db.(*ssa.Call)
	if !ok || !callsGorm.MatchString(calleeName(call)) {
		return nil
	}
	name := calleeName(call)
	switch name[strings.LastIndex(name, ".")+1:] {
	case "Offset":
		if skipsRows(call) {
			return call
		}
		return nil
	case "Raw", "Session": // Raw replaces the query, and Session can start a new one
		return nil
	}
	if copiesQuery.MatchString(name) {
		shared = false
	}
	if offset := offsetFrom(call, count, shared, 0); offset != nil {
		return offset
	}
	return offsetBefore(call.Call.Args[0], count, shared, seen)
}

// offsetFrom returns a call before count that gives an offset to the query db in a different statement:
//
//	q.Order("id").Offset(offset).Find(&users)
func offsetFrom(db ssa.Value, count *ssa.Call, shared bool, depth int) *ssa.Call {
	if !shared || depth == engine.MaxSteps {
		return nil
	}
	for _, ref := range *db.Referrers() {
		call, ok := ref.(*ssa.Call)
		if !ok || !callsGorm.MatchString(calleeName(call)) || copiesQuery.MatchString(calleeName(call)) || strings.HasSuffix(calleeName(call), ".Raw") || call.Call.Args[0] != db {
			continue
		}
		if call.Parent() != count.Parent() || !engine.Dominates(call, count) {
			continue // a different condition can select the statement
		}
		if strings.HasSuffix(calleeName(call), ".Offset") {
			if skipsRows(call) {
				return call
			}
			continue
		}
		if offset := offsetFrom(call, count, shared, depth+1); offset != nil {
			return offset
		}
	}
	return nil
}

// sameChoice reports whether conditions about the same value select the calls a and b. The two calls then possibly
// never run together:
//
//	if offset > 0 { q = q.Offset(offset) }
//	if offset == 0 { q.Count(&total) }
func sameChoice(a, b *ssa.Call) bool {
	tested := testedValues(a, b)
	for v := range testedValues(b, a) {
		if tested[v] {
			return true
		}
	}
	return false
}

// testedValues returns the values that the conditions for call compare. It ignores a condition that also selects other.
func testedValues(call, other *ssa.Call) map[ssa.Value]bool {
	values := make(map[ssa.Value]bool)
	for block := call.Block(); block.Idom() != nil && !block.Dominates(other.Block()); block = block.Idom() {
		cond, ok := block.Idom().Instrs[len(block.Idom().Instrs)-1].(*ssa.If)
		if !ok || len(block.Preds) != 1 {
			continue
		}
		values[cond.Cond] = true
		if compare, ok := cond.Cond.(*ssa.BinOp); ok {
			for _, v := range []ssa.Value{compare.X, compare.Y} {
				if !isConst(v) {
					values[v] = true
				}
			}
		}
	}
	return values
}

// skipsRows reports whether a call of Offset can skip a row: its argument is not a constant that is 0 or less.
func skipsRows(call *ssa.Call) bool {
	rows, ok := argsOf(&call.Call)[1].(*ssa.Const)
	return !ok || rows.Value != nil && rows.Value.Kind() == constant.Int && constant.Sign(rows.Value) > 0
}

// groupsRows reports whether instr adds a group to a query. A count then gives the number of groups.
func groupsRows(instr ssa.Instruction) bool {
	call, ok := instr.(*ssa.Call)
	return ok && callsGorm.MatchString(calleeName(call)) && strings.HasSuffix(calleeName(call), ".Group")
}

// removesOffset reports whether instr is a call such as db.Offset(-1).
func removesOffset(instr ssa.Instruction) bool {
	call, ok := instr.(*ssa.Call)
	return ok && callsGorm.MatchString(calleeName(call)) && strings.HasSuffix(calleeName(call), ".Offset") && !skipsRows(call)
}
