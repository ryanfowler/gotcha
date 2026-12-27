package outcome

import (
	"fmt"
	"go/ast"
	"go/token"
	"path/filepath"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file writes the assumption of a finding for the user.

// Doubt returns the assumption of a finding that needs the step open.
func Doubt(fset *token.FileSet, open *Open) string {
	if open.Call != nil {
		p := fset.Position(open.Call.Pos())
		return fmt.Sprintf("The call at %s:%d returns at this time, and does not end the program.", filepath.Base(p.Filename), p.Line)
	}
	cond, holds := engine.PeelNot(open.Branch.Cond, open.Holds)
	if parameter, ok := cond.(*ssa.Parameter); ok {
		return fmt.Sprintf("The argument %s can be %t at this time.", parameter.Name(), holds)
	}
	pos := cond.Pos()
	if !pos.IsValid() {
		pos = posOfTest(open.Branch)
	}
	p := fset.Position(pos)
	return fmt.Sprintf("The condition at %s:%d can be %t at this time.", filepath.Base(p.Filename), p.Line, holds)
}

// posOfTest returns the position of the condition in the statement of branch. The value of the condition can have no position, because an
// earlier statement gives it:
//
//	entry, ok, err := find(name)
//	if err != nil {
//		return err
//	}
//	if !ok {
//
// The code that runs if the condition is true shows the statement. Without this code, the result is the position of an earlier instruction.
func posOfTest(branch *ssa.If) token.Pos {
	pos := engine.PosOf(branch)
	inside := firstPosAfter(branch)
	if syntax := branch.Parent().Syntax(); syntax != nil && inside.IsValid() {
		ast.Inspect(syntax, func(n ast.Node) bool {
			if n == nil || inside < n.Pos() || inside >= n.End() {
				return false
			}
			// The last statement that has the code in its body is the nearest one.
			switch x := n.(type) {
			case *ast.IfStmt:
				if x.Body.Pos() <= inside && inside < x.Body.End() {
					pos = testedPart(x.Cond, branch.Block()).Pos()
				}
			case *ast.ForStmt:
				if x.Cond != nil && x.Body.Pos() <= inside {
					pos = testedPart(x.Cond, branch.Block()).Pos()
				}
			case *ast.CaseClause:
				if len(x.List) > 0 && x.Colon < inside {
					pos = x.List[0].Pos()
				}
			}
			return true
		})
	}
	return pos
}

// testedPart returns the part of cond, a condition with && or ||, that the branch of block b examines.
func testedPart(cond ast.Expr, b *ssa.BasicBlock) ast.Expr {
	var parts []ast.Expr
	var add func(e ast.Expr)
	add = func(e ast.Expr) {
		switch x := ast.Unparen(e).(type) {
		case *ast.BinaryExpr:
			if x.Op == token.LAND || x.Op == token.LOR {
				add(x.X)
				add(x.Y)
				return
			}
		case *ast.UnaryExpr:
			if x.Op == token.NOT {
				add(x.X)
				return
			}
		}
		parts = append(parts, e)
	}
	add(cond)
	// A block for a later part comes after the blocks of all the parts from which a run gets to it.
	var before func(b *ssa.BasicBlock) int
	before = func(b *ssa.BasicBlock) int {
		for strings.HasPrefix(b.Comment, "binop.") {
			b = b.Idom()
		}
		parts := 0
		if b.Comment == "cond.true" || b.Comment == "cond.false" {
			for _, pred := range b.Preds {
				parts = max(parts, before(pred)+1)
			}
		}
		return parts
	}
	return parts[min(before(b), len(parts)-1)]
}

// firstPosAfter returns the first position in the body of the statement of branch, or NoPos.
func firstPosAfter(branch *ssa.If) token.Pos {
	seen := make(map[*ssa.BasicBlock]bool)
	for b := branch.Block(); b != nil && !seen[b]; {
		seen[b] = true
		var next *ssa.BasicBlock
		for _, succ := range b.Succs {
			switch succ.Comment {
			case "if.then", "for.body", "switch.body":
				for _, instr := range succ.Instrs {
					if pos := instr.Pos(); pos.IsValid() {
						return pos
					}
				}
				return token.NoPos
			case "cond.true", "cond.false": // the next part of a condition with && or ||
				next = succ
			}
		}
		b = next
	}
	return token.NoPos
}
