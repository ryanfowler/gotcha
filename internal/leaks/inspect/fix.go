package inspect

import (
	"go/ast"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ast/astutil"
	"golang.org/x/tools/go/ssa"
)

// Fix returns the only fix of a finding, for EmitWithFixes. All the edits are necessary to correct the code. The
// result is nil if a tool must not change one of the places: a program wrote the file, the file is not the source of
// the code (cgo, or a line directive), or the edit replaces a comment.
func (c *Checker) Fix(message string, edits ...analysis.TextEdit) []analysis.SuggestedFix {
	for _, e := range edits {
		if !c.canEdit(e) {
			return nil
		}
	}
	if len(edits) == 0 {
		return nil
	}
	return []analysis.SuggestedFix{{Message: message, TextEdits: edits}}
}

func (c *Checker) canEdit(e analysis.TextEdit) bool {
	file := c.fileAt(e.Pos)
	if file == nil || ast.IsGenerated(file) || c.Pass.Fset.Position(e.Pos).Filename != c.Pass.Fset.File(e.Pos).Name() {
		return false
	}
	for _, group := range file.Comments {
		if group.Pos() < e.End && e.Pos < group.End() {
			return false
		}
	}
	return true
}

// Replace returns the edit that writes text in the place of n.
func Replace(n ast.Node, text string) analysis.TextEdit {
	return analysis.TextEdit{Pos: n.Pos(), End: n.End(), NewText: []byte(text)}
}

// Insert returns the edit that adds text at pos.
func Insert(pos token.Pos, text string) analysis.TextEdit {
	return analysis.TextEdit{Pos: pos, End: pos, NewText: []byte(text)}
}

// fileAt returns the file that contains pos, or nil.
func (c *Checker) fileAt(pos token.Pos) *ast.File {
	if !pos.IsValid() {
		return nil
	}
	for _, file := range c.Pass.Files {
		if file.FileStart <= pos && pos < file.FileEnd {
			return file
		}
	}
	return nil
}

// SyntaxAt returns the innermost node that has the character at pos, and then each node around it. The position of an
// instruction is often that of an operator or a parenthesis, and the first node is then the expression with it.
func (c *Checker) SyntaxAt(pos token.Pos) []ast.Node {
	file := c.fileAt(pos)
	if file == nil {
		return nil
	}
	path, _ := astutil.PathEnclosingInterval(file, pos, pos+1)
	return path
}

// CallSyntax returns the expression of call, or nil if the source does not have it.
func (c *Checker) CallSyntax(call *ssa.Call) *ast.CallExpr {
	if path := c.SyntaxAt(call.Pos()); len(path) > 0 {
		if x, ok := path[0].(*ast.CallExpr); ok && x.Lparen == call.Pos() {
			return x
		}
	}
	return nil
}

// IsUniverse reports whether name has its predeclared meaning at pos.
func (c *Checker) IsUniverse(name string, pos token.Pos) bool {
	scope := c.Pass.Pkg.Scope().Innermost(pos)
	if scope == nil {
		return false
	}
	_, obj := scope.LookupParent(name, pos)
	return obj != nil && obj.Parent() == types.Universe
}

// LanguageVersion returns the version of Go that the file at pos uses, such as "go1.21", or "" if it is unknown.
func (c *Checker) LanguageVersion(pos token.Pos) string {
	return c.Pass.TypesInfo.FileVersions[c.fileAt(pos)]
}
