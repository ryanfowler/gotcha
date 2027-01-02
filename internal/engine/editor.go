package engine

import (
	"go/ast"
	"go/token"
	"go/types"
	"maps"
	"reflect"
	"slices"
)

// editor makes a copy of the syntax of a package with more statements. It copies only the nodes around a new statement.
type editor struct {
	info *types.Info // of the copy
	// after returns the new statements after stmt.
	after func(stmt *ast.ExprStmt) []ast.Stmt
	// targets has a position in each statement for which after returns something.
	targets []token.Pos
	changed map[ast.Node]ast.Node // the copy of each changed node
}

// cloneInfo returns a copy of info to which an editor can add nodes.
func cloneInfo(info *types.Info) *types.Info {
	clone := *info
	clone.Types, clone.Uses = maps.Clone(info.Types), maps.Clone(info.Uses)
	clone.Implicits, clone.Selections = maps.Clone(info.Implicits), maps.Clone(info.Selections)
	clone.FileVersions = maps.Clone(info.FileVersions)
	return &clone
}

// source returns the files with the new statements.
func (e *editor) source(files []*ast.File) *source {
	slices.Sort(e.targets)
	s := &source{info: e.info, originals: make(map[ast.Node]ast.Node)}
	for _, file := range files {
		s.files = append(s.files, e.copy(file).(*ast.File))
	}
	// The initializers of the package variables have their own references to the syntax.
	e.info.InitOrder = slices.Clone(e.info.InitOrder)
	for i, init := range e.info.InitOrder {
		if value, ok := e.changed[init.Rhs].(ast.Expr); ok {
			e.info.InitOrder[i] = &types.Initializer{Lhs: init.Lhs, Rhs: value}
		}
	}
	for old, changed := range e.changed {
		switch old.(type) {
		case *ast.FuncDecl, *ast.FuncLit:
			s.originals[changed] = old
		}
	}
	return s
}

// copy returns n, or a changed copy if n has one of the targets.
func (e *editor) copy(n ast.Node) ast.Node {
	first, _ := slices.BinarySearch(e.targets, n.Pos())
	if first == len(e.targets) || e.targets[first] >= n.End() {
		return n
	}
	old := reflect.ValueOf(n).Elem()
	value := reflect.New(old.Type())
	value.Elem().Set(old)
	for i := range old.NumField() {
		field := value.Elem().Field(i)
		switch field.Kind() {
		case reflect.Interface, reflect.Pointer:
			if child, ok := field.Interface().(ast.Node); ok && !field.IsNil() {
				field.Set(reflect.ValueOf(e.copy(child)))
			}
		case reflect.Slice:
			if list, ok := field.Interface().([]ast.Stmt); ok && list != nil {
				field.Set(reflect.ValueOf(e.statements(list)))
			} else if !field.IsNil() && field.Type().Elem().Implements(reflect.TypeFor[ast.Node]()) {
				list := reflect.MakeSlice(field.Type(), field.Len(), field.Len())
				for j := range field.Len() {
					list.Index(j).Set(reflect.ValueOf(e.copy(field.Index(j).Interface().(ast.Node))))
				}
				field.Set(list)
			}
		}
	}
	changed := value.Interface().(ast.Node)
	e.changed[n] = changed
	e.describe(n, changed)
	return changed
}

func (e *editor) statements(list []ast.Stmt) []ast.Stmt {
	var changed []ast.Stmt
	for _, stmt := range list {
		changed = append(changed, e.copy(stmt).(ast.Stmt))
		for label, ok := stmt.(*ast.LabeledStmt); ok; label, ok = stmt.(*ast.LabeledStmt) {
			stmt = label.Stmt
		}
		if call, ok := stmt.(*ast.ExprStmt); ok {
			changed = append(changed, e.after(call)...)
		}
	}
	return changed
}

// describe gives the copy the types of the node.
func (e *editor) describe(n, changed ast.Node) {
	if expr, ok := n.(ast.Expr); ok {
		if t, ok := e.info.Types[expr]; ok {
			e.info.Types[changed.(ast.Expr)] = t
		}
	}
	if obj, ok := e.info.Implicits[n]; ok {
		e.info.Implicits[changed] = obj
	}
	switch x := n.(type) {
	case *ast.SelectorExpr:
		if selection, ok := e.info.Selections[x]; ok {
			e.info.Selections[changed.(*ast.SelectorExpr)] = selection
		}
	case *ast.File:
		if version, ok := e.info.FileVersions[x]; ok {
			e.info.FileVersions[changed.(*ast.File)] = version
		}
	}
}
