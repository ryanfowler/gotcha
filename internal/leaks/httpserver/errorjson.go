package httpserver

import (
	"go/ast"
	"go/token"
	"go/types"
	"maps"
	"path"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// writesJSON matches the functions that write their argument as JSON. writtenJSON gives the argument.
	writesJSON = engine.NewFuncSet(map[string]string{
		"encoding/json":                       "Marshal MarshalIndent",
		"(*encoding/json.Encoder)":            "Encode",
		"(*github.com/gin-gonic/gin.Context)": "JSON IndentedJSON PureJSON SecureJSON AsciiJSON JSONP AbortWithStatusJSON",
		"(github.com/labstack/echo/v*.Context) (*github.com/labstack/echo/v5.Context)": "JSON JSONPretty",
		"(*github.com/gofiber/fiber/v*.Ctx) (github.com/gofiber/fiber/v*.Ctx)":         "JSON",
	})
	// hasStatus matches those functions of writesJSON that have a status code before the value.
	hasStatus = engine.NewFuncSet(map[string]string{"(*github.com/gin-gonic/gin.Context) (github.com/labstack/echo/v*.Context) (*github.com/labstack/echo/v5.Context)": "*"})
	// bindsRequest matches the methods whose errors come from the encoding packages and the validator of gin.
	bindsRequest    = engine.NewFuncSet(map[string]string{"(*github.com/gin-gonic/gin.Context)": "Bind* ShouldBind* MustBind*"})
	makesPlainError = engine.NewFuncSet(map[string]string{
		"errors":                "New",
		"fmt":                   "Errorf",
		"github.com/pkg/errors": "New Errorf Wrap Wrapf WithStack WithMessage",
	})
	// neverNil matches those functions of makesPlainError whose result is never nil. The other functions give nil for nil.
	neverNil = engine.NewFuncSet(map[string]string{"errors": "New", "fmt": "Errorf", "github.com/pkg/errors": "New Errorf"})
)

// CheckErrorsAsJSON reports the errors that the code writes as JSON without their message:
//
//	c.JSON(500, gin.H{"error": err}) // {"error":{}}
func CheckErrorsAsJSON(c *inspect.Checker) {
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		if !writesJSON.Has(name) {
			return
		}
		for _, err := range errorsInJSON(writtenJSON(call, name)) {
			if !losesMessage(c, call, err) {
				continue
			}
			c.EmitWithFixes(fn, report.RuleErrorAsJSON, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
				"the JSON does not have the message of the error",
				"the code writes an error value as JSON; the result is {}, or has only a part of the error, so the message is lost; use err.Error()",
				[]report.Evidence{{Pos: call.Pos(), Label: "this call writes the error as JSON", Kind: report.StepConflict}}, messageFix(c, call, err))
			return
		}
	})
}

// messageFix adds a call of the method Error to err, which call writes. That method panics if err is nil, so the code must
// show that err is not nil at the place of the edit. For this reason, the expression must be an argument of call, or an
// element of a map literal that is an argument: other code can run before the check of err.
func messageFix(c *inspect.Checker, call *ssa.Call, err ssa.Value) []analysis.SuggestedFix {
	if !neverNil.HasFunc(makerOf(err)) && !isCheckedFailure(call, err) {
		return nil
	}
	syntax := c.CallSyntax(call)
	if syntax == nil {
		return nil
	}
	for _, arg := range syntax.Args {
		if value := errorIn(c, arg); value != nil {
			return c.Fix("Write the message of the error", inspect.Insert(value.End(), ".Error()"))
		}
	}
	return nil
}

// errorIn returns the expression of type error that arg is, or that is an element of arg. A string must be possible in
// its place. A map literal must have only one element with an interface type, because it is then surely the error that the
// check found. The result can be nil.
func errorIn(c *inspect.Checker, arg ast.Expr) ast.Expr {
	info := c.Pass.TypesInfo
	value := arg
	if literal, ok := arg.(*ast.CompositeLit); ok {
		m, ok := info.TypeOf(literal).Underlying().(*types.Map)
		if !ok || !types.AssignableTo(types.Typ[types.String], m.Elem()) {
			return nil
		}
		value = nil
		for _, element := range literal.Elts {
			pair := element.(*ast.KeyValueExpr)
			if t := info.TypeOf(pair.Value); t == nil || !types.IsInterface(t) {
				continue
			}
			if value != nil {
				return nil
			}
			value = pair.Value
		}
	}
	switch value.(type) {
	case *ast.Ident, *ast.SelectorExpr, *ast.CallExpr:
		if inspect.IsError(info.TypeOf(value)) {
			return value
		}
	}
	return nil
}

// writtenJSON returns the value that call writes as JSON. The function has the given name, which writesJSON matches.
func writtenJSON(call *ssa.Call, name string) ssa.Value {
	args := call.Call.Args
	if !call.Call.IsInvoke() && call.Call.Signature().Recv() != nil {
		args = args[1:]
	}
	if hasStatus.Has(name) {
		args = args[1:]
	}
	return args[0]
}

// errorsInJSON returns the values of type error that are v, or an element of the map or the struct that v is.
func errorsInJSON(v ssa.Value) (errs []ssa.Value) {
	v = inspect.MadeFrom(v)
	// add gets the values that the code writes to one place. If one of them is not an error, it can replace the error, for
	// example with err.Error().
	add := func(parts ...ssa.Value) {
		var found []ssa.Value
		for _, part := range parts {
			if part = inspect.BeforeInterface(part); !inspect.IsError(part.Type()) {
				return
			}
			found = append(found, part)
		}
		errs = append(errs, found...)
	}
	add(v)
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		v = load.X
	}
	switch v := v.(type) {
	case *ssa.MakeMap:
		values := make(map[string][]ssa.Value) // by key
		for _, use := range inspect.UsesOfObject(v) {
			if update, ok := use.(*ssa.MapUpdate); ok {
				key, _ := inspect.StringConst(inspect.MadeFrom(update.Key))
				values[key] = append(values[key], update.Value)
			}
		}
		for _, key := range slices.Sorted(maps.Keys(values)) {
			add(values[key]...)
		}
	case *ssa.Alloc:
		record, ok := v.Type().Underlying().(*types.Pointer).Elem().Underlying().(*types.Struct)
		if !ok || writesItself(v.Type()) {
			return errs
		}
		values := make([][]ssa.Value, record.NumFields())
		for _, ref := range *v.Referrers() {
			field, ok := ref.(*ssa.FieldAddr)
			if !ok || !record.Field(field.Field).Exported() || reflect.StructTag(record.Tag(field.Field)).Get("json") == "-" {
				continue
			}
			values[field.Field] = append(values[field.Field], inspect.StoredIn(field)...)
		}
		for _, stored := range values {
			add(stored...)
		}
	}
	return errs
}

// losesMessage reports whether err is surely an error at call, and has a type whose JSON does not have the message.
func losesMessage(c *inspect.Checker, call *ssa.Call, err ssa.Value) bool {
	callee := makerOf(err)
	if makesPlainError.HasFunc(callee) {
		return true
	}
	if !isCheckedFailure(call, err) {
		return false
	}
	if bindsRequest.HasFunc(callee) {
		return true
	}
	from := c.Pass.Pkg
	if callee != nil && callee.Pkg() != nil && !isOwnPackage(c, callee.Pkg()) {
		from = callee.Pkg()
	}
	return !givesJSONError(c, from)
}

// makerOf returns the function whose result err is, or nil.
func makerOf(err ssa.Value) *types.Func {
	made, _ := inspect.MadeFrom(err).(*ssa.Call)
	if extract, ok := engine.Origin(err).(*ssa.Extract); ok {
		made, _ = extract.Tuple.(*ssa.Call)
	}
	if made == nil {
		return nil
	}
	return inspect.CalleeOf(&made.Call)
}

// isCheckedFailure reports whether call runs only after a check that err is not nil.
func isCheckedFailure(call *ssa.Call, err ssa.Value) bool {
	checked := false
	engine.Conditions(call, func(branch *ssa.If, holds bool) {
		compare, ok := branch.Cond.(*ssa.BinOp)
		if ok && (compare.Op == token.NEQ) == holds && (compare.Op == token.NEQ || compare.Op == token.EQL) {
			checked = checked || inspect.SameError(engine.Origin(compare.X), engine.Origin(err)) && engine.IsNilConst(compare.Y) || inspect.SameError(engine.Origin(compare.Y), engine.Origin(err)) && engine.IsNilConst(compare.X)
		}
	})
	return checked
}

// isOwnPackage reports whether pkg belongs to the module that gotcha examines.
func isOwnPackage(c *inspect.Checker, pkg *types.Package) bool {
	if c.Pass.Module == nil {
		return pkg == c.Pass.Pkg
	}
	root := c.Pass.Module.Path
	return pkg == c.Pass.Pkg || pkg.Path() == root || strings.HasPrefix(pkg.Path(), root+"/")
}

// givesJSONError reports whether the functions of pkg can give an error that has a JSON form. Such an error has a type of
// pkg, or of a package that pkg uses. For a package of the module, only the direct imports of the module count, because
// one of the indirect imports almost always has such a type.
func givesJSONError(c *inspect.Checker, from *types.Package) bool {
	own := isOwnPackage(c, from)
	seen := make(map[*types.Package]bool)
	var visit func(pkg *types.Package) bool
	visit = func(pkg *types.Package) bool {
		if seen[pkg] {
			return false
		}
		seen[pkg] = true
		return hasJSONError(c, pkg) || (!own || isOwnPackage(c, pkg)) && slices.ContainsFunc(pkg.Imports(), visit)
	}
	return visit(from)
}

// hasJSONError reports whether pkg declares an error type whose JSON form can tell the reason of the failure.
func hasJSONError(c *inspect.Checker, pkg *types.Package) bool {
	if path.Base(pkg.Path()) == "gin" { // gin.Error is only for the list of errors in a Context
		return false
	}
	// A type of the standard library gives no reason: os.PathError gives {"Op":"open","Path":"a","Err":{}}.
	isStandard := !isOwnPackage(c, pkg) && !strings.Contains(strings.Split(pkg.Path(), "/")[0], ".")
	for _, name := range pkg.Scope().Names() {
		declared, ok := pkg.Scope().Lookup(name).(*types.TypeName)
		if !ok || declared.IsAlias() || types.IsInterface(declared.Type()) {
			continue
		}
		pointer := types.NewPointer(declared.Type())
		if !types.Implements(pointer, types.Universe.Lookup("error").Type().Underlying().(*types.Interface)) {
			continue
		}
		if writesItself(pointer) {
			return true
		}
		if record, ok := declared.Type().Underlying().(*types.Struct); ok && !isStandard && hasJSONText(record) {
			return true
		}
	}
	return false
}

// hasJSONText reports whether the JSON form of the struct has a text, or a field that the author selected for JSON.
func hasJSONText(record *types.Struct) bool {
	for i := range record.NumFields() {
		field := record.Field(i)
		key := reflect.StructTag(record.Tag(i)).Get("json")
		if !field.Exported() || key == "-" {
			continue
		}
		basic, _ := field.Type().Underlying().(*types.Basic)
		if key != "" || basic != nil && basic.Info()&types.IsString != 0 {
			return true
		}
	}
	return false
}

// writesItself reports whether the type has its own method for its JSON form.
func writesItself(t types.Type) bool {
	return inspect.HasMethod(t, "MarshalJSON", "MarshalJSONTo", "MarshalText")
}
