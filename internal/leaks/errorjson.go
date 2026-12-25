package leaks

import (
	"go/token"
	"go/types"
	"maps"
	"path"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// writesJSON matches the functions that write their argument as JSON. writtenJSON gives the argument.
	writesJSON = newFuncSet(map[string]string{
		"encoding/json":                         "Marshal MarshalIndent",
		"(*encoding/json.Encoder)":              "Encode",
		"(*github.com/gin-gonic/gin.Context)":   "JSON IndentedJSON PureJSON SecureJSON AsciiJSON JSONP AbortWithStatusJSON",
		"(github.com/labstack/echo/v*.Context)": "JSON JSONPretty",
		"(*github.com/gofiber/fiber/v*.Ctx) (github.com/gofiber/fiber/v*.Ctx)": "JSON",
	})
	// hasStatus matches those functions of writesJSON that have a status code before the value.
	hasStatus = newFuncSet(map[string]string{"(*github.com/gin-gonic/gin.Context) (github.com/labstack/echo/v*.Context)": "*"})
	// bindsRequest matches the methods whose errors come from the encoding packages and the validator of gin.
	bindsRequest    = newFuncSet(map[string]string{"(*github.com/gin-gonic/gin.Context)": "Bind* ShouldBind* MustBind*"})
	makesPlainError = newFuncSet(map[string]string{
		"errors":                "New",
		"fmt":                   "Errorf",
		"github.com/pkg/errors": "New Errorf Wrap Wrapf WithStack WithMessage",
	})
)

// checkErrorsAsJSON reports the errors that the code writes as JSON without their message:
//
//	c.JSON(500, gin.H{"error": err}) // {"error":{}}
func (c *checker) checkErrorsAsJSON() {
	c.eachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		if !writesJSON.has(name) {
			return
		}
		for _, err := range errorsInJSON(writtenJSON(call, name)) {
			if !c.losesMessage(call, err) {
				continue
			}
			c.emit(fn, report.RuleErrorAsJSON, call.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
				"the JSON does not have the message of the error",
				"the code writes an error value as JSON; the result is {}, or has only a part of the error, so the message is lost; use err.Error()",
				[]report.Evidence{{Pos: call.Pos(), Label: "this call writes the error as JSON", Kind: report.StepConflict}})
			return
		}
	})
}

// writtenJSON returns the value that call writes as JSON. The function has the given name, which writesJSON matches.
func writtenJSON(call *ssa.Call, name string) ssa.Value {
	args := call.Call.Args
	if !call.Call.IsInvoke() && call.Call.Signature().Recv() != nil {
		args = args[1:]
	}
	if hasStatus.has(name) {
		args = args[1:]
	}
	return args[0]
}

// errorsInJSON returns the values of type error that are v, or an element of the map or the struct that v is.
func errorsInJSON(v ssa.Value) (errs []ssa.Value) {
	v = madeFrom(v)
	// add gets the values that the code writes to one place. If one of them is not an error, it can replace the error, for
	// example with err.Error().
	add := func(parts ...ssa.Value) {
		var found []ssa.Value
		for _, part := range parts {
			if part = beforeInterface(part); !isError(part.Type()) {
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
		for _, use := range usesOfObject(v) {
			if update, ok := use.(*ssa.MapUpdate); ok {
				key, _ := stringConst(madeFrom(update.Key))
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
			values[field.Field] = append(values[field.Field], storedIn(field)...)
		}
		for _, stored := range values {
			add(stored...)
		}
	}
	return errs
}

// storedIn returns the values that the code writes directly to field.
func storedIn(field *ssa.FieldAddr) (values []ssa.Value) {
	for _, ref := range *field.Referrers() {
		if store, ok := ref.(*ssa.Store); ok && store.Addr == field {
			values = append(values, store.Val)
		}
	}
	return values
}

// beforeInterface returns the value that v had before its conversion to a different interface type.
func beforeInterface(v ssa.Value) ssa.Value {
	if x, ok := v.(*ssa.ChangeInterface); ok {
		return x.X
	}
	return v
}

// losesMessage reports whether err is surely an error at call, and has a type whose JSON does not have the message.
func (c *checker) losesMessage(call *ssa.Call, err ssa.Value) bool {
	made, _ := madeFrom(err).(*ssa.Call)
	if extract, ok := engine.Origin(err).(*ssa.Extract); ok {
		made, _ = extract.Tuple.(*ssa.Call)
	}
	var callee *types.Func
	if made != nil {
		callee = calleeOf(&made.Call)
	}
	if makesPlainError.hasFunc(callee) {
		return true
	}
	isFailure := false
	engine.Conditions(call, func(branch *ssa.If, holds bool) {
		compare, ok := branch.Cond.(*ssa.BinOp)
		if ok && (compare.Op == token.NEQ) == holds && (compare.Op == token.NEQ || compare.Op == token.EQL) {
			isFailure = isFailure || sameError(engine.Origin(compare.X), engine.Origin(err)) && engine.IsNilConst(compare.Y) || sameError(engine.Origin(compare.Y), engine.Origin(err)) && engine.IsNilConst(compare.X)
		}
	})
	if !isFailure {
		return false
	}
	if bindsRequest.hasFunc(callee) {
		return true
	}
	from := c.pass.Pkg
	if callee != nil && callee.Pkg() != nil && !c.isOwnPackage(callee.Pkg()) {
		from = callee.Pkg()
	}
	return !c.givesJSONError(from)
}

// isOwnPackage reports whether pkg belongs to the module that gotcha examines.
func (c *checker) isOwnPackage(pkg *types.Package) bool {
	if c.pass.Module == nil {
		return pkg == c.pass.Pkg
	}
	root := c.pass.Module.Path
	return pkg == c.pass.Pkg || pkg.Path() == root || strings.HasPrefix(pkg.Path(), root+"/")
}

// givesJSONError reports whether the functions of pkg can give an error that has a JSON form. Such an error has a type of
// pkg, or of a package that pkg uses. For a package of the module, only the direct imports of the module count, because
// one of the indirect imports almost always has such a type.
func (c *checker) givesJSONError(from *types.Package) bool {
	own := c.isOwnPackage(from)
	seen := make(map[*types.Package]bool)
	var visit func(pkg *types.Package) bool
	visit = func(pkg *types.Package) bool {
		if seen[pkg] {
			return false
		}
		seen[pkg] = true
		return c.hasJSONError(pkg) || (!own || c.isOwnPackage(pkg)) && slices.ContainsFunc(pkg.Imports(), visit)
	}
	return visit(from)
}

// hasJSONError reports whether pkg declares an error type whose JSON form can tell the reason of the failure.
func (c *checker) hasJSONError(pkg *types.Package) bool {
	if path.Base(pkg.Path()) == "gin" { // gin.Error is only for the list of errors in a Context
		return false
	}
	// A type of the standard library gives no reason: os.PathError gives {"Op":"open","Path":"a","Err":{}}.
	isStandard := !c.isOwnPackage(pkg) && !strings.Contains(strings.Split(pkg.Path(), "/")[0], ".")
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
	return hasMethod(t, "MarshalJSON", "MarshalJSONTo", "MarshalText")
}

// hasMethod reports whether t has one of the exported methods.
func hasMethod(t types.Type, names ...string) bool {
	methods := types.NewMethodSet(t)
	return slices.ContainsFunc(names, func(name string) bool { return methods.Lookup(nil, name) != nil })
}
