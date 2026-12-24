package leaks

import (
	"go/token"
	"go/types"
	"path"
	"reflect"
	"regexp"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// writesJSON matches the functions that write their argument as JSON. jsonValue gives the argument.
	writesJSON = regexp.MustCompile(`^encoding/json\.Marshal(Indent)?$|^\(\*encoding/json\.Encoder\)\.Encode$` +
		`|^\(\*github\.com/gin-gonic/gin\.Context\)\.(JSON|IndentedJSON|PureJSON|SecureJSON|AsciiJSON|JSONP|AbortWithStatusJSON)$` +
		`|^\(github\.com/labstack/echo(/v\d+)?\.Context\)\.(JSON|JSONPretty)$` +
		`|^\(\*?github\.com/gofiber/fiber(/v\d+)?\.Ctx\)\.JSON$`)
	// hasStatus matches those functions of writesJSON that have a status code before the value.
	hasStatus       = regexp.MustCompile(`/(gin|echo)(/v\d+)?\.Context\)`)
	makesPlainError = regexp.MustCompile(`^(errors\.New|fmt\.Errorf|github\.com/pkg/errors\.(New|Errorf|Wrap|Wrapf|WithStack|WithMessage))$`)
)

// checkErrorsAsJSON reports the errors that the code writes as JSON without their message:
//
//	c.JSON(500, gin.H{"error": err}) // {"error":{}}
func (c *checker) checkErrorsAsJSON() {
	c.eachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		if !writesJSON.MatchString(name) {
			return
		}
		args := call.Call.Args
		if !call.Call.IsInvoke() && call.Call.Signature().Recv() != nil {
			args = args[1:]
		}
		if hasStatus.MatchString(name) {
			args = args[1:]
		}
		for _, err := range errorsInJSON(args[0]) {
			if !c.losesMessage(call, err) {
				continue
			}
			c.emit(fn, report.RuleErrorAsJSON, call.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
				"the JSON does not have the message of the error",
				"the code writes an error value as JSON; an error has no exported fields, so the result is {} and the message is lost; use err.Error()",
				[]report.Evidence{{Pos: call.Pos(), Label: "this call writes the error as JSON", Kind: report.StepConflict}})
			return
		}
	})
}

// errorsInJSON returns the values of type error that are v, or an element of the map or the struct that v is.
func errorsInJSON(v ssa.Value) (errs []ssa.Value) {
	v = madeFrom(v)
	add := func(part ssa.Value) {
		if part = beforeInterface(part); isError(part.Type()) {
			errs = append(errs, part)
		}
	}
	add(v)
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		v = load.X
	}
	switch v := v.(type) {
	case *ssa.MakeMap:
		for _, use := range usesOfObject(v) {
			if update, ok := use.(*ssa.MapUpdate); ok && update.Map != update.Value {
				add(update.Value)
			}
		}
	case *ssa.Alloc:
		record, ok := v.Type().Underlying().(*types.Pointer).Elem().Underlying().(*types.Struct)
		if !ok || writesItself(v.Type()) {
			return errs
		}
		for _, ref := range *v.Referrers() {
			field, ok := ref.(*ssa.FieldAddr)
			if !ok || !record.Field(field.Field).Exported() || reflect.StructTag(record.Tag(field.Field)).Get("json") == "-" {
				continue
			}
			for _, ref := range *field.Referrers() {
				if store, ok := ref.(*ssa.Store); ok && store.Addr == field {
					add(store.Val)
				}
			}
		}
	}
	return errs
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
	if callee != nil && makesPlainError.MatchString(callee.FullName()) {
		return true
	}
	isFailure := false
	engine.Conditions(call, func(branch *ssa.If, holds bool) {
		compare, ok := branch.Cond.(*ssa.BinOp)
		if ok && (compare.Op == token.NEQ) == holds && (compare.Op == token.NEQ || compare.Op == token.EQL) {
			isFailure = isFailure || sameError(engine.Origin(compare.X), engine.Origin(err)) && isNilConst(compare.Y) || sameError(engine.Origin(compare.Y), engine.Origin(err)) && isNilConst(compare.X)
		}
	})
	if !isFailure {
		return false
	}
	if callee != nil && callee.Pkg() != nil && !c.isOwnPackage(callee.Pkg()) {
		return !hasJSONError(callee.Pkg()) && !anyImport(callee.Pkg(), hasJSONError)
	}
	return !c.ownJSONErrors()
}

// isOwnPackage reports whether pkg belongs to the module that gotcha examines.
func (c *checker) isOwnPackage(pkg *types.Package) bool {
	if c.pass.Module == nil {
		return pkg == c.pass.Pkg
	}
	root := c.pass.Module.Path
	return pkg == c.pass.Pkg || pkg.Path() == root || strings.HasPrefix(pkg.Path(), root+"/")
}

// ownJSONErrors reports whether the functions of the module can give an error that has a JSON form. Such an error has a
// type of the module, or of a package that the module imports.
func (c *checker) ownJSONErrors() bool {
	seen := make(map[*types.Package]bool)
	var visit func(pkg *types.Package) bool
	visit = func(pkg *types.Package) bool {
		if seen[pkg] {
			return false
		}
		seen[pkg] = true
		return hasJSONError(pkg) || c.isOwnPackage(pkg) && anyImport(pkg, visit)
	}
	return visit(c.pass.Pkg)
}

func anyImport(pkg *types.Package, ok func(*types.Package) bool) bool {
	for _, imported := range pkg.Imports() {
		if ok(imported) {
			return true
		}
	}
	return false
}

// hasJSONError reports whether pkg declares an error type that has a JSON form with a message.
func hasJSONError(pkg *types.Package) bool {
	if path.Base(pkg.Path()) == "gin" { // gin.Error is only for the list of errors in a Context
		return false
	}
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
		if record, ok := declared.Type().Underlying().(*types.Struct); ok {
			for i := range record.NumFields() {
				if key := reflect.StructTag(record.Tag(i)).Get("json"); key != "" && key != "-" {
					return true
				}
			}
		}
	}
	return false
}

// writesItself reports whether the type has its own method for its JSON form.
func writesItself(t types.Type) bool {
	methods := types.NewMethodSet(t)
	return methods.Lookup(nil, "MarshalJSON") != nil || methods.Lookup(nil, "MarshalText") != nil
}
