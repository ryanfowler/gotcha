package misuse

import (
	"cmp"
	"fmt"
	"go/constant"
	"go/types"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// gorm cannot see a difference between a field that the code sets to its zero value and a field that the code does not
// set. It ignores both:
//
//	db.Model(&user).Updates(User{Active: false})  // changes nothing
//	db.Where(&Job{Done: false}).Find(&jobs)       // finds each job
//
// This is not true for a field that Select names, or that the other arguments of Where name.

var (
	updatesWithStruct = engine.NewFuncSet(map[string]string{"(*gorm.io/gorm.DB) (*github.com/jinzhu/gorm.DB)": "Update Updates UpdateColumn UpdateColumns"})
	findsWithStruct   = engine.NewFuncSet(map[string]string{"(*gorm.io/gorm.DB) (*github.com/jinzhu/gorm.DB)": "Where Or Not First Last Take Find"})
	callsGorm         = engine.NewFuncSet(map[string]string{"(*gorm.io/gorm.DB) (*github.com/jinzhu/gorm.DB)": "*"})
)

// CheckZeroFields reports the fields with a zero value that gorm ignores.
func CheckZeroFields(c *inspect.Checker) {
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		updates := updatesWithStruct.Has(name)
		if !updates && !findsWithStruct.Has(name) {
			return
		}
		args := inspect.ArgsOf(&call.Call)[1:]
		switch name[strings.LastIndex(name, ".")+1:] {
		case "First", "Last", "Take", "Find": // the first argument gets the result
			if len(args) > 0 {
				args = args[1:]
			}
		}
		if len(args) != 1 || updates && selectsFields(call) {
			return
		}
		if inspect.HasMethod(args[0].Type(), "Build") || inspect.HasMethod(args[0].Type(), "Value") {
			return // a clause.Expression or a driver.Valuer; gorm does not examine its fields
		}
		fields := zeroFields(args[0], call, engine.MaxSteps)
		if len(fields) == 0 {
			return
		}
		effect := "so the condition does not limit the result"
		if updates {
			effect = "so the update does not change it"
		}
		evidence := []report.Evidence{{Pos: call.Pos(), Label: "gorm gets the struct here", Kind: report.StepConflict}}
		for _, field := range fields {
			evidence = append(evidence, report.Evidence{Pos: field.set.Pos(), Label: "the field gets its zero value here"})
		}
		c.Emit(fn, report.RuleZeroField, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"gorm ignores a field that has a zero value",
			fmt.Sprintf("the field %s has the value %s, and gorm ignores a zero value in a struct, %s", fields[0].field.Name(), fields[0].value, effect),
			evidence)
	})
}

// A zeroField is a field of a struct to which the code gives its zero value.
type zeroField struct {
	field *types.Var
	value string
	set   *ssa.Store
}

// zeroFields returns the fields with an explicit zero value in a struct that the code makes for call. v is the struct,
// or a pointer to it. steps limits the number of copies of the struct that the function follows.
func zeroFields(v ssa.Value, call *ssa.Call, steps int) (fields []zeroField) {
	if load, ok := v.(*ssa.UnOp); ok {
		v = load.X
	}
	object, ok := engine.Origin(v).(*ssa.Alloc)
	if !ok || object.Parent() != call.Parent() || steps == 0 {
		return nil
	}
	var whole []*ssa.Store // of a different struct into this one
	stores := make(map[*types.Var][]*ssa.Store)
	hidden := make(map[*types.Var]bool)
	for _, ref := range *object.Referrers() {
		switch ref := ref.(type) {
		case *ssa.Store:
			if ref.Addr != object {
				return nil
			}
			whole = append(whole, ref)
		case *ssa.FieldAddr:
			field, ok := engine.FieldVar(ref)
			if !ok {
				return nil
			}
			hidden[field] = hidden[field] || ignoredByGorm(ref)
			for _, use := range *ref.Referrers() {
				if store, ok := use.(*ssa.Store); ok && store.Addr == ref {
					stores[field] = append(stores[field], store)
				} else if !inspect.OnlyLoads(use) {
					hidden[field] = true
				}
			}
		default:
			// A different user of the struct, such as a query, can also set the fields. An assignment of a zero value
			// can then have the purpose that gorm ignores the field.
			if !inspect.OnlyLoads(ref) && !onlyPasses(ref, call) && inspect.CanFollow(ref, call) {
				return nil
			}
		}
	}
	if len(whole) > 1 || len(whole) == 1 && !engine.Dominates(whole[0], call) {
		return nil
	}
	if len(whole) == 1 {
		if _, isLoad := whole[0].Val.(*ssa.UnOp); !isLoad {
			return nil
		}
		for _, field := range zeroFields(whole[0].Val, call, steps-1) {
			if len(stores[field.field]) == 0 && !hidden[field.field] {
				fields = append(fields, field)
			}
		}
	}
	for field, stores := range stores {
		if hidden[field] || len(stores) != 1 || !engine.Dominates(stores[0], call) {
			continue
		}
		if value, ok := zeroText(stores[0].Val); ok && field.Exported() {
			fields = append(fields, zeroField{field, value, stores[0]})
		} else if load, ok := stores[0].Val.(*ssa.UnOp); ok && field.Embedded() {
			fields = append(fields, zeroFields(load, call, steps-1)...)
		}
	}
	slices.SortFunc(fields, func(a, b zeroField) int { return cmp.Compare(a.set.Pos(), b.set.Pos()) })
	return fields
}

// onlyPasses reports whether ref only makes an argument of call.
func onlyPasses(ref ssa.Instruction, call *ssa.Call) bool {
	boxed, ok := ref.(*ssa.MakeInterface)
	if !ok {
		return ref == call
	}
	args := slices.Clone(call.Call.Args)
	if last, ok := args[len(args)-1].(*ssa.Slice); ok && call.Call.Signature().Variadic() {
		args = append(args, inspect.ElementsOf(last)...)
	}
	return slices.Contains(args, ssa.Value(boxed))
}

// ignoredByGorm reports whether the tag of the field tells gorm that it is not a column.
func ignoredByGorm(field *ssa.FieldAddr) bool {
	pointer, ok := field.X.Type().Underlying().(*types.Pointer)
	if !ok {
		return false
	}
	object, ok := pointer.Elem().Underlying().(*types.Struct)
	return ok && strings.HasPrefix(reflect.StructTag(object.Tag(field.Field)).Get("gorm"), "-")
}

// zeroText returns the text of a constant that is the zero value of its type.
func zeroText(v ssa.Value) (string, bool) {
	value, ok := v.(*ssa.Const)
	if !ok {
		return "", false
	}
	if value.Value == nil {
		_, isStruct := value.Type().Underlying().(*types.Struct)
		return "nil", !isStruct
	}
	switch value.Value.Kind() {
	case constant.Bool:
		return "false", !constant.BoolVal(value.Value)
	case constant.String:
		return `""`, constant.StringVal(value.Value) == ""
	case constant.Int, constant.Float:
		return "0", constant.Sign(value.Value) == 0
	}
	return "", false
}

// selectsFields reports whether a call before the update can name the fields to change.
func selectsFields(call *ssa.Call) bool {
	db := engine.Origin(call.Call.Args[0])
	for range engine.MaxSteps {
		earlier, ok := db.(*ssa.Call)
		if !ok {
			_, joined := db.(*ssa.Phi)
			return joined
		}
		callee := inspect.CalleeOf(&earlier.Call)
		if !callsGorm.HasFunc(callee) {
			helper := earlier.Call.StaticCallee()
			return helper != nil && inspect.AnyInstr(helper, callsSelect)
		}
		if callee.Name() == "Select" || callee.Name() == "Scopes" {
			return true
		}
		db = engine.Origin(earlier.Call.Args[0])
	}
	return true
}

func callsSelect(instr ssa.Instruction) bool {
	call, ok := instr.(*ssa.Call)
	if !ok {
		return false
	}
	callee := inspect.CalleeOf(&call.Call)
	return callsGorm.HasFunc(callee) && callee.Name() == "Select"
}
