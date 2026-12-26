package reach

import (
	"go/constant"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// fiberConfigs has the types of the configuration of fiber.
var fiberConfigs = []string{"*github.com/gofiber/fiber.Settings", "*github.com/gofiber/fiber/v2.Config", "*github.com/gofiber/fiber/v3.Config"}

// copiesFiberTexts reports whether fn sets the field Immutable of the configuration of fiber. A value that is not constant
// can be true.
func copiesFiberTexts(fn *ssa.Function) bool {
	if fn == nil {
		return false
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			store, ok := instr.(*ssa.Store)
			if !ok {
				continue
			}
			address, ok := store.Addr.(*ssa.FieldAddr)
			if !ok || !slices.ContainsFunc(fiberConfigs, func(name string) bool { return engine.TypeIs(address.X.Type(), name) }) {
				continue
			}
			field, ok := engine.FieldVar(address)
			if !ok || field.Name() != "Immutable" {
				continue
			}
			if value, ok := store.Val.(*ssa.Const); !ok || value.Value != nil && constant.BoolVal(value.Value) {
				return true
			}
		}
	}
	return false
}
