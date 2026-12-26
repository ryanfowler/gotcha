package reach

import (
	"go/constant"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
)

// settings finds the settings that the functions of a package make.
type settings struct {
	makers map[claim.Setting]func(ssa.Instruction) bool // the code that finds each setting that the package can make
	found  []claim.Setting                              // sorted
}

// newSettings returns the settings of pkg, without the settings of its functions. A package can make a setting only if it
// imports the package that has the setting.
func newSettings(pkg *types.Package) *settings {
	s := &settings{makers: make(map[claim.Setting]func(ssa.Instruction) bool)}
	for _, imported := range pkg.Imports() {
		switch path := imported.Path(); {
		case path == "net/http":
			s.makers[claim.SameSiteCookies] = limitsCookie
		case strings.HasPrefix(path, "github.com/gofiber/fiber"):
			s.makers[claim.FiberCopies] = copiesFiberTexts
		}
	}
	return s
}

// examine adds the settings that fn makes. fn can be nil.
func (s *settings) examine(fn *ssa.Function) {
	if fn == nil {
		return
	}
	for setting, makes := range s.makers {
		if index, known := slices.BinarySearch(s.found, setting); !known && engine.AnyInstr(fn, makes) {
			s.found = slices.Insert(s.found, index, setting)
		}
	}
}

// fiberConfigs has the types of the configuration of fiber.
var fiberConfigs = []string{"*github.com/gofiber/fiber.Settings", "*github.com/gofiber/fiber/v2.Config", "*github.com/gofiber/fiber/v3.Config"}

// copiesFiberTexts reports whether instr sets the field Immutable of the configuration of fiber. A value that is not
// constant can be true.
func copiesFiberTexts(instr ssa.Instruction) bool {
	store, ok := instr.(*ssa.Store)
	if !ok {
		return false
	}
	address, ok := store.Addr.(*ssa.FieldAddr)
	if !ok || !slices.ContainsFunc(fiberConfigs, func(name string) bool { return engine.TypeIs(address.X.Type(), name) }) {
		return false
	}
	if field, ok := engine.FieldVar(address); !ok || field.Name() != "Immutable" {
		return false
	}
	value, ok := store.Val.(*ssa.Const)
	return !ok || value.Value != nil && constant.BoolVal(value.Value)
}

// limitsCookie reports whether instr uses the constant SameSiteLaxMode or SameSiteStrictMode of net/http. A comparison
// with it does not count, because a function that writes any cookie has one.
func limitsCookie(instr ssa.Instruction) bool {
	if _, compares := instr.(*ssa.BinOp); compares {
		return false
	}
	const lax, strict = 2, 3
	var operands [8]*ssa.Value
	return slices.ContainsFunc(instr.Operands(operands[:0]), func(operand *ssa.Value) bool {
		if operand == nil {
			return false
		}
		value, ok := (*operand).(*ssa.Const)
		return ok && value.Value != nil && engine.TypeIs(value.Type(), "net/http.SameSite") && (value.Int64() == lax || value.Int64() == strict)
	})
}
