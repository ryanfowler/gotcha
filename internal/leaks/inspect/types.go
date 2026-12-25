package inspect

import (
	"go/types"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// IsString reports whether the values of t are texts.
func IsString(t types.Type) bool {
	basic, ok := t.Underlying().(*types.Basic)
	return ok && basic.Info()&types.IsString != 0
}

// IsBasic reports whether t is a basic type with one of the properties of info.
func IsBasic(t types.Type, info types.BasicInfo) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Info()&info != 0
}

// IsTicker reports whether t is a pointer to a ticker or a timer of the package time.
func IsTicker(t types.Type) bool {
	return IsPointerTo(t, "time.Ticker") || IsPointerTo(t, "time.Timer")
}

// IsPointerTo reports whether t is a pointer to the type with the given name.
func IsPointerTo(t types.Type, name string) bool { return engine.TypeIs(t, "*"+name) }
