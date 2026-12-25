package checks

import (
	"fmt"
	"go/token"
	"path/filepath"

	"github.com/ryanfowler/gotcha/internal/report"
	"github.com/ryanfowler/gotcha/internal/unsafeaudit/provenance"
)

// risk is the common end of most messages of uintptr-safepoint.
const risk = "the object can be freed or moved while only the uintptr refers to it"

// reportSafepoints implements uintptr-safepoint: a uintptr made from a Go
// pointer that is converted back to unsafe.Pointer after a GC safepoint.
// Package provenance finds these conversions.
func (c *checker) reportSafepoints() {
	at := func(pos token.Pos) string {
		p := c.pass.Fset.Position(pos)
		return fmt.Sprintf("%s:%d", filepath.Base(p.Filename), p.Line)
	}
	for _, sp := range c.prov.Safepoints {
		var title, msg string
		var evidence []report.Evidence
		switch sp.Source {
		case provenance.FromPointer:
			title = "uintptr is converted back to unsafe.Pointer after a GC safepoint"
			msg = title + fmt.Sprintf(" (%s at %s); %s", sp.HitLabel, at(sp.Hit), risk)
			evidence = []report.Evidence{
				{Pos: sp.Origin, Label: "pointer converted to uintptr"},
				{Pos: sp.Hit, Label: "GC safepoint: " + sp.HitLabel},
				{Pos: sp.Pos, Label: "uintptr converted back to unsafe.Pointer"},
			}
		case provenance.FromReflect:
			title = fmt.Sprintf("result of reflect.Value.%s is converted to unsafe.Pointer after a GC safepoint", sp.Name)
			msg = title + fmt.Sprintf(" (%s at %s); convert it in the same expression", sp.HitLabel, at(sp.Hit))
			evidence = []report.Evidence{
				{Pos: sp.Origin, Label: "address taken as a uintptr"},
				{Pos: sp.Hit, Label: "GC safepoint: " + sp.HitLabel},
				{Pos: sp.Pos, Label: "uintptr converted to unsafe.Pointer"},
			}
		case provenance.FromCall:
			title = fmt.Sprintf("uintptr returned by %s is converted to unsafe.Pointer", sp.Name)
			msg = title + "; " + risk
			evidence = []report.Evidence{
				{Pos: sp.Origin, Label: "uintptr returned by " + sp.Name},
				{Pos: sp.Pos, Label: "uintptr converted to unsafe.Pointer"},
			}
		case provenance.FromField, provenance.FromGlobal:
			place := "field " + sp.Name
			if sp.Source == provenance.FromGlobal {
				place = "variable " + sp.Name
			}
			title = fmt.Sprintf("uintptr loaded from %s is converted to unsafe.Pointer", place)
			msg = fmt.Sprintf("uintptr loaded from %s (stored at %s) is converted to unsafe.Pointer; %s", place, at(sp.Stored), risk)
			evidence = []report.Evidence{
				{Pos: sp.Stored, Label: "pointer stored as a uintptr in " + place},
				{Pos: sp.Origin, Label: "uintptr loaded"},
				{Pos: sp.Pos, Label: "uintptr converted to unsafe.Pointer"},
			}
		}
		c.emitTitled(sp.Fn, report.RuleUintptrSafepoint, sp.Pos, title, msg, evidence...)
	}
}
