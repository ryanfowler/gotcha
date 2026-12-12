package inference

import (
	"cmp"
	"go/types"
	"maps"
	"slices"

	"github.com/ryanfowler/goguard/internal/engine"
	"github.com/ryanfowler/goguard/internal/report"
)

// matrix builds the lock-access matrix of one struct.
func (r *runner) matrix(s *structStats) report.LockMatrixReport {
	pos := r.pass.Fset.Position(s.obj.Pos())
	m := report.LockMatrixReport{
		Package:  r.pass.Pkg.Path(),
		Struct:   s.obj.Name(),
		File:     pos.Filename,
		Line:     pos.Line,
		Skipped:  s.skip,
		Outliers: s.findings,
	}
	methods := make(map[string]bool)
	for _, f := range r.sortedFields(s) {
		row := report.MatrixField{
			Name:      f.name,
			Type:      types.TypeString(f.v.Type(), types.RelativeTo(r.pass.Pkg)),
			Protected: f.protected,
			Total:     f.total,
		}
		if f.hasGuard {
			row.Guard = f.guardName
		}
		accesses := slices.Clone(f.accesses)
		slices.SortFunc(accesses, func(a, b *access) int { return cmp.Compare(a.touch.Pos, b.touch.Pos) })
		for _, a := range accesses {
			t := a.touch
			p := r.pass.Fset.Position(t.Pos)
			cell := report.MatrixCell{
				Method: engine.Frame(t.Fn).Name(),
				Kind:   t.Kind.String(),
				Status: a.status,
				Reason: a.exempt,
				Held:   t.Locks.String(),
				File:   p.Filename,
				Line:   p.Line,
				Column: p.Column,
			}
			if s.skip != "" {
				cell.Status, cell.Reason = report.CellExempt, s.skip
			} else if cell.Status == "" {
				cell.Status = report.CellExempt
			}
			methods[cell.Method] = true
			row.Cells = append(row.Cells, cell)
		}
		m.Fields = append(m.Fields, row)
	}
	m.Methods = slices.Sorted(maps.Keys(methods))
	return m
}
