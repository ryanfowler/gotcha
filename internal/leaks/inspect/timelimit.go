package inspect

import (
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// timeLimit tells whether the time limit of a context is in the past when the code makes the context, as in context.WithTimeout(ctx, 0). Such
// a context has ended from the start.
type timeLimit struct {
	past         bool // each run has such a limit
	possiblyPast bool // the code gives such a limit in some runs
	given        bool // the function gets the limit in a parameter, so its callers possibly give such a limit
}

func (l timeLimit) or(other timeLimit) timeLimit {
	return timeLimit{l.past || other.past, l.possiblyPast || other.possiblyPast, l.given || other.given}
}

// limitOf examines the limit of made, a call that makes a context with a time limit.
func (s *contextSearch) limitOf(made *ssa.Call) timeLimit {
	switch {
	case IsContextFunc(made, "WithTimeout", "WithTimeoutCause"):
		return s.duration(made.Call.Args[1], nil)
	case IsContextFunc(made, "WithDeadline", "WithDeadlineCause"):
		return s.deadline(made.Call.Args[1])
	}
	return timeLimit{}
}

// deadline examines the time t.
func (s *contextSearch) deadline(t ssa.Value) timeLimit {
	switch x := engine.Origin(t).(type) {
	case *ssa.Const:
		return timeLimit{past: true} // the zero time
	case *ssa.Parameter:
		return timeLimit{given: true}
	case *ssa.Call:
		switch callee := x.Call.StaticCallee(); {
		case engine.SSAFuncIs(callee, "time.Now"):
			return timeLimit{past: true}
		case engine.SSAFuncIs(callee, "(time.Time).Add"):
			if now, ok := engine.Origin(x.Call.Args[0]).(*ssa.Call); ok && engine.SSAFuncIs(now.Call.StaticCallee(), "time.Now") {
				return s.duration(x.Call.Args[1], nil)
			}
		}
	}
	return timeLimit{}
}

// duration examines d, the time from now to the limit. If the code shows nothing about d, the call can succeed, as each call.
func (s *contextSearch) duration(d ssa.Value, seen []ssa.Value) timeLimit {
	d = engine.Origin(d)
	if slices.Contains(seen, d) {
		return timeLimit{}
	}
	seen = append(slices.Clip(seen), d)
	values, known := s.c.Prog.ValuesOf(d)
	limit := timeLimit{}
	switch x := d.(type) {
	case *ssa.Const:
		n, ok := IntConst(x)
		return timeLimit{past: ok && n <= 0}
	case *ssa.Phi:
		values, known = x.Edges, true
	case *ssa.Parameter:
		limit.given = true
	case *ssa.Convert:
		return s.duration(x.X, seen)
	case *ssa.UnOp:
		if x.Op == token.SUB {
			return timeLimit{possiblyPast: true}
		}
	case *ssa.BinOp: // such as n * time.Second
		if n, ok := IntConst(x.Y); ok && n > 0 && x.Op == token.MUL {
			return s.duration(x.X, seen)
		}
		if n, ok := IntConst(x.X); ok && n > 0 && x.Op == token.MUL {
			return s.duration(x.Y, seen)
		}
	}
	past := 0
	for _, v := range values {
		one := s.duration(v, seen)
		limit.possiblyPast = limit.possiblyPast || one.past || one.possiblyPast
		limit.given = limit.given || one.given
		if one.past {
			past++
		}
	}
	limit.past = known && len(values) > 0 && past == len(values)
	return limit
}
