package inspect

import (
	"go/token"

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
		return s.duration(made.Call.Args[1])
	case IsContextFunc(made, "WithDeadline", "WithDeadlineCause"):
		return s.deadline(made.Call.Args[1]).timeLimit
	}
	return timeLimit{}
}

// moment is a time, compared with the time when the code makes the context.
type moment struct {
	timeLimit
	fromNow bool // the time comes from time.Now
	exact   bool // the time is the result of time.Now, without a change
}

// deadline examines the time t. Only the listed methods of a time from time.Now have a known effect. If the code shows nothing about t, the
// call can succeed, as each call.
func (s *contextSearch) deadline(t ssa.Value) moment {
	t = engine.Origin(t)
	return s.deadlines.Of(t, moment{}, func() moment { return s.findDeadline(t) })
}

// findDeadline is deadline for a time that the search does not know.
func (s *contextSearch) findDeadline(t ssa.Value) moment {
	switch x := t.(type) {
	case *ssa.Const:
		return moment{timeLimit: timeLimit{past: true}} // the zero time
	case *ssa.Parameter:
		return moment{timeLimit: timeLimit{given: true}}
	case *ssa.Phi:
		return s.eitherDeadline(x)
	case *ssa.Call:
		callee := x.Call.StaticCallee()
		if engine.SSAFuncIs(callee, "time.Now") {
			return moment{timeLimit{past: true}, true, true}
		}
		if callee == nil || callee.Signature.Recv() == nil || !engine.TypeIs(callee.Signature.Recv().Type(), "time.Time") {
			return moment{}
		}
		base := s.deadline(x.Call.Args[0])
		switch {
		case !base.fromNow:
			return moment{timeLimit: timeLimit{given: base.given}}
		case engine.SSAFuncIs(callee, "(time.Time).UTC", "(time.Time).Local", "(time.Time).In"):
			return base
		case engine.SSAFuncIs(callee, "(time.Time).Truncate"):
			return base.earlier()
		case engine.SSAFuncIs(callee, "(time.Time).Add"):
			return base.plus(s.duration(x.Call.Args[1]))
		}
		return base.unsure()
	}
	return moment{}
}

func (m moment) unsure() moment {
	return moment{timeLimit: timeLimit{possiblyPast: true, given: m.given}, fromNow: true}
}

// earlier returns a time before m, or m.
func (m moment) earlier() moment {
	if !m.past {
		return m.unsure()
	}
	m.exact = false
	return m
}

// plus returns the time m after the duration d.
func (m moment) plus(d timeLimit) moment {
	m.given = m.given || d.given
	switch {
	case d.past:
		return m.earlier()
	case d.possiblyPast, m.past && !m.exact:
		return m.unsure()
	case m.past:
		return moment{timeLimit: timeLimit{given: m.given}, fromNow: true}
	}
	return m
}

// eitherDeadline examines a choice between times.
func (s *contextSearch) eitherDeadline(phi *ssa.Phi) moment {
	all, some, either := true, false, moment{}
	for _, edge := range phi.Edges {
		one := s.deadline(edge)
		all, some = all && one.past, some || one.past || one.possiblyPast
		either.given, either.fromNow = either.given || one.given, either.fromNow || one.fromNow
	}
	either.past, either.possiblyPast = all, some && !all
	return either
}

// duration examines d, the time from now to the limit. If the code shows nothing about d, the call can succeed, as each call.
func (s *contextSearch) duration(d ssa.Value) timeLimit {
	d = engine.Origin(d)
	return s.durations.Of(d, timeLimit{}, func() timeLimit { return s.findDuration(d) })
}

// findDuration is duration for a value that the search does not know.
func (s *contextSearch) findDuration(d ssa.Value) timeLimit {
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
		return s.duration(x.X)
	case *ssa.UnOp:
		if x.Op == token.SUB {
			return timeLimit{possiblyPast: true}
		}
	case *ssa.BinOp: // such as n * time.Second
		if n, ok := IntConst(x.Y); ok && n > 0 && x.Op == token.MUL {
			return s.duration(x.X)
		}
		if n, ok := IntConst(x.X); ok && n > 0 && x.Op == token.MUL {
			return s.duration(x.Y)
		}
	}
	past := 0
	for _, v := range values {
		one := s.duration(v)
		limit.possiblyPast = limit.possiblyPast || one.past || one.possiblyPast
		limit.given = limit.given || one.given
		if one.past {
			past++
		}
	}
	limit.past = known && len(values) > 0 && past == len(values)
	return limit
}
