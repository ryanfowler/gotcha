package httpserver

import (
	"fmt"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// CheckCanceledGoroutines reports a function that starts a goroutine, and then returns at
// once and cancels the context of the goroutine:
//
//	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
//	defer cancel()
//	go s.refresh(ctx) // stops at once
func CheckCanceledGoroutines(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		var starts []*ssa.Go
		var made []*ssa.Call
		var defers []*ssa.Defer
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				switch x := instr.(type) {
				case *ssa.Go:
					starts = append(starts, x)
				case *ssa.Defer:
					defers = append(defers, x)
				case *ssa.Call:
					if callee := engine.CalleeOf(&x.Call); callee != nil && callee.Pkg() != nil && callee.Pkg().Path() == "context" && x.Call.Signature().Results().Len() == 2 {
						made = append(made, x)
					}
				}
			}
		}
		if len(starts) == 0 || len(made) == 0 || len(defers) == 0 {
			continue
		}
		var cancels [][]*ssa.Defer
		for _, start := range starts {
			if endsAfter(start) == nil || !returnsAtOnce(start) {
				continue
			}
			if cancels == nil {
				cancels = make([][]*ssa.Defer, len(made))
				for i, m := range made {
					for _, d := range defers {
						if inspect.Cancels(d, m) {
							cancels[i] = append(cancels[i], d)
						}
					}
				}
			}
			for i, m := range made {
				if j := slices.IndexFunc(cancels[i], func(d *ssa.Defer) bool {
					return engine.Dominates(d, start) || engine.MayPrecede(start, d, nil)
				}); j >= 0 {
					checkCanceledGoroutine(c, fn, start, m, cancels[i][j])
				}
			}
		}
	}
}

// checkCanceledGoroutine reports the goroutine of start if it needs the context that the
// call made gives. fn returns at once after start, and cancel then ends the context.
func checkCanceledGoroutine(c *inspect.Checker, fn *ssa.Function, start *ssa.Go, made *ssa.Call, cancel *ssa.Defer) {
	callee := start.Call.StaticCallee()
	u := requestUses{parts: make(map[ssa.Value]inspect.RequestPart), seen: make(map[*ssa.Function]bool)}
	for _, ref := range *made.Referrers() {
		if ctx, ok := ref.(*ssa.Extract); ok && ctx.Index == 0 {
			if callee == fn && !slices.Contains(start.Call.Args, ssa.Value(ctx)) {
				return // each run of fn makes its own context
			}
			u.parts[ctx] = inspect.RequestCtx
		}
	}
	if callee != nil && len(callee.Blocks) > 0 {
		u.call(&start.Call, 0)
	} else {
		u.examine(start, 0)
	}
	if u.use == nil {
		return
	}
	c.Emit(fn, report.RuleAfterCancel, engine.PosOf(u.use), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the goroutine uses a context that the function cancels at once",
		fmt.Sprintf("the goroutine that starts at %s needs this context, but the function returns directly after the go statement, and the deferred call at %s then cancels the context; wait for the goroutine, or cancel the context after its end",
			c.At(start.Pos()), c.At(cancel.Pos())),
		[]report.Evidence{
			{Pos: cancel.Pos(), Label: "this call cancels the context when the function returns"},
			{Pos: start.Pos(), Label: "the function starts a goroutine, and does not wait for it"},
			{Pos: engine.PosOf(u.use), Label: "the goroutine uses the context", Kind: report.StepConflict},
		})
}

// returnsAtOnce reports whether the function of start does nothing after start that can
// take time.
func returnsAtOnce(start *ssa.Go) bool {
	return !engine.AnyInstr(start.Parent(), func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if !ok || !engine.MayPrecede(start, call, nil) {
			return false
		}
		if _, builtin := call.Call.Value.(*ssa.Builtin); builtin {
			return false
		}
		callee := engine.CalleeOf(&call.Call)
		return callee == nil || !logName.Matches(callee.Name()) && !isQuick(callee.FullName())
	})
}

// isQuick reports whether a function of the standard library, with this name, usually takes
// almost no time.
func isQuick(name string) bool {
	return slices.Contains([]string{
		"(*sync.Mutex).Lock", "(*sync.Mutex).Unlock", "(*sync.RWMutex).Unlock", "(*sync.RWMutex).RUnlock",
		"fmt.Println", "fmt.Printf", "fmt.Sprintf", "fmt.Errorf", "time.Now", "time.Since", "errors.New",
	}, name)
}
