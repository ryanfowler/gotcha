package lockset

import (
	"go/token"
	"go/types"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// NoWaitAnalyzer computes which functions cannot wait for another goroutine
// (other than acquiring a mutex) and exports a compact package fact so callers
// in other packages can avoid false-negative wait suppression.
var NoWaitAnalyzer = &analysis.Analyzer{
	Name:       "gotchanowait",
	Doc:        "identifies functions proven unable to wait for another goroutine",
	Requires:   []*analysis.Analyzer{engine.Analyzer},
	FactTypes:  []analysis.Fact{new(facts.NoWait)},
	ResultType: reflect.TypeFor[*WaitResult](),
	Run:        runNoWait,
}

// WaitResult holds the wait-free analysis result for one package.
type WaitResult struct {
	pkg          *ssa.Package
	mayWait      map[*ssa.Function]bool
	quietForeign map[*types.Package][]string
}

// IsQuietForeign reports whether obj (a function from another package) was
// proven unable to wait for another goroutine by its package's NoWait fact.
func (w *WaitResult) IsQuietForeign(obj *types.Func) bool {
	if w == nil || obj == nil || obj.Pkg() == nil {
		return false
	}
	list := w.quietForeign[obj.Pkg()]
	if len(list) == 0 {
		return false
	}
	k := funcKey(obj)
	if k == "" {
		return false
	}
	_, found := slices.BinarySearch(list, k)
	return found
}

// CanWait reports whether instr (executed directly in a function body, where a
// defer runs at return rather than at the defer statement) can wait for another
// goroutine other than for a lock.
func (w *WaitResult) CanWait(instr ssa.Instruction) bool {
	if w == nil {
		return true
	}
	if _, isDefer := instr.(*ssa.Defer); isDefer {
		return false
	}
	return w.instrWaits(instr)
}

func (w *WaitResult) instrWaits(instr ssa.Instruction) bool {
	switch x := instr.(type) {
	case *ssa.Select, *ssa.Send:
		return true
	case *ssa.UnOp:
		return x.Op == token.ARROW && !IsTimerRecv(x.X)
	case *ssa.Call, *ssa.Defer:
		common := instr.(ssa.CallInstruction).Common()
		if _, ok := common.Value.(*ssa.Builtin); ok || IsLockOp(common) {
			return false
		}
		callee := common.StaticCallee()
		if callee == nil {
			return !IsErrorInvoke(common)
		}
		if local := w.resolveLocal(callee); local != nil {
			if wait, ok := w.mayWait[local]; ok {
				return wait
			}
		}
		if orig := callee.Origin(); orig != nil {
			callee = orig
		}
		return w.foreignCallWaits(common, callee)
	}
	return false
}

// resolveLocal returns the analyzed package-local function corresponding to fn,
// unwrapping generic instantiations and synthetic promoted/bound method wrappers.
func (w *WaitResult) resolveLocal(fn *ssa.Function) *ssa.Function {
	if fn == nil || w.pkg == nil {
		return nil
	}
	if orig := fn.Origin(); orig != nil {
		fn = orig
	}
	if fn.Package() == w.pkg && len(fn.Blocks) > 0 {
		return fn
	}
	if obj, ok := fn.Object().(*types.Func); ok && obj != nil && obj.Pkg() == w.pkg.Pkg && w.pkg.Prog != nil {
		if target := w.pkg.Prog.FuncValue(obj.Origin()); target != nil && target.Package() == w.pkg && len(target.Blocks) > 0 {
			return target
		}
	}
	return nil
}

func (w *WaitResult) foreignCallWaits(common *ssa.CallCommon, callee *ssa.Function) bool {
	if w.isQuietCall(common, callee) {
		return false
	}
	obj, ok := callee.Object().(*types.Func)
	if !ok || obj == nil {
		return true
	}
	return !w.IsQuietForeign(obj)
}

func runNoWait(pass *analysis.Pass) (any, error) {
	prog := pass.ResultOf[engine.Analyzer].(*engine.Program)
	res := &WaitResult{
		pkg:     prog.SSA.Pkg,
		mayWait: make(map[*ssa.Function]bool, len(prog.Funcs)),
	}
	for _, fn := range prog.Funcs {
		if len(fn.Blocks) > 0 {
			res.mayWait[fn] = false
		}
	}
	// Import NoWait package facts only for foreign packages actually called
	// from this package, avoiding pass.AllPackageFacts over all transitive deps.
	loadForeign := func(pkg *types.Package) {
		if pkg == nil || pkg == pass.Pkg {
			return
		}
		if _, seen := res.quietForeign[pkg]; seen {
			return
		}
		if res.quietForeign == nil {
			res.quietForeign = make(map[*types.Package][]string)
		}
		var nw facts.NoWait
		pass.ImportPackageFact(pkg, &nw)
		// nw.Funcs is exported sorted and treated read-only (nil on miss).
		res.quietForeign[pkg] = nw.Funcs
	}
	for _, fn := range prog.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				switch instr.(type) {
				case *ssa.Call, *ssa.Defer:
					common := instr.(ssa.CallInstruction).Common()
					callee := common.StaticCallee()
					if callee == nil || callee.Package() == res.pkg {
						continue
					}
					if orig := callee.Origin(); orig != nil {
						callee = orig
					}
					if obj, ok := callee.Object().(*types.Func); ok && obj != nil {
						loadForeign(obj.Pkg())
					}
				}
			}
		}
	}

	res.findWaits(prog.Funcs)

	var exported []string
	for _, fn := range prog.Funcs {
		if fn.Parent() != nil || len(fn.Blocks) == 0 || res.mayWait[fn] {
			continue
		}
		obj, ok := fn.Object().(*types.Func)
		if !ok || obj == nil || obj.Pkg() != pass.Pkg || !obj.Exported() || obj.Origin() != obj {
			continue
		}
		if k := funcKey(obj); k != "" {
			exported = append(exported, k)
		}
	}
	if len(exported) > 0 {
		slices.Sort(exported)
		exported = slices.Compact(exported)
		pass.ExportPackageFact(&facts.NoWait{Funcs: exported})
	}
	return res, nil
}

// findWaits sets mayWait for each function that contains an instruction that can
// wait, and for its direct and indirect users in the package.
func (w *WaitResult) findWaits(funcs []*ssa.Function) {
	waits := func(fn *ssa.Function) bool {
		return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
			return slices.ContainsFunc(b.Instrs, w.instrWaits)
		})
	}
	// users holds the functions that call a function of the package, or pass it
	// to a call. Only they can wait because that function waits.
	users := make(map[*ssa.Function][]*ssa.Function)
	var work []*ssa.Function
	for _, fn := range funcs {
		if len(fn.Blocks) == 0 {
			continue
		}
		if waits(fn) {
			w.mayWait[fn] = true
			work = append(work, fn)
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				switch instr.(type) {
				case *ssa.Call, *ssa.Defer:
					common := instr.(ssa.CallInstruction).Common()
					if used := w.resolveLocal(common.StaticCallee()); used != nil {
						users[used] = append(users[used], fn)
					}
					for _, arg := range common.Args {
						if used := w.resolveLocal(funcOf(arg)); used != nil {
							users[used] = append(users[used], fn)
						}
					}
				}
			}
		}
	}
	for len(work) > 0 {
		used := work[len(work)-1]
		work = work[:len(work)-1]
		for _, fn := range users[used] {
			if !w.mayWait[fn] && waits(fn) {
				w.mayWait[fn] = true
				work = append(work, fn)
			}
		}
	}
}

// funcOf returns the function behind a function name or a closure, or nil.
func funcOf(v ssa.Value) *ssa.Function {
	switch x := v.(type) {
	case *ssa.Function:
		return x
	case *ssa.MakeClosure:
		fn, _ := x.Fn.(*ssa.Function)
		return fn
	}
	return nil
}

// funcKey returns a stable identifier for a package-level function or method
// on a named receiver within its declaring package (e.g., "QuietHelper" or
// "Store.Get"), or "" if the receiver is not a named type.
func funcKey(obj *types.Func) string {
	obj = obj.Origin()
	recv := obj.Signature().Recv()
	if recv == nil {
		return obj.Name()
	}
	t := types.Unalias(recv.Type())
	if ptr, ok := t.(*types.Pointer); ok {
		t = types.Unalias(ptr.Elem())
	}
	if named, ok := t.(*types.Named); ok {
		return named.Origin().Obj().Name() + "." + obj.Name()
	}
	return ""
}

// IsTimerRecv reports whether ch is a channel from package time (a Timer.C,
// Ticker.C, or time.After/Tick result). Receiving from a real timer does not
// synchronize with another goroutine in the program.
func IsTimerRecv(ch ssa.Value) bool {
	switch x := ch.(type) {
	case *ssa.UnOp:
		if f, ok := x.X.(*ssa.FieldAddr); ok && x.Op == token.MUL {
			if ptr, ok := f.X.Type().Underlying().(*types.Pointer); ok {
				if named, ok := types.Unalias(ptr.Elem()).(*types.Named); ok && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == "time" {
					name := named.Obj().Name()
					return name == "Timer" || name == "Ticker"
				}
			}
		}
	case *ssa.Call:
		callee := x.Call.StaticCallee()
		if callee != nil && callee.Object() != nil && callee.Object().Pkg() != nil {
			return callee.Object().Pkg().Path() == "time"
		}
	}
	return false
}

// IsErrorInvoke reports whether common is an interface call on the built-in
// error type (err.Error()). Error formatting is assumed not to wait for
// another goroutine.
func IsErrorInvoke(common *ssa.CallCommon) bool {
	return common.IsInvoke() && types.Identical(common.Value.Type(), types.Universe.Lookup("error").Type())
}

// isQuietCall reports whether a static call to a standard library function
// cannot wait for another goroutine, taking its arguments into account (e.g.
// callbacks, iterators, and I/O interfaces can wait).
func (w *WaitResult) isQuietCall(common *ssa.CallCommon, callee *ssa.Function) bool {
	obj, ok := callee.Object().(*types.Func)
	if !ok || obj.Pkg() == nil {
		return false
	}
	path := obj.Pkg().Path()
	if !isQuietPkg(path) {
		return false
	}
	if path == "fmt" && strings.HasPrefix(obj.Name(), "Scan") {
		return false // fmt.Scan* reads os.Stdin
	}
	for i, arg := range common.Args {
		if i == 0 && callee.Signature.Recv() != nil {
			continue
		}
		if w.argMayWait(arg) {
			return false
		}
	}
	return true
}

// argMayWait reports whether passing arg to a stdlib function could cause the
// call to wait: function values (including iter.Seq) that are not known local
// wait-free functions, or non-error interfaces with methods (such as io.Reader,
// io.Writer, fs.FS, sort.Interface).
func (w *WaitResult) argMayWait(arg ssa.Value) bool {
	switch u := arg.Type().Underlying().(type) {
	case *types.Signature:
		if local := w.resolveLocal(funcOf(arg)); local != nil {
			if wait, ok := w.mayWait[local]; ok {
				return wait
			}
		}
		return true
	case *types.Interface:
		return u.NumMethods() > 0 && !types.Identical(arg.Type(), types.Universe.Lookup("error").Type())
	}
	return false
}

// isQuietPkg reports whether path is a standard library package whose
// functions only compute (assuming no waiting callback or I/O interface
// argument is passed).
func isQuietPkg(path string) bool {
	switch path {
	case "errors", "fmt", "time", "cmp", "slices", "maps", "sort", "bytes", "strings", "strconv",
		"log", "log/slog", "html", "net/netip", "net/url", "path", "path/filepath", "regexp",
		"encoding/ascii85", "encoding/base32", "encoding/base64", "encoding/binary", "encoding/hex", "encoding/pem",
		"crypto/md5", "crypto/sha1", "crypto/sha256", "crypto/sha512", "crypto/subtle":
		return true
	}
	for _, prefix := range []string{"math", "unicode", "hash"} {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return true
		}
	}
	return false
}
