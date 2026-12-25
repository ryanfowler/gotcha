package misuse

import (
	"cmp"
	"fmt"
	"go/types"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// Go initializes the package variables before it runs main. A variable that reads the environment then does not see
// the values of a file that main loads:
//
//	package auth
//
//	var key = []byte(os.Getenv("JWT_SECRET")) // empty
//
//	package main
//
//	func main() {
//		godotenv.Load()
//	}
//
// Any code that possibly loads the values during the initialization makes the order uncertain, so the rule is then
// silent. But a function init runs after the variables of its own package.

var (
	// systemName matches the names that the system or the shell sets, and not a file of the program.
	systemName = inspect.NameWords{
		MatchCase: true,
		Is: inspect.Words("HOME PATH USER USERNAME LOGNAME PWD SHELL TERM TMPDIR TEMP TMP LANG HOSTNAME APPDATA LOCALAPPDATA USERPROFILE " +
			"GOPATH GOROOT GOOS GOARCH CI EDITOR DISPLAY NO_COLOR"),
		Starts: inspect.Words("LC_ XDG_ KUBERNETES_ AWS_LAMBDA_"),
	}
)

// envFuncs holds the functions that use the environment directly.
var envFuncs = func() map[string]facts.EnvUse {
	funcs := map[string]facts.EnvUse{
		"os.Getenv":      {Reads: facts.EnvProcess},
		"os.LookupEnv":   {Reads: facts.EnvProcess},
		"syscall.Getenv": {Reads: facts.EnvProcess},
		"os.Setenv":      {Prepares: facts.EnvProcess},
	}
	add := func(pkg string, use facts.EnvUse, names ...string) {
		for _, name := range names {
			funcs[pkg+"."+name] = use
		}
	}
	const viper = "github.com/spf13/viper"
	add("github.com/joho/godotenv", facts.EnvUse{Loads: facts.EnvProcess, Prepares: facts.EnvProcess}, "Load", "Overload")
	add("github.com/subosito/gotenv", facts.EnvUse{Loads: facts.EnvProcess, Prepares: facts.EnvProcess},
		"Load", "OverLoad", "MustLoad", "MustOverLoad", "Apply", "OverApply")
	add(viper, facts.EnvUse{Loads: facts.EnvViper, Prepares: facts.EnvViper}, "ReadInConfig", "MergeInConfig", "ReadConfig", "MergeConfig")
	add(viper, facts.EnvUse{Prepares: facts.EnvViper}, "AutomaticEnv", "BindEnv", "BindPFlag", "BindPFlags", "BindFlagValue", "BindFlagValues",
		"Set", "SetDefault", "AddRemoteProvider", "ReadRemoteConfig", "MergeConfigMap")
	add(viper, facts.EnvUse{Reads: facts.EnvViper}, "Get", "GetString", "GetBool", "GetInt", "GetInt32", "GetInt64", "GetUint", "GetUint16",
		"GetUint32", "GetUint64", "GetFloat64", "GetTime", "GetDuration", "GetIntSlice", "GetStringSlice", "GetStringMap", "GetStringMapString",
		"GetStringMapStringSlice", "GetSizeInBytes")
	return funcs
}()

// envUses holds what the functions of a package do with the environment.
type envUses struct {
	pass  *analysis.Pass
	known map[*ssa.Function]facts.EnvUse // also has the functions of other packages that the package uses
	early facts.EarlyEnv
	own   []earlyRead     // the reads of the package itself that come before each load in it
	first facts.EnvSource // the sources that these initializers, or the imports, can give values to
	deps  map[*types.Package]*facts.EarlyEnv
}

// An earlyRead is a call that reads the environment for a package variable.
type earlyRead struct {
	call *ssa.Call
	facts.EarlyRead
}

// EnvAnalyzer finds the code that reads the environment, or loads a file into it. It exports its results as facts, so
// that the leaks module sees the order of the initialization for all the packages of a program.
var EnvAnalyzer = &analysis.Analyzer{
	Name:       "gotchaenv",
	Doc:        "finds the functions and the package variables that use the environment",
	Requires:   []*analysis.Analyzer{engine.Analyzer},
	FactTypes:  []analysis.Fact{new(facts.EnvUse), new(facts.EarlyEnv)},
	ResultType: reflect.TypeFor[*envUses](),
	Run: func(pass *analysis.Pass) (any, error) {
		prog := pass.ResultOf[engine.Analyzer].(*engine.Program)
		e := &envUses{pass: pass, known: map[*ssa.Function]facts.EnvUse{}, deps: map[*types.Package]*facts.EarlyEnv{}}
		for _, fact := range pass.AllPackageFacts() {
			if early, ok := fact.Fact.(*facts.EarlyEnv); ok {
				e.deps[fact.Package] = early
			}
		}
		// A function can use one that comes later, so the search continues until it finds nothing new. It only adds to the
		// results, so it ends.
		for found := true; found; {
			found = false
			for _, fn := range prog.Funcs {
				if use := e.examine(fn, e.known[fn]); use != e.known[fn] {
					e.known[fn], found = use, true
				}
			}
		}
		for _, fn := range prog.Funcs {
			if obj, ok := fn.Object().(*types.Func); ok && obj.Origin() == obj && e.known[fn] != (facts.EnvUse{}) {
				use := e.known[fn]
				pass.ExportObjectFact(obj, &use)
			}
		}
		e.examineInit(prog)
		if e.early.Prepares != 0 || len(e.early.Reads) > 0 || len(e.early.Changes) > 0 {
			early := e.early // a pointer into e would keep the code of the package in memory
			pass.ExportPackageFact(&early)
		}
		return e, nil
	},
}

// useOf returns what fn does with the environment.
func (e *envUses) useOf(fn *ssa.Function) facts.EnvUse {
	use, ok := e.known[fn]
	if ok {
		return use
	}
	if obj, ok := fn.Object().(*types.Func); ok && obj.Pkg() != nil && obj.Pkg() != e.pass.Pkg {
		if use, ok = envFuncs[obj.FullName()]; !ok {
			e.pass.ImportObjectFact(obj.Origin(), &use)
		}
		e.known[fn] = use
	}
	return use
}

// examine adds to use what the body of fn does. A function that fn only names, such as an argument of Do of a sync.Once,
// can also run. If fn gives more than one value to its caller, only the first one counts.
func (e *envUses) examine(fn *ssa.Function, use facts.EnvUse) facts.EnvUse {
	eachUsed(fn, func(at ssa.Instruction, used *ssa.Function) {
		other := e.useOf(used)
		use.Loads |= other.Loads
		use.Prepares |= other.Prepares
		if call, ok := at.(*ssa.Call); ok && use.Reads == 0 && other.Reads != 0 && call.Call.StaticCallee() == used && other.Param < len(call.Call.Args) {
			if param, ok := call.Call.Args[other.Param].(*ssa.Parameter); ok {
				use.Reads, use.Param = other.Reads, slices.Index(fn.Params, param)
			}
		}
	})
	return use
}

// eachUsed calls visit for each function that an instruction of fn calls or names.
func eachUsed(fn *ssa.Function, visit func(ssa.Instruction, *ssa.Function)) {
	var operands []*ssa.Value // memory that the instructions share
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			operands = instr.Operands(operands[:0])
			for _, operand := range operands {
				if used, ok := (*operand).(*ssa.Function); ok {
					visit(instr, used)
				}
			}
		}
	}
}

// examineInit finds what the initialization of the package does: the initializers of its variables, and then its
// functions init.
func (e *envUses) examineInit(prog *engine.Program) {
	initial := prog.SSA.Pkg.Func("init")
	if initial == nil {
		return
	}
	eachUsed(initial, func(_ ssa.Instruction, used *ssa.Function) {
		prepares := e.useOf(used).Prepares
		e.early.Prepares |= prepares
		if !isInit(used) {
			e.first |= prepares
		}
	})
	for _, pkg := range e.pass.Pkg.Imports() {
		if pkg.Path() == "github.com/joho/godotenv/autoload" || pkg.Path() == "github.com/subosito/gotenv/autoload" {
			e.early.Prepares |= facts.EnvProcess
			e.first |= facts.EnvProcess
		}
	}
	changed := e.changedGlobals(prog)
	for global := range changed {
		if global.Pkg != prog.SSA.Pkg {
			e.early.Changes = append(e.early.Changes, global.Pkg.Pkg.Path()+"."+global.Name())
		}
	}
	slices.Sort(e.early.Changes)
	for _, read := range e.readsIn(initial, changed) {
		e.own = append(e.own, read)
		e.early.Reads = append(e.early.Reads, read.EarlyRead)
	}
	for _, fn := range prog.Funcs {
		if isInit(fn) {
			for _, read := range e.readsIn(fn, changed) {
				if !e.initLoads(prog) {
					e.own = append(e.own, read)
				}
				e.early.Reads = append(e.early.Reads, read.EarlyRead)
			}
		}
	}
}

// isInit reports whether fn is a function init of the source code.
func isInit(fn *ssa.Function) bool {
	return fn.Parent() == nil && fn.Signature.Recv() == nil && strings.HasPrefix(fn.Name(), "init#")
}

// readsIn returns the calls of fn that read the environment for a package variable that no other function changes.
func (e *envUses) readsIn(fn *ssa.Function, changed map[*ssa.Global]bool) []earlyRead {
	var reads []earlyRead
	eachUsed(fn, func(at ssa.Instruction, used *ssa.Function) {
		call, ok := at.(*ssa.Call)
		if !ok || call.Call.StaticCallee() != used {
			return
		}
		use := e.useOf(used)
		if use.Reads == 0 || use.Param >= len(call.Call.Args) {
			return
		}
		key, ok := inspect.StringConst(call.Call.Args[use.Param])
		pos := e.pass.Fset.Position(call.Pos())
		if !ok || key == "" || systemName.Matches(key) || strings.HasSuffix(pos.Filename, "_test.go") {
			return
		}
		if global := storedGlobal(call, map[ssa.Value]bool{}); global != nil && !changed[global] {
			reads = append(reads, earlyRead{call, facts.EarlyRead{
				Source: use.Reads, Key: key, Package: e.pass.Pkg.Path(), Var: global.Name(),
				At: fmt.Sprintf("%s:%d", filepath.Base(pos.Filename), pos.Line),
			}})
		}
	})
	return reads
}

// storedGlobal returns the package variable that gets v, or a value that the code makes from v, or nil.
func storedGlobal(v ssa.Value, seen map[ssa.Value]bool) *ssa.Global {
	if seen[v] || v.Referrers() == nil {
		return nil
	}
	seen[v] = true
	for _, ref := range *v.Referrers() {
		var next ssa.Value
		switch x := ref.(type) {
		case *ssa.Store:
			if x.Val != v {
				continue
			}
			next = x.Addr
			for next != nil {
				switch addr := next.(type) {
				case *ssa.FieldAddr:
					next = addr.X
					continue
				case *ssa.IndexAddr:
					next = addr.X
					continue
				case *ssa.Global:
					return addr
				}
				break
			}
		case ssa.Value:
			next = x
		}
		if next != nil {
			if global := storedGlobal(next, seen); global != nil {
				return global
			}
		}
	}
	return nil
}

// initLoads reports whether a function init of the package loads the file. The order of these functions is then important.
func (e *envUses) initLoads(prog *engine.Program) bool {
	return slices.ContainsFunc(prog.Funcs, func(fn *ssa.Function) bool { return isInit(fn) && e.known[fn].Loads != 0 })
}

// changedGlobals returns the package variables of the module that the package can change after the program loaded the file.
func (e *envUses) changedGlobals(prog *engine.Program) map[*ssa.Global]bool {
	early := !e.initLoads(prog)
	changed := map[*ssa.Global]bool{}
	var operands []*ssa.Value // memory that the instructions share
	for _, fn := range prog.Funcs {
		if early && isInit(fn) {
			continue // it runs before main, so it can only give the variable a different value too early
		}
		inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
			operands = instr.Operands(operands[:0])
			for _, operand := range operands {
				if global, ok := (*operand).(*ssa.Global); ok && !changed[global] && global.Pkg != nil && e.inModule(global.Pkg.Pkg) && !e.onlyReads(instr) {
					changed[global] = true
				}
			}
			return false
		})
	}
	return changed
}

// inModule reports whether pkg belongs to the module of the package, or can belong to it because the module is unknown.
func (e *envUses) inModule(pkg *types.Package) bool {
	return e.pass.Module == nil || e.pass.Module.Path == "" || pkg == e.pass.Pkg ||
		pkg.Path() == e.pass.Module.Path || strings.HasPrefix(pkg.Path(), e.pass.Module.Path+"/")
}

// inspect.OnlyReads reports whether use, which has the address of a variable or of a part of it, only reads the variable. If the
// variable has a pointer to a type of the module, any other code that gets the pointer can change the value. For a slice,
// a map, or a type of a different module, such as a connection to a database, only a write in this code counts.
func (e *envUses) onlyReads(use ssa.Instruction) bool {
	switch x := use.(type) {
	case *ssa.DebugRef, *ssa.BinOp:
		return true
	case *ssa.FieldAddr:
		return e.readsAll(x)
	case *ssa.IndexAddr:
		return e.readsAll(x)
	case *ssa.UnOp:
		switch t := x.Type().Underlying().(type) {
		case *types.Pointer:
			named, ok := types.Unalias(t.Elem()).(*types.Named)
			if !ok || named.Obj().Pkg() == nil || e.inModule(named.Obj().Pkg()) {
				return e.readsAll(x)
			}
		case *types.Slice, *types.Map:
		default:
			return true
		}
		return !slices.ContainsFunc(*x.Referrers(), func(ref ssa.Instruction) bool {
			switch part := ref.(type) {
			case *ssa.FieldAddr, *ssa.IndexAddr:
				return !e.onlyReads(ref)
			case *ssa.MapUpdate:
				return part.Map == x
			}
			return false
		})
	}
	return false
}

func (e *envUses) readsAll(address ssa.Value) bool {
	return !slices.ContainsFunc(*address.Referrers(), func(ref ssa.Instruction) bool { return !e.onlyReads(ref) })
}

// CheckEarlyEnv reports the package variables that read the environment before the program loads its file.
func CheckEarlyEnv(c *inspect.Checker) {
	env := c.Pass.ResultOf[EnvAnalyzer].(*envUses)
	prepared := env.first // the sources that can have values before the variables of this package
	var reads []facts.EarlyRead
	changes := slices.Clone(env.early.Changes)
	for pkg, early := range env.deps {
		prepared |= early.Prepares
		if env.inModule(pkg) {
			reads = append(reads, early.Reads...)
			changes = append(changes, early.Changes...)
		}
	}
	reads = slices.DeleteFunc(reads, func(read facts.EarlyRead) bool { return slices.Contains(changes, read.Package+"."+read.Var) })
	slices.SortStableFunc(reads, func(a, b facts.EarlyRead) int { return cmp.Compare(a.Package, b.Package) })
	for _, fn := range c.Prog.Funcs {
		main := c.Pass.Pkg.Name() == "main" && fn.Name() == "main" && fn.Parent() == nil
		if !main && !isInit(fn) || c.Skip(fn.Pos()) {
			continue
		}
		eachUsed(fn, func(at ssa.Instruction, used *ssa.Function) {
			loads := env.useOf(used).Loads
			for _, read := range env.own {
				if read.Source&loads != 0 && read.Source&prepared == 0 {
					reportOwnEarlyRead(c, read, at)
				}
			}
			if c.Pass.Pkg.Name() != "main" {
				return // a different package can load the file before
			}
			var late, others []facts.EarlyRead
			for _, read := range reads {
				if read.Source&loads != 0 && read.Source&prepared == 0 {
					late = append(late, read)
				} else {
					others = append(others, read)
				}
			}
			if len(late) > 0 {
				reportEarlyReads(c, fn, at, late)
				reads = others // one finding for each variable, although the program can load the file again
			}
		})
	}
}

const earlyEnvTitle = "a package variable reads the environment before the program loads its file"

func reportOwnEarlyRead(c *inspect.Checker, read earlyRead, load ssa.Instruction) {
	c.Emit(read.call.Parent(), report.RuleEarlyEnv, read.call.Pos(), read.Var, earlyEnvTitle,
		fmt.Sprintf("Go initializes %s before the code at %s loads the file, so %s does not have the value of %s in the file; read the value after the load, for example in a function",
			read.Var, c.At(engine.PosOf(load)), read.Var, read.Key),
		[]report.Evidence{
			{Pos: read.call.Pos(), Label: "the initializer reads " + read.Key + " here"},
			{Pos: engine.PosOf(load), Label: "the code loads the file here", Kind: report.StepConflict},
		})
}

// reportEarlyReads reports the variables of other packages. The finding is at the load, because only package main has
// the order of all the packages.
func reportEarlyReads(c *inspect.Checker, fn *ssa.Function, load ssa.Instruction, reads []facts.EarlyRead) {
	first := reads[0]
	more := ""
	if n := len(reads) - 1; n > 0 {
		more = fmt.Sprintf(" (and %d more)", n)
	}
	pos := engine.PosOf(load)
	c.Emit(fn, report.RuleEarlyEnv, pos, first.Package+"."+first.Var, earlyEnvTitle,
		fmt.Sprintf("this code loads the file after Go initialized %s.%s, which reads %s at %s%s, so the variable does not have the value in the file; read the value after the load, for example in a function",
			first.Package, first.Var, first.Key, first.At, more),
		[]report.Evidence{{Pos: pos, Label: "the code loads the file here", Kind: report.StepConflict}})
}
