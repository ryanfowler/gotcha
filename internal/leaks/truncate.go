package leaks

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// A file that a function opens with os.O_CREATE, but without os.O_TRUNC, can exist and be longer
// than the new content. The end of the old content then stays in the file:
//
//	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
//	...
//	err = json.NewEncoder(f).Encode(config) // {"a":1}"b":2}
//
// The rule looks only at functions that write the file from its start to its end. It does not
// report a file that is probably new; see newFileSign.

// checkTruncates reports the files that a function writes again without os.O_TRUNC.
func (c *checker) checkTruncates() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) || fn.Pkg != nil && testPackage.MatchString(fn.Pkg.Pkg.Path()) || c.helpsTests(fn) {
			continue
		}
		for _, b := range fn.Blocks {
			if unreachableBlock(b) {
				continue
			}
			for _, instr := range b.Instrs {
				open, ok := instr.(*ssa.Call)
				if !ok || !keepsContent(&open.Call) {
					continue
				}
				file := acquired(open).value
				if file == nil {
					continue
				}
				var write *ssa.CallCommon
				if onlyWrites(file, &write) && write != nil && !c.isNewFile(open, open.Call.Args[0], 0) {
					c.reportTruncate(fn, open, write)
				}
			}
		}
	}
}

// testPackage matches the packages with helpers for tests. They usually write to a new folder.
var testPackage = regexp.MustCompile(`(?i)(^|/|_)(internal/)?(test|mock|fake)[a-z]*(/|$)`)

// helpsTests reports whether the file of fn imports the package testing.
func (c *checker) helpsTests(fn *ssa.Function) bool {
	for _, file := range c.pass.Files {
		if file.FileStart <= fn.Pos() && fn.Pos() < file.FileEnd {
			return slices.ContainsFunc(file.Imports, func(spec *ast.ImportSpec) bool { return spec.Path.Value == `"testing"` })
		}
	}
	return false
}

// keepsContent reports whether call opens a file for a write, makes the file if it does not
// exist, and keeps its content if it does.
func keepsContent(call *ssa.CallCommon) bool {
	callee := call.StaticCallee()
	if callee == nil || callee.String() != "os.OpenFile" {
		return false
	}
	flags, ok := intConstVal(call.Args[1])
	has := func(name string) bool {
		flag, ok := callee.Pkg.Pkg.Scope().Lookup(name).(*types.Const) // the value depends on the system
		if !ok {
			return false
		}
		value, _ := constant.Int64Val(constant.ToInt(flag.Val()))
		return flags&value != 0
	}
	return ok && has("O_CREATE") && (has("O_WRONLY") || has("O_RDWR")) && !has("O_TRUNC") && !has("O_APPEND") && !has("O_EXCL")
}

// onlyWrites reports whether the function does no more with a file than write it from its start,
// change its mode, and close it. It stores a call that writes in write.
func onlyWrites(file ssa.Value, write **ssa.CallCommon) bool {
	for _, ref := range *file.Referrers() {
		switch ref := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.MakeInterface:
			if !onlyWrites(ref, write) {
				return false
			}
		case *ssa.Store: // a closure uses the file
			variable, ok := ref.Addr.(*ssa.Alloc)
			if !ok || ref.Val != file {
				return false
			}
			if _, ok := engine.SoleValue(variable); !ok || !eachLoad(variable, func(load ssa.Value) bool { return onlyWrites(load, write) }) {
				return false
			}
		case ssa.CallInstruction:
			call := ref.Common()
			if _, start := ref.(*ssa.Go); start {
				return false
			}
			callee := calleeOf(call)
			if callee == nil {
				return false
			}
			switch name := callee.Name(); {
			case !call.IsInvoke() && callee.Signature().Recv() != nil && call.Args[0] == file:
				if !slices.Contains([]string{"Write", "WriteString", "ReadFrom", "Close", "Chmod", "Chown", "Name", "Sync"}, name) {
					return false
				}
				if strings.HasPrefix(name, "Write") || name == "ReadFrom" {
					*write = call
				}
			case makesWriter.MatchString(callee.FullName()) && call.Args[0] == file:
				*write = call
			default:
				return false
			}
		default:
			return false
		}
	}
	return true
}

// makesWriter matches the functions that write to their first argument, or give a writer that
// does.
var makesWriter = regexp.MustCompile(`^(io\.Copy(N|Buffer)?|io\.WriteString|fmt\.Fprint(f|ln)?|(bufio|compress/\w+|encoding/\w+)\.New(Writer|Encoder)(Size|Level)?)$`)

// eachLoad reports whether holds is true for each load of a variable, in its function and in the
// closures that capture it.
func eachLoad(variable ssa.Value, holds func(ssa.Value) bool) bool {
	return !slices.ContainsFunc(*variable.Referrers(), func(ref ssa.Instruction) bool {
		switch ref := ref.(type) {
		case *ssa.UnOp:
			return !holds(ref)
		case *ssa.MakeClosure:
			for i, bound := range ref.Bindings {
				if bound == variable && !eachLoad(ref.Fn.(*ssa.Function).FreeVars[i], holds) {
					return true
				}
			}
		}
		return false
	})
}

// newFileSign matches the names of the functions that show that a file does not exist, or that
// its content does not matter: a check of the file, a removal, a temporary folder, a random
// name, or an archive that the code extracts, usually to a new folder.
var newFileSign = regexp.MustCompile(`(?i)(^os\.(l?stat|rename|mkdirtemp|tempdir|createtemp)$|\.\w*(exist|remove|delete|clean|temp|tmp|uuid|rand|truncate|unlink)\w*$|^\(\*archive/(tar\.reader|zip\.file)\)|\(testing\.)`)

// newNameSign matches the functions that make a name from the time, from random data, or from the
// content of the file.
var newNameSign = regexp.MustCompile(`(?i)(^time\.Now$|^\(time\.Time\)\.|^(math|crypto)/rand[./]|\(\*?(math|crypto)/rand|\.\w*(uniq|nonce|random|hash|digest|checksum)\w*$|\.(gen|generate|new|make)_?(rand|str|string|name|id|key|file_?name)\w*$)`)

// isNewFile reports whether code before the instruction at shows that the file at path does not
// exist. It also examines the callers of the function, if the path is a parameter.
func (c *checker) isNewFile(at ssa.Instruction, path ssa.Value, depth int) bool {
	fn := at.Parent()
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if call, ok := instr.(ssa.CallInstruction); ok && engine.MayPrecede(instr, at, nil) {
				if callee := calleeOf(call.Common()); callee != nil && newFileSign.MatchString(callee.FullName()) {
					return true
				}
			}
			if load, ok := instr.(*ssa.UnOp); ok {
				if global, ok := load.X.(*ssa.Global); ok && global.Name() == "ErrNotExist" {
					return true
				}
			}
		}
	}
	param, special := c.pathParts(path, 0)
	if special {
		return true
	}
	if param == nil || depth == 2 {
		return false
	}
	index := slices.Index(fn.Params, param)
	for _, caller := range c.prog.Funcs {
		for _, b := range caller.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(ssa.CallInstruction)
				if ok && index >= 0 && call.Common().StaticCallee() == fn && caller != fn && c.isNewFile(instr, call.Common().Args[index], depth+1) {
					return true
				}
			}
		}
	}
	return false
}

// pathParts examines the values that make a path. It returns a parameter that is a part of the
// path, or nil, and whether the path is a device or has a name that is probably new.
func (c *checker) pathParts(path ssa.Value, depth int) (param *ssa.Parameter, special bool) {
	if depth == 8 {
		return nil, false
	}
	var parts []ssa.Value
	switch x := path.(type) {
	case *ssa.Parameter:
		return x, false
	case *ssa.Const:
		if x.Value == nil || x.Value.Kind() != constant.String {
			return nil, false
		}
		text := constant.StringVal(x.Value)
		return nil, strings.HasPrefix(text, "/dev/") || strings.HasPrefix(text, "/proc/") || strings.HasPrefix(text, "/sys/")
	case *ssa.Call:
		if makesNewName(&x.Call) {
			return nil, true
		}
		parts = x.Call.Args
	case *ssa.BinOp:
		parts = []ssa.Value{x.X, x.Y}
	case *ssa.Extract:
		parts = []ssa.Value{x.Tuple}
	case *ssa.Convert:
		parts = []ssa.Value{x.X}
	case *ssa.MakeInterface:
		parts = []ssa.Value{x.X}
	case *ssa.UnOp:
		parts = append(storedBefore(x), x.X)
	case *ssa.FieldAddr:
		if depth > 1 && c.isNewFolder(x) { // the field is only a part of the path
			return nil, true
		}
		parts = []ssa.Value{x.X}
	case *ssa.Phi:
		parts = x.Edges
	case *ssa.Slice: // the elements of a variadic argument
		array, ok := x.X.(*ssa.Alloc)
		if !ok {
			return nil, false
		}
		for _, ref := range *array.Referrers() {
			element, ok := ref.(*ssa.IndexAddr)
			if !ok {
				continue
			}
			for _, ref := range *element.Referrers() {
				if store, ok := ref.(*ssa.Store); ok {
					parts = append(parts, store.Val)
				}
			}
		}
	}
	for _, part := range parts {
		p, special := c.pathParts(part, depth+1)
		if special {
			return nil, true
		}
		if p != nil {
			param = p
		}
	}
	return param, false
}

// isNewFolder reports whether code of the package makes the folder with the name the field
// of folder, and gets an error if the folder exists. The code can also examine the folder with
// os.Stat.
func (c *checker) isNewFolder(folder *ssa.FieldAddr) bool {
	field, ok := engine.FieldVar(folder)
	if !ok {
		return false
	}
	for _, fn := range c.prog.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok {
					continue
				}
				callee := call.Call.StaticCallee()
				if callee == nil || !slices.Contains([]string{"os.Mkdir", "os.Stat", "os.Lstat"}, callee.String()) {
					continue
				}
				if load, ok := call.Call.Args[0].(*ssa.UnOp); ok {
					if addr, ok := load.X.(*ssa.FieldAddr); ok {
						if other, ok := engine.FieldVar(addr); ok && other == field {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

// makesNewName reports whether call gives a name that is probably new. It examines the name of the
// function, and of the functions that it calls directly if its result is a string.
func makesNewName(call *ssa.CallCommon) bool {
	callee := calleeOf(call)
	if callee == nil {
		return false
	}
	if newFileSign.MatchString(callee.FullName()) || newNameSign.MatchString(callee.FullName()) {
		return true
	}
	fn := call.StaticCallee()
	if fn == nil || fn.Signature.Results().Len() == 0 || fn.Signature.Results().Len() > 2 || !isString(fn.Signature.Results().At(0).Type()) {
		return false
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if inner, ok := instr.(ssa.CallInstruction); ok {
				if callee := calleeOf(inner.Common()); callee != nil && newNameSign.MatchString(callee.FullName()) {
					return true
				}
			}
		}
	}
	return false
}

// storedBefore returns the values that the function of load stores at the address of load.
func storedBefore(load *ssa.UnOp) []ssa.Value {
	refs := load.X.Referrers()
	if load.Op != token.MUL || refs == nil {
		return nil
	}
	var values []ssa.Value
	for _, ref := range *refs {
		if store, ok := ref.(*ssa.Store); ok && store.Addr == load.X && engine.MayPrecede(store, load, nil) {
			values = append(values, store.Val)
		}
	}
	return values
}

func (c *checker) reportTruncate(fn *ssa.Function, open *ssa.Call, write *ssa.CallCommon) {
	c.emit(fn, report.RuleMissingTruncate, open.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		"the old end of a file can stay after the new content",
		"OpenFile makes the file if it does not exist, but keeps its content if it does; if the old content is longer than the new one, its end stays in the file; add os.O_TRUNC, or use os.Create",
		[]report.Evidence{
			{Pos: open.Pos(), Label: "the flags do not include os.O_TRUNC", Kind: report.StepConflict},
			{Pos: write.Pos(), Label: "the function writes the file from its start"},
		})
}
