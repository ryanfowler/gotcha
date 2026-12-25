package leaks

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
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
	if isTestPackage(c.pass.Pkg.Path()) {
		return
	}
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) || c.helpsTests(fn) {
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

// testWords has the first words of a name such as mock_server.
var testWords = words("test tests mock mocks fake fakes")

// isTestPackage reports whether path is that of a package with helpers for tests, such as internal/testutil,
// http_mock, or test_helper. They usually write to a new folder.
func isTestPackage(path string) bool {
	for element := range strings.SplitSeq(path, "/") {
		first, _, more := strings.Cut(element, "_")
		if more && slices.Contains(testWords, first) {
			return true
		}
		word := element[strings.LastIndexByte(element, '_')+1:]
		if startsWithFold(word, "test", "mock", "fake") && !strings.ContainsAny(word, "0123456789.-") {
			return true
		}
	}
	return false
}

// helpsTests reports whether the file of fn imports the package testing.
func (c *checker) helpsTests(fn *ssa.Function) bool {
	return c.helpsTestsAt(fn.Pos())
}

// helpsTestsAt reports whether the file at pos imports the package testing.
func (c *checker) helpsTestsAt(pos token.Pos) bool {
	if !pos.IsValid() {
		return false
	}
	for _, file := range c.pass.Files {
		if file.FileStart <= pos && pos < file.FileEnd {
			return slices.ContainsFunc(file.Imports, func(spec *ast.ImportSpec) bool { return spec.Path.Value == `"testing"` })
		}
	}
	return false
}

// keepsContent reports whether call opens a file for a write, makes the file if it does not
// exist, and keeps its content if it does.
func keepsContent(call *ssa.CallCommon) bool {
	callee := call.StaticCallee()
	if !engine.SSAFuncIs(callee, "os.OpenFile") {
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
				if (strings.HasPrefix(name, "Write") || name == "ReadFrom") && !isConstant(call.Args[1]) {
					*write = call
				}
			case makesWriter.hasFunc(callee) && call.Args[0] == file:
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

// isConstant reports whether v is a constant text. A file that gets only such a text usually has
// the same content each time.
func isConstant(v ssa.Value) bool {
	if converted, ok := v.(*ssa.Convert); ok {
		v = converted.X
	}
	_, ok := v.(*ssa.Const)
	return ok
}

// makesWriter matches the functions that write to their first argument, or give a writer that
// does.
var makesWriter = newFuncSet(map[string]string{
	"io":    "Copy CopyN CopyBuffer WriteString",
	"fmt":   "Fprint Fprintf Fprintln",
	"bufio": "NewWriter NewWriterSize",
	"compress/flate compress/gzip compress/zlib": "NewWriter NewWriterLevel",
	"compress/lzw encoding/csv":                  "NewWriter",
	"encoding/ascii85 encoding/base32 encoding/base64 encoding/gob encoding/hex encoding/json encoding/xml": "NewEncoder",
})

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

// newFile has functions that show that a file does not exist, or that its content does not matter: a check of the
// file, or an archive that the code extracts, usually to a new folder.
var newFile = newFuncSet(map[string]string{
	"os": "Stat Lstat Rename",
	"(*archive/tar.Reader) (*archive/zip.File)": "*",
	"(testing.TB)": "*",
})

// newFileName matches the names of other such functions: a check, a removal, a temporary folder, or a random name.
var newFileName = nameWords{contains: words("exist remove delete clean temp tmp uuid rand truncate unlink")}

// provesNewFile reports whether a call of callee shows that a file is new, or that its content does not matter.
func provesNewFile(callee *types.Func) bool {
	return newFileName.matches(callee.Name()) || newFile.hasFunc(callee)
}

// uniqueName matches the names of functions that probably make a new name, from random data or from the content of
// the file.
var uniqueName = nameWords{contains: words("uniq nonce random digest checksum")}

// makesNewName reports whether callee makes a name from the time, from random data, or from the content of the file,
// or probably does.
func makesNewName(callee *types.Func) bool {
	if pkg := callee.Pkg(); pkg != nil {
		switch pkg.Path() {
		case "math/rand", "math/rand/v2", "crypto/rand":
			return true
		case "time":
			return callee.Name() == "Now"
		}
	}
	if uniqueName.matches(callee.Name()) {
		return true
	}
	made, ok := cutPrefixFold(callee.Name(), "generate")
	if !ok {
		made, ok = cutPrefixFold(callee.Name(), "gen")
	}
	return ok && startsWithFold(strings.TrimPrefix(made, "_"), "rand", "str", "name", "id", "key", "filename", "file_name")
}

// maxPathDepth is the number of calls between the function that makes the path and the one that
// opens the file.
const maxPathDepth = 3

// isNewFile reports whether code before the instruction at shows that the file at path does not
// exist. It also examines the callers of the function, if the path is a parameter.
func (c *checker) isNewFile(at ssa.Instruction, path ssa.Value, depth int) bool {
	fn := at.Parent()
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if call, ok := instr.(ssa.CallInstruction); ok && engine.MayPrecede(instr, at, nil) {
				if callee := calleeOf(call.Common()); callee != nil && provesNewFile(callee) {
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
	if param == nil || depth == maxPathDepth {
		return false
	}
	index := slices.Index(fn.Params, param)
	return index >= 0 && slices.ContainsFunc(c.findCallers()[fn], func(use ssa.Instruction) bool {
		call, ok := use.(ssa.CallInstruction)
		return ok && call.Common().StaticCallee() == fn && use.Parent() != fn && c.isNewFile(use, call.Common().Args[index], depth+1)
	})
}

// pathParts examines the values that make a path. It returns a parameter that is a part of the
// path, or nil, and whether the path is a device or has a name that is probably new.
func (c *checker) pathParts(path ssa.Value, depth int) (param *ssa.Parameter, special bool) {
	if depth == 10 {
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
		callee := calleeOf(&x.Call)
		switch {
		case callee == nil:
		case strings.HasPrefix(callee.FullName(), "(time.Time)."):
			return nil, givesNewTime(&x.Call, callee.Name())
		case provesNewFile(callee) || makesNewName(callee):
			return nil, true
		case c.returnsNewName(x.Call.StaticCallee(), depth+1):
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

// givesNewTime reports whether a method of time.Time gives a text or a number that is different at
// each call. A date is the same for one day.
func givesNewTime(call *ssa.CallCommon, method string) bool {
	if method != "Format" {
		return strings.HasPrefix(method, "Unix") || method == "String" || method == "Nanosecond"
	}
	layout, ok := call.Args[1].(*ssa.Const)
	return !ok || strings.Contains(constant.StringVal(layout.Value), "05") // the seconds
}

// returnsNewName reports whether fn is a function of the package that returns a name which is
// probably new.
func (c *checker) returnsNewName(fn *ssa.Function, depth int) bool {
	if fn == nil || fn.Signature.Results().Len() == 0 || !isString(fn.Signature.Results().At(0).Type()) {
		return false
	}
	for _, b := range fn.Blocks {
		if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok {
			if _, special := c.pathParts(engine.ReturnedValue(ret, 0), depth); special {
				return true
			}
		}
	}
	return false
}

// isNewFolder reports whether the package makes the folder with the name in a field, and code gets
// or returns an error if the folder exists.
func (c *checker) isNewFolder(folder *ssa.FieldAddr) bool {
	field, ok := engine.FieldVar(folder)
	if !ok {
		return false
	}
	if c.newFolders == nil {
		c.newFolders = make(map[*types.Var]bool)
		for _, fn := range c.prog.Funcs {
			for _, b := range fn.Blocks {
				for _, instr := range b.Instrs {
					if call, ok := instr.(*ssa.Call); ok && failsIfExists(call) {
						if load, ok := call.Call.Args[0].(*ssa.UnOp); ok {
							if addr, ok := load.X.(*ssa.FieldAddr); ok {
								if field, ok := engine.FieldVar(addr); ok {
									c.newFolders[field] = true
								}
							}
						}
					}
				}
			}
		}
	}
	return c.newFolders[field]
}

// failsIfExists reports whether call makes a folder and the code does not accept one that exists,
// or examines a folder and the code returns an error if it exists.
func failsIfExists(call *ssa.Call) bool {
	callee := call.Call.StaticCallee()
	if callee == nil {
		return false
	}
	switch callee.String() {
	case "os.Mkdir":
		return !mentionsExist(call.Parent())
	case "os.Stat", "os.Lstat":
		err := acquired(call).err
		return err != nil && slices.ContainsFunc(nilCheckEdges(err, true), func(e edge) bool {
			ret, ok := e[1].Instrs[len(e[1].Instrs)-1].(*ssa.Return)
			if !ok || len(ret.Results) == 0 {
				return false
			}
			last := engine.ReturnedValue(ret, len(ret.Results)-1)
			return isError(last.Type()) && !engine.IsNilConst(last) && last != err
		})
	}
	return false
}

// mentionsExist reports whether fn examines an error for a file or folder that exists.
func mentionsExist(fn *ssa.Function) bool {
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Call:
				if callee := calleeOf(&x.Call); engine.FuncIs(callee, "os.IsExist") {
					return true
				}
			case *ssa.UnOp:
				if global, ok := x.X.(*ssa.Global); ok && global.Name() == "ErrExist" {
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
		"OpenFile makes the file if it does not exist, but keeps its content if it does; if the old content is longer than the new one, its end stays in the file; add os.O_TRUNC, or use os.Create or os.WriteFile",
		[]report.Evidence{
			{Pos: open.Pos(), Label: "the flags do not include os.O_TRUNC", Kind: report.StepConflict},
			{Pos: write.Pos(), Label: "the function writes the file from its start"},
		})
}
