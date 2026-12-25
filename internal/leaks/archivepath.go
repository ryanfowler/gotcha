package leaks

import (
	"go/token"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// writesPath matches the functions that write a file at the path in their first argument.
var writesPath = newFuncSet(map[string]string{"os io/ioutil": "Create OpenFile WriteFile Mkdir MkdirAll"})

// neverRefuses matches more functions that get a path, but do not refuse a path outside of a folder.
var neverRefuses = newFuncSet(map[string]string{
	"path path/filepath": "Dir",
	"os":                 "Symlink Link Chmod Chtimes Chown Lchown",
	"strings":            "HasSuffix",
})

// archiveFlow follows the name of a file in an archive into the path of a file.
var archiveFlow = requestFlow{
	// The name is a field, and not the result of a call, so gives is empty.
	builds: pathFlow.builds,
	uses: func(_ *ssa.Call, name string) bool {
		return pathFlow.uses(nil, name) || neverRefuses.has(name)
	},
}

// checkArchivePaths reports the files of an archive that the code extracts without an examination of the name:
//
//	os.Create(filepath.Join(dir, file.Name))
func (c *checker) checkArchivePaths() {
	reported := make(map[ssa.Value]bool) // one finding for each archive
	c.eachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		if !writesPath.has(name) {
			return
		}
		entry := entryInPath(call.Call.Args[0], 0)
		if entry == nil || reported[entry.X.(*ssa.FieldAddr).X] || examinesEntry(entry) {
			return
		}
		reported[entry.X.(*ssa.FieldAddr).X] = true
		c.emit(fn, report.RuleArchivePath, call.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
			"an archive can write a file outside of the target folder",
			"the path contains the name of a file in an archive, and this name can contain ../; use os.Root, or examine the name with filepath.IsLocal",
			[]report.Evidence{
				{Pos: entry.Pos(), Label: "the archive selects this name"},
				{Pos: call.Pos(), Label: "the code writes to the path here", Kind: report.StepConflict},
			})
	})
}

// entryInPath returns the read of the name of a file in an archive, if v is a path with a folder and then this name.
func entryInPath(v ssa.Value, depth int) *ssa.UnOp {
	if depth == maxTextSteps {
		return nil
	}
	switch x := engine.Origin(v).(type) {
	case *ssa.UnOp:
		if isEntryName(x) && depth > 0 {
			return x
		}
	case *ssa.BinOp:
		if x.Op == token.ADD {
			return entryInPath(x.Y, depth+1)
		}
	case *ssa.Call:
		name := calleeName(x)
		if !archiveFlow.builds.has(name) && name != "path/filepath.Dir" && name != "path.Dir" {
			return nil
		}
		args := argsOf(&x.Call)
		if joinsPath.has(name) {
			for len(args) > 1 && isRoot(args[0]) {
				args = args[1:] // filepath.Join("/", name) removes each ../ at the start of the name
			}
			args = args[min(1, len(args)):] // the folder
		}
		for _, arg := range args {
			if isString(arg.Type()) && !cleansStart(arg) {
				if entry := entryInPath(arg, depth+1); entry != nil {
					return entry
				}
			}
		}
	}
	return nil
}

// isEntryName reports whether load reads the field Name of a zip.File or a tar.Header.
func isEntryName(load *ssa.UnOp) bool {
	addr, ok := load.X.(*ssa.FieldAddr)
	if !ok || load.Op != token.MUL {
		return false
	}
	switch addr.X.Type().String() {
	case "*archive/zip.FileHeader", "*archive/tar.Header":
		field, ok := engine.FieldVar(addr)
		return ok && field.Name() == "Name"
	}
	return false
}

// examinesEntry reports whether the function possibly examines the name that entry reads, or gives the full entry to
// a different function of the program.
func examinesEntry(entry *ssa.UnOp) bool {
	owner := entry.X.(*ssa.FieldAddr).X
	embedded, isZip := owner.(*ssa.FieldAddr)
	if isZip {
		owner = embedded.X
	}
	return anyInstr(entry.Parent(), func(instr ssa.Instruction) bool {
		if load, ok := instr.(*ssa.UnOp); ok && isEntryName(load) {
			addr := load.X.(*ssa.FieldAddr).X
			if inner, ok := addr.(*ssa.FieldAddr); ok {
				addr = inner.X
			}
			return addr == owner && archiveFlow.examinesText(load, 0)
		}
		call, ok := instr.(*ssa.Call)
		return ok && slices.Contains(call.Call.Args, owner) && !strings.HasPrefix(calleeName(call), "(*archive/")
	})
}
