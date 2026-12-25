package security

import (
	"go/token"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// writesPath matches the functions that write a file at the path in their first argument.
var writesPath = engine.NewFuncSet(map[string]string{"os io/ioutil": "Create OpenFile WriteFile Mkdir MkdirAll"})

// neverRefuses matches more functions that get a path, but do not refuse a path outside of a folder.
var neverRefuses = engine.NewFuncSet(map[string]string{
	"path path/filepath": "Dir",
	"os":                 "Symlink Link Chmod Chtimes Chown Lchown",
	"strings":            "HasSuffix",
})

// archiveFlow follows the name of a file in an archive into the path of a file.
var archiveFlow = requestFlow{
	// The name is a field, and not the result of a call, so gives is empty.
	builds: pathFlow.builds,
	uses: func(_ *ssa.Call, name string, _ ssa.Value) bool {
		return pathFlow.uses(nil, name, nil) || neverRefuses.Has(name)
	},
}

// CheckArchivePaths reports the files of an archive that the code extracts without an examination of the name:
//
//	os.Create(filepath.Join(dir, file.Name))
func CheckArchivePaths(c *inspect.Checker) {
	reported := make(map[ssa.Value]bool) // one finding for each archive
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		if !writesPath.Has(name) {
			return
		}
		entry := entryInPath(call.Call.Args[0], 0, false)
		if entry == nil {
			return
		}
		owner := archiveEntry(entry.X.(*ssa.FieldAddr))
		if reported[owner] || examinesEntry(entry) {
			return
		}
		reported[owner] = true
		c.Emit(fn, report.RuleArchivePath, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"an archive can write a file outside of the target folder",
			"the path contains the name of a file in an archive, and this name can contain ../; use os.Root, or examine the name with filepath.IsLocal",
			[]report.Evidence{
				{Pos: entry.Pos(), Label: "the archive selects this name"},
				{Pos: call.Pos(), Label: "the code writes to the path here", Kind: report.StepConflict},
			})
	})
}

// entryInPath returns the read of the name of a file in an archive, if v is a path with a folder and then this name.
func entryInPath(v ssa.Value, depth int, inFolder bool) *ssa.UnOp {
	if depth == inspect.MaxTextSteps {
		return nil
	}
	switch x := engine.Origin(v).(type) {
	case *ssa.UnOp:
		if isEntryName(x) && inFolder {
			return x
		}
	case *ssa.BinOp:
		if x.Op == token.ADD {
			if entry := entryInPath(x.X, depth+1, inFolder); entry != nil {
				return entry
			}
			return entryInPath(x.Y, depth+1, true)
		}
	case *ssa.Call:
		name := inspect.CalleeName(x)
		if !archiveFlow.builds.Has(name) && name != "path/filepath.Dir" && name != "path.Dir" {
			return nil
		}
		args := inspect.ArgsOf(&x.Call)
		argInFolder := inFolder
		if joinsPath.Has(name) {
			if len(args) > 0 {
				if entry := entryInPath(args[0], depth+1, inFolder); entry != nil {
					return entry
				}
			}
			for len(args) > 1 && isRoot(args[0]) {
				args = args[1:] // filepath.Join("/", name) removes each ../ at the start of the name
			}
			args = args[min(1, len(args)):] // the folder
			argInFolder = true
		} else if name == "fmt.Sprintf" {
			argInFolder = true
		}
		for _, arg := range args {
			if inspect.IsString(arg.Type()) && !cleansStart(arg) {
				if entry := entryInPath(arg, depth+1, argInFolder); entry != nil {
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

// archiveEntry returns the *zip.File or *tar.Header whose field Name is at entry.
func archiveEntry(entry *ssa.FieldAddr) ssa.Value {
	owner := entry.X
	if embedded, ok := owner.(*ssa.FieldAddr); ok {
		return embedded.X
	}
	return owner
}

// examinesEntry reports whether the function possibly examines the name that entry reads, or gives the full entry to
// a different function of the program.
func examinesEntry(entry *ssa.UnOp) bool {
	owner := archiveEntry(entry.X.(*ssa.FieldAddr))
	return inspect.AnyInstr(entry.Parent(), func(instr ssa.Instruction) bool {
		if load, ok := instr.(*ssa.UnOp); ok && isEntryName(load) {
			return archiveEntry(load.X.(*ssa.FieldAddr)) == owner && archiveFlow.examinesText(load, 0)
		}
		call, ok := instr.(*ssa.Call)
		return ok && slices.Contains(call.Call.Args, owner) && !strings.HasPrefix(inspect.CalleeName(call), "(*archive/")
	})
}
