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

var (
	makesLink = engine.NewFuncSet(map[string]string{"os": "Symlink"})
	makesFile = engine.NewFuncSet(map[string]string{"os io/ioutil": "Create OpenFile WriteFile"})
	// namesLinkCheck matches the names of functions that can find or prevent a path through a link. os.Lstat is one of them.
	namesLinkCheck = inspect.NameWords{Contains: inspect.Words("evalsymlink securejoin lstat chroot nofollow openat within inside safe sanitiz escap valid verif")}
)

// neverRefuses matches more functions that get a path, but do not refuse a path outside of a folder.
var neverRefuses = engine.NewFuncSet(map[string]string{
	"path path/filepath": "Dir",
	"os":                 "Stat Lstat Symlink Link Chmod Chtimes Chown Lchown",
	"strings":            "HasSuffix",
	"errors":             "New",
})

// archiveFlow follows the name of a file in an archive into the path of a file.
var archiveFlow = requestFlow{
	// The name is a field, and not the result of a call, so gives is empty.
	builds: engine.NewFuncSet(map[string]string{
		"strings":            "TrimSpace ToLower ToUpper TrimPrefix TrimLeft",
		"fmt":                "Sprintf",
		"path path/filepath": "Join",
	}),
	uses: func(_ *ssa.Call, name string, _ ssa.Value) bool {
		return opensRequestPath.Has(name) || servesRequestPath.Has(name) || neverRefuses.Has(name) || findsAbsolute.Has(name)
	},
}

var (
	// findsAbsolute matches the functions that do not find a path such as ../../etc.
	findsAbsolute = engine.NewFuncSet(map[string]string{"path path/filepath": "IsAbs"})
	// cleansPath matches the functions that keep a ../ at the start of a path.
	cleansPath = engine.NewFuncSet(map[string]string{"path": "Clean", "path/filepath": "Clean FromSlash ToSlash"})
)

// linkFlow is archiveFlow for the target of a link, which can also be the result of filepath.Clean.
var linkFlow = func() requestFlow {
	flow := archiveFlow
	flow.builds = engine.NewFuncSet(map[string]string{
		"strings":            "TrimSpace TrimPrefix TrimLeft",
		"fmt":                "Sprintf",
		"path path/filepath": "Join Clean FromSlash ToSlash",
	})
	return flow
}()

// CheckArchivePaths reports the files of an archive that the code extracts without an examination of the name:
//
//	os.Create(filepath.Join(dir, file.Name))
//	os.Symlink(header.Linkname, path) // and a later file with the path link/name
func CheckArchivePaths(c *inspect.Checker) {
	reported := make(map[ssa.Value]bool) // one finding for each archive
	c.EachCallIn(func(fn *ssa.Function, call *ssa.Call, _ string) {
		entry := entryInPath(call.Call.Args[0], 0, false)
		if entry == nil {
			return
		}
		owner := archiveEntry(entry.X.(*ssa.FieldAddr))
		if reported[owner] || examinesEntry(archiveFlow, entry) {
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
	}, writesPath)
	c.EachCallIn(func(fn *ssa.Function, call *ssa.Call, _ string) {
		path := engine.Origin(call.Call.Args[0])
		if clean, ok := path.(*ssa.Call); ok && cleansPath.HasFunc(engine.CalleeOf(&clean.Call)) {
			path = engine.Origin(clean.Call.Args[0])
		}
		target, ok := path.(*ssa.UnOp)
		if !ok || !readsEntryField(target, "Linkname") {
			return
		}
		owner := archiveEntry(target.X.(*ssa.FieldAddr))
		if reported[owner] || !writesFiles(engine.Frame(fn)) || examinesLinks(engine.Frame(fn)) || examinesEntry(linkFlow, target) {
			return
		}
		reported[owner] = true
		c.Emit(fn, report.RuleArchivePath, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"an archive can write a file outside of the target folder",
			"the archive selects the target of this link, and a later file of the archive can have a path through the link; refuse a target outside of the folder, or use os.Root",
			[]report.Evidence{
				{Pos: target.Pos(), Label: "the archive selects this target"},
				{Pos: call.Pos(), Label: "the code makes the link here", Kind: report.StepConflict},
			})
	}, makesLink)
}

// writesFiles reports whether fn writes a file with a path that is not constant.
func writesFiles(fn *ssa.Function) bool {
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		return ok && makesFile.HasFunc(engine.CalleeOf(&call.Call)) && !inspect.IsConst(call.Call.Args[0])
	}) || slices.ContainsFunc(fn.AnonFuncs, writesFiles)
}

// examinesLinks reports whether fn calls a function that possibly finds a path through a link.
func examinesLinks(fn *ssa.Function) bool {
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(ssa.CallInstruction)
		if !ok {
			return false
		}
		callee := engine.CalleeOf(call.Common())
		return callee != nil && namesLinkCheck.Matches(callee.Name())
	}) || slices.ContainsFunc(fn.AnonFuncs, examinesLinks)
}

// entryInPath returns the read of the name of a file in an archive, if v is a path with a folder and then this name.
func entryInPath(v ssa.Value, depth int, inFolder bool) *ssa.UnOp {
	if depth == inspect.MaxTextSteps {
		return nil
	}
	switch x := engine.Origin(v).(type) {
	case *ssa.UnOp:
		if readsEntryField(x, "Name") && inFolder {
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

// readsEntryField reports whether load reads the field with this name of a zip.File or a tar.Header.
func readsEntryField(load *ssa.UnOp, name string) bool {
	addr, ok := load.X.(*ssa.FieldAddr)
	if !ok || load.Op != token.MUL {
		return false
	}
	switch addr.X.Type().String() {
	case "*archive/zip.FileHeader", "*archive/tar.Header":
		field, ok := engine.FieldVar(addr)
		return ok && field.Name() == name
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

// examinesEntry reports whether the function possibly examines the field that entry reads, or gives the full entry to
// a different function of the program.
func examinesEntry(flow requestFlow, entry *ssa.UnOp) bool {
	field, _ := engine.FieldVar(entry.X.(*ssa.FieldAddr))
	owner := archiveEntry(entry.X.(*ssa.FieldAddr))
	return engine.AnyInstr(entry.Parent(), func(instr ssa.Instruction) bool {
		if load, ok := instr.(*ssa.UnOp); ok && readsEntryField(load, field.Name()) {
			return archiveEntry(load.X.(*ssa.FieldAddr)) == owner && flow.examinesText(load, 0)
		}
		call, ok := instr.(*ssa.Call)
		return ok && slices.Contains(call.Call.Args, owner) && !strings.HasPrefix(inspect.CalleeName(call), "(*archive/")
	})
}
