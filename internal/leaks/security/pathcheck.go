package security

import (
	"fmt"
	"go/token"
	"path"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/leaks/textflow"
	"github.com/ryanfowler/gotcha/internal/report"
)

const (
	secretFile = "etc/passwd" // the file that an attacker wants to read
	pathFolder = "/files/of/program/"
)

// usualEscape is a path that each check of a path must refuse or change.
var usualEscape = strings.Repeat("../", 9) + secretFile

// hiddenParents are texts that become ../ if the code removes ../ one time, or then also removes ./ one time.
var hiddenParents = []string{"....//", "..././", ".....///"}

// hiddenEscapes returns paths that leave the folder, but that a weak check does not find. The code possibly examines only
// the start of the path, or removes the dots and slashes there.
func hiddenEscapes() (paths []string) {
	for _, parent := range hiddenParents {
		paths = append(paths, strings.Repeat(parent, 9)+secretFile)
	}
	for _, parent := range append([]string{"../"}, hiddenParents...) {
		paths = append(paths, "a/"+strings.Repeat(parent, 9)+secretFile)
	}
	return paths
}

var filePackages = []string{"os", "io", "io/ioutil", "bufio"}

// CheckPathChecks reports the checks of a path that a text of a request or the name of a file in an archive can pass:
//
//	name := strings.ReplaceAll(r.FormValue("name"), "../", "") // "....//" becomes "../"
//	os.Open(filepath.Join(dir, name))
//
// The rule runs the code with some paths. The code must not open the usual ../../etc/passwd, but open the same file for a
// different text. See also checkNeighbour.
func CheckPathChecks(c *inspect.Checker) {
	opens := false
	c.EachCallIn(func(*ssa.Function, *ssa.Call, string) { opens = true }, opensRequestPath, servesRequestPath)
	if !opens {
		return
	}
	lists := constantLists(c.FuncsAndInit())
	reported := make(map[*ssa.Call]bool)
	c.EachInstr(func(fn *ssa.Function, instr ssa.Instruction) {
		source, ok := instr.(ssa.Value)
		if !ok || !givesPath(source) || isForTests(c, fn, source.Pos()) {
			return
		}
		usual := runPath(source, usualEscape, lists, nil)
		if usual.check == nil {
			checkNeighbour(c, source, usual, lists, reported)
			return
		}
		if reported[usual.check] {
			return
		}
		ends := runPath(source, "file", lists, nil).ends // the code possibly examines the end only after the check
		for _, end := range append([]string{""}, ends...) {
			if end != "" {
				usual = runPath(source, usualEscape+end, lists, nil)
			}
			if usual.opens != nil || !usual.complete || usual.check == nil || reported[usual.check] {
				continue
			}
			for _, name := range hiddenEscapes() {
				if hidden := runPath(source, name+end, lists, nil); hidden.opens != nil {
					reported[usual.check] = true
					reportPathCheck(c, source, usual.check, hidden)
					return
				}
			}
		}
	})
}

// A folder is the first part of a path: a value of the code and the text that a run gives it.
type folder struct {
	value ssa.Value
	text  string
}

// neighbour returns the name of a different folder in the same parent folder, whose name starts with the same text.
func (f *folder) neighbour() string { return path.Base(f.text) + "-evil" }

// hasInNeighbour reports whether file is the neighbour, or a file in it.
func (f *folder) hasInNeighbour(file string) bool {
	names := strings.Split(path.Clean(file), "/")
	i := slices.Index(names, f.neighbour())
	return i == 0 || i > 0 && names[i-1] != path.Base(f.text)
}

// checkNeighbour reports a comparison with a folder that a different folder passes:
//
//	target := filepath.Join(dir, header.Name)
//	if !strings.HasPrefix(target, dir) { return errOutside } // "../dir-evil/file" passes
//
// The run usual shows that the code makes a path from a folder and the text. The code must not open a file far away from the
// folder, but open a file in the folder and a file in the neighbour.
func checkNeighbour(c *inspect.Checker, source ssa.Value, usual pathRun, lists map[*ssa.Global]*textList, reported map[*ssa.Call]bool) {
	if usual.opens != nil || !usual.comparesStart {
		return
	}
	for _, base := range usual.folders {
		hidden := runPath(source, "../"+base.neighbour()+"/file", lists, &base)
		if hidden.opens == nil || hidden.check == nil || reported[hidden.check] {
			continue
		}
		if far := runPath(source, usualEscape, lists, &base); far.opens != nil || !far.complete || runPath(source, "file", lists, &base).uses == nil {
			continue
		}
		reported[hidden.check] = true
		f := c.Emit(hidden.check.Parent(), report.RuleWeakPathCheck, hidden.check.Pos(), engine.Frame(hidden.check.Parent()).RelString(c.Pass.Pkg),
			"a path can leave the folder in spite of this check",
			fmt.Sprintf("this comparison with the folder also accepts a different folder whose name starts with the same text: if the folder is %s, the path %s passes; use os.Root, or refuse the path if filepath.IsLocal is false",
				path.Clean(base.text), hidden.name),
			[]report.Evidence{
				{Pos: source.Pos(), Label: "the text comes from here"},
				{Pos: hidden.check.Pos(), Label: "the check accepts " + hidden.name},
				{Pos: hidden.opens.Pos(), Label: "the code uses the path here", Kind: report.StepConflict},
			})
		if f == nil {
			return
		}
		f.Trigger = "The path " + hidden.name + " comes from a client or an archive, and the program can use the folder " + base.neighbour() + "."
		withSlash := folder{base.value, base.text + "/"}
		if _, isConstant := inspect.StringConst(base.value); isConstant || runPath(source, hidden.name, lists, &withSlash).opens != nil {
			f.Confirm()
		} else {
			f.Confirm("The path of the folder has no slash at its end.")
		}
		return
	}
}

// givesPath reports whether v is the first text of a request, or the first name of a file in an archive, with its name in
// the function.
func givesPath(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.Call:
		return (pathFlow.gives.HasFunc(engine.CalleeOf(&x.Call)) || textflow.GivesPathPart(x)) && !followsSameText(x, inspect.CalleeName(x))
	case *ssa.UnOp:
		if readsEntryField(x, "Name") {
			return !engine.AnyInstr(x.Parent(), func(instr ssa.Instruction) bool {
				return instr != ssa.Instruction(x) && isSameEntryName(instr, x) && engine.Dominates(instr, x)
			})
		}
		return givesAddress(x)
	}
	return false
}

// isSameEntryName reports whether instr reads the name of the same file in an archive as load.
func isSameEntryName(instr ssa.Instruction, load *ssa.UnOp) bool {
	other, ok := instr.(*ssa.UnOp)
	return ok && readsEntryField(other, "Name") && archiveEntry(other.X.(*ssa.FieldAddr)) == archiveEntry(load.X.(*ssa.FieldAddr))
}

// A pathRun is what the code after a source does with a path.
type pathRun struct {
	name     string
	opens    *ssa.Call // the first call that uses the file outside of the folder, or nil
	path     string    // the path in this call
	check    *ssa.Call // the first call that examines the text .., or nil
	ends     []string  // the texts that the end of the path is compared with
	complete bool      // the run examined all paths of the code

	uses          *ssa.Call // the first call that uses a file, or nil
	folders       []folder  // the first parts of the paths that the code makes from the text
	comparesStart bool      // the code compares the start of a text
}

// runPath runs the code after source, which gives name. If in is not nil, it is the folder of the paths, and the run looks for a
// file in the neighbour of the folder.
func runPath(source ssa.Value, name string, lists map[*ssa.Global]*textList, in *folder) pathRun {
	result := pathRun{name: name}
	call, ok := source.(*ssa.Call)
	ofRoute := ok && textflow.GivesPathPart(call)
	isOutside := isSecretFile
	if in != nil && name != usualEscape {
		isOutside = in.hasInNeighbour
	}
	run := &textRun{steps: maxRunSteps, lists: lists, folder: pathFolder, visit: func(call *ssa.Call, args []any) {
		callee := engine.CalleeOf(&call.Call)
		if callee == nil {
			return
		}
		switch {
		case opensRequestPath.HasFunc(callee) || servesRequestPath.HasFunc(callee) && !ofRoute:
			if i := slices.IndexFunc(args, func(arg any) bool { _, ok := arg.(string); return ok }); i >= 0 && result.opens == nil {
				result.uses = call
				if isOutside(args[i].(string)) {
					result.opens, result.path = call, path.Clean(args[i].(string))
				}
			}
		case callee.Pkg() != nil && callee.Pkg().Path() == "strings":
			key := inspect.ConstantKey(call)
			if result.check == nil && strings.Contains(key, "..") {
				if examined, ok := args[0].(string); ok && strings.Contains(examined, secretFile) {
					result.check = call
				}
			}
			if start, isKnown := args[len(args)-1].(string); callee.Name() == "HasPrefix" {
				examined, ok := args[0].(string)
				result.comparesStart = result.comparesStart || ok
				if isKnown && in != nil && result.check == nil && in.hasInNeighbour(examined) && strings.HasPrefix(examined, start) {
					result.check = call
				}
			}
			if callee.Name() == "HasSuffix" && key != "" && !slices.Contains(result.ends, key) {
				result.ends = append(result.ends, key)
			}
		}
	}}
	if in != nil {
		run.base, run.folder = in.value, in.text
	} else {
		run.joined = func(first ssa.Value, text any) { result.addFolder(first, text) }
	}
	// These packages do not examine a path. Their functions fail if there is no such file.
	fileFunction := func(call *ssa.Call) (any, bool) {
		callee := engine.CalleeOf(&call.Call)
		return unknown{}, callee != nil && callee.Pkg() != nil && slices.Contains(filePackages, callee.Pkg().Path())
	}
	run.give = func(call *ssa.Call, _ []any) (any, bool) { return fileFunction(call) }
	switch x := source.(type) {
	case *ssa.Call:
		run.give = func(other *ssa.Call, _ []any) (any, bool) {
			if text, ok := textOfRequest(other, x, name); ok {
				return text, true
			}
			return fileFunction(other)
		}
	case *ssa.UnOp:
		if field, ok := requestFieldOf(x); ok {
			run.read = func(v ssa.Value) (any, bool) {
				load, ok := v.(*ssa.UnOp)
				return name, ok && field.isAt(load.X)
			}
			break
		}
		var current any = name
		run.read = func(v ssa.Value) (any, bool) {
			load, ok := v.(*ssa.UnOp)
			return current, ok && load.Op == token.MUL && isSameEntryName(load, x)
		}
		run.write = func(field *ssa.FieldAddr, value any) {
			if owner := x.X.(*ssa.FieldAddr); field.X == owner.X && field.Field == owner.Field {
				current = value
			}
		}
	}
	run.from(source.(ssa.Instruction))
	result.complete = run.complete() && !run.stopped
	return result
}

// addFolder adds the first part of a path, which is text or unknown.
func (r *pathRun) addFolder(first ssa.Value, text any) {
	name, isKnown := text.(string)
	for !isKnown {
		var before ssa.Value
		switch x := first.(type) {
		case *ssa.BinOp:
			before = x.X // dir + "/"
		case *ssa.Extract:
			before = x.Tuple
		case *ssa.Call:
			if callee := engine.CalleeOf(&x.Call); callee != nil && textFuncs[callee.FullName()] != nil {
				before = x.Call.Args[0] // filepath.Clean(dir)
			}
		}
		if before == nil {
			name = path.Clean(pathFolder)
			break
		}
		first = before
	}
	if base := path.Base(name); !inspect.IsWordByte(base[len(base)-1]) || slices.ContainsFunc(r.folders, func(known folder) bool { return known.value == first }) {
		return
	}
	r.folders = append(r.folders, folder{first, name})
}

// isSecretFile reports whether file is the file of an attacker, outside of each folder.
func isSecretFile(file string) bool {
	clean := path.Clean(file)
	return strings.HasPrefix(clean, "/"+secretFile) || strings.HasPrefix(clean, "../") && strings.Contains(clean, "../"+secretFile)
}

func reportPathCheck(c *inspect.Checker, source ssa.Value, check *ssa.Call, run pathRun) {
	fn := check.Parent()
	short := run.name
	for _, parent := range append([]string{"../"}, hiddenParents...) {
		short = strings.Replace(short, strings.Repeat(parent, 9), parent+parent, 1)
	}
	origin := "a client can send this text"
	if _, ok := source.(*ssa.UnOp); ok && readsEntryField(source.(*ssa.UnOp), "Name") {
		origin = "an archive can have a file with this name"
	}
	c.Emit(fn, report.RuleWeakPathCheck, check.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"a path can leave the folder in spite of this check",
		fmt.Sprintf("strings.%s with %q does not stop the path %s, which leaves the folder, and %s; use os.Root, or refuse the path if filepath.IsLocal is false",
			engine.CalleeOf(&check.Call).Name(), inspect.ConstantKey(check), short, origin),
		[]report.Evidence{
			{Pos: source.Pos(), Label: "the text comes from here"},
			{Pos: check.Pos(), Label: "the code examines or changes the text here"},
			{Pos: run.opens.Pos(), Label: "the code uses the path here", Kind: report.StepConflict},
		})
}
