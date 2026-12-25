package misuse

import (
	"go/constant"
	"os"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// writesFile matches the methods of os.File that need a file which is open for writing.
	writesFile = inspect.NameWords{MatchCase: true, Is: inspect.Words("Write WriteString WriteAt ReadFrom Truncate")}
	// writesToFirst matches the functions that write to their first argument, or make a writer for it.
	writesToFirst = inspect.NewFuncSet(map[string]string{
		"fmt":   "Fprint Fprintf Fprintln",
		"io":    "Copy CopyN CopyBuffer WriteString",
		"log":   "SetOutput New",
		"bufio": "NewWriter NewWriterSize",
		"compress/flate compress/gzip compress/zlib":                       "NewWriter NewWriterLevel",
		"compress/lzw archive/tar archive/zip encoding/csv text/tabwriter": "NewWriter",
		"encoding/json encoding/xml encoding/gob":                          "NewEncoder",
	})
)

// CheckReadOnlyWrites reports the writes to a file that is open only for reading:
//
//	f, err := os.OpenFile(name, os.O_CREATE|os.O_APPEND, 0o644) // without os.O_WRONLY
//	f.WriteString(line) // always fails
func CheckReadOnlyWrites(c *inspect.Checker) {
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		if name != "os.Open" && !(name == "os.OpenFile" && isReadOnly(call.Call.Args[1])) {
			return
		}
		for _, ref := range *call.Referrers() {
			file, ok := ref.(*ssa.Extract)
			if !ok || file.Index != 0 {
				continue
			}
			if write := writeTo(file); write != nil {
				advice := "os.Open opens the file only for reading; use os.OpenFile with os.O_WRONLY"
				if name == "os.OpenFile" {
					advice = "the flags do not have os.O_WRONLY or os.O_RDWR, so the file is open only for reading; add os.O_WRONLY"
				}
				c.Emit(fn, report.RuleWriteToReadOnlyFile, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
					"the file is not open for writing",
					"the code writes to the file at "+c.At(write.Pos())+", but each write fails, because "+advice,
					[]report.Evidence{
						{Pos: call.Pos(), Label: "this call opens the file only for reading"},
						{Pos: write.Pos(), Label: "the code writes to the file", Kind: report.StepConflict},
					})
			}
		}
	})
}

// isReadOnly reports whether the constant flags of os.OpenFile permit only reads.
func isReadOnly(flags ssa.Value) bool {
	k, ok := flags.(*ssa.Const)
	if !ok || k.Value == nil {
		return false
	}
	value, ok := constant.Int64Val(k.Value)
	return ok && int(value)&(os.O_WRONLY|os.O_RDWR) == 0 // the same values on all systems
}

// writeTo returns the first call that writes to file, or nil.
func writeTo(file ssa.Value) ssa.Instruction {
	uses := inspect.UsesOfObject(file)
	for i := 0; i < len(uses); i++ {
		switch x := uses[i].(type) {
		case *ssa.MakeInterface:
			uses = append(uses, inspect.UsesOfObject(x)...)
		case *ssa.ChangeInterface:
			uses = append(uses, inspect.UsesOfObject(x)...)
		}
	}
	i := slices.IndexFunc(uses, func(use ssa.Instruction) bool {
		call, ok := use.(ssa.CallInstruction)
		if !ok || inspect.CalleeOf(call.Common()) == nil {
			return false
		}
		if name, on := inspect.MethodCall(call.Common()); on != nil {
			return writesFile.Matches(name) && inspect.MadeFrom(on) == file
		}
		return writesToFirst.HasFunc(inspect.CalleeOf(call.Common())) && inspect.MadeFrom(call.Common().Args[0]) == file
	})
	if i < 0 {
		return nil
	}
	return uses[i]
}
