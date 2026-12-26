package security

import (
	"os"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	writesToFile    = engine.NewFuncSet(map[string]string{"(*os.File)": "Write WriteString"})
	writesWholeFile = engine.NewFuncSet(map[string]string{"os io/ioutil": "WriteFile"})
	encodesPEM      = engine.NewFuncSet(map[string]string{"encoding/pem": "Encode"})
	// limitsReaders matches the functions that can limit who can read a new file.
	limitsReaders = engine.NewFuncSet(map[string]string{"os": "Chmod MkdirTemp TempDir CreateTemp", "(*os.File)": "Chmod", "syscall": "Umask", "io/ioutil": "TempDir TempFile"})
	makesFolder   = engine.NewFuncSet(map[string]string{"os": "Mkdir MkdirAll"})
)

const (
	readableByAll = 0o004 // in the mode of a file
	openToOthers  = 0o077 // in the mode of a folder
	createdMode   = 0o666 // the mode of os.Create, before the umask
)

// CheckPrivateKeys reports the files with a private key that each user of the computer can read:
//
//	os.WriteFile("key.pem", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: key}), 0o644)
//
// The rule is silent if the function possibly limits the access in a different way, for example with a folder for one user.
func CheckPrivateKeys(c *inspect.Checker) {
	c.EachCallIn(func(fn *ssa.Function, call *ssa.Call, name string) {
		var key *ssa.Alloc
		var mode int64
		at := call
		if !writesWholeFile.Has(name) { // pem.Encode(file, block), or file.Write(pem.EncodeToMemory(block))
			open, ok := engine.Origin(inspect.MadeFrom(call.Call.Args[0])).(*ssa.Extract)
			if !ok {
				return
			}
			if at, ok = open.Tuple.(*ssa.Call); !ok {
				return
			}
			mode = newFileMode(at)
			if encodesPEM.Has(name) {
				key = privateBlock(call.Call.Args[1])
			} else {
				key = privateBlockIn(call.Call.Args[1])
			}
		} else { // os.WriteFile(path, pem.EncodeToMemory(block), 0o644)
			key = privateBlockIn(call.Call.Args[1])
			mode, _ = inspect.IntConst(call.Call.Args[2])
		}
		if key == nil || mode&readableByAll == 0 || isForTests(c, fn, call.Pos()) || limitsAccess(engine.Frame(fn)) {
			return
		}
		c.Emit(fn, report.RuleReadableKey, at.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"each user of the computer can read this private key",
			"the code writes a private key to a file with a mode that lets all users read it; use os.OpenFile or os.WriteFile with the mode 0o600",
			[]report.Evidence{
				{Pos: key.Pos(), Label: "this block contains the private key"},
				{Pos: at.Pos(), Label: "all users can read this file", Kind: report.StepConflict},
			})
	}, encodesPEM, writesToFile, writesWholeFile)
}

// newFileMode returns the mode of the file that open makes, or 0 if this is not known.
func newFileMode(open *ssa.Call) int64 {
	switch inspect.CalleeName(open) {
	case "os.Create":
		return createdMode
	case "os.OpenFile":
		// Without os.O_CREATE, the call only opens a file that exists, and does not use the mode.
		if flags, isConst := inspect.IntConst(open.Call.Args[1]); isConst && flags&int64(os.O_CREATE) != 0 {
			mode, _ := inspect.IntConst(open.Call.Args[2])
			return mode
		}
	}
	return 0
}

// privateBlockIn returns the block with a private key from which the code makes data, or nil.
func privateBlockIn(data ssa.Value) *ssa.Alloc {
	call, ok := engine.Origin(inspect.Unconverted(engine.Origin(data))).(*ssa.Call)
	if !ok {
		return nil
	}
	switch inspect.CalleeName(call) {
	case "encoding/pem.EncodeToMemory":
		return privateBlock(call.Call.Args[0])
	case "(*bytes.Buffer).Bytes", "(*bytes.Buffer).String": // pem.Encode(buffer, block)
		buffer := engine.Origin(call.Call.Args[0])
		var key *ssa.Alloc
		engine.AnyInstr(call.Parent(), func(instr ssa.Instruction) bool {
			encode, ok := instr.(*ssa.Call)
			if ok && encodesPEM.HasFunc(engine.CalleeOf(&encode.Call)) && engine.Origin(inspect.MadeFrom(encode.Call.Args[0])) == buffer {
				key = privateBlock(encode.Call.Args[1])
			}
			return key != nil
		})
		return key
	}
	return nil
}

// privateBlock returns the variable with the block, if its type is that of a private key without a password. The code can also
// call a function of the package that makes the block.
func privateBlock(block ssa.Value) *ssa.Alloc {
	block = engine.Origin(block)
	if call, ok := block.(*ssa.Call); ok {
		if maker := call.Call.StaticCallee(); maker != nil {
			for _, b := range maker.Blocks {
				if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok && len(ret.Results) == 1 {
					if made, ok := engine.Origin(ret.Results[0]).(*ssa.Alloc); ok && hasPrivateType(made) {
						return made
					}
				}
			}
		}
		return nil
	}
	if made, ok := block.(*ssa.Alloc); ok && hasPrivateType(made) {
		return made
	}
	return nil
}

// hasPrivateType reports whether block has the type of a private key. A block with headers can have a password, as in
// "Proc-Type: 4,ENCRYPTED".
func hasPrivateType(block *ssa.Alloc) bool {
	return !setsHeaders(block) && slices.ContainsFunc(*block.Referrers(), func(ref ssa.Instruction) bool {
		addr, ok := ref.(*ssa.FieldAddr)
		if !ok || !engine.PointsTo(addr.X.Type(), "encoding/pem.Block") {
			return false
		}
		return slices.ContainsFunc(*addr.Referrers(), func(use ssa.Instruction) bool {
			store, ok := use.(*ssa.Store)
			if !ok || store.Addr != ssa.Value(addr) {
				return false
			}
			name, _ := inspect.StringConst(store.Val)
			return strings.HasSuffix(name, "PRIVATE KEY") && !strings.Contains(name, "ENCRYPTED")
		})
	})
}

func setsHeaders(block *ssa.Alloc) bool {
	return slices.ContainsFunc(*block.Referrers(), func(ref ssa.Instruction) bool {
		addr, ok := ref.(*ssa.FieldAddr)
		if !ok {
			return false
		}
		field, ok := engine.FieldVar(addr)
		return ok && field.Name() == "Headers"
	})
}

// limitsAccess reports whether fn possibly limits who can read its files.
func limitsAccess(fn *ssa.Function) bool {
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(ssa.CallInstruction)
		if !ok {
			return false
		}
		callee := engine.CalleeOf(call.Common())
		if makesFolder.HasFunc(callee) {
			mode, isConst := inspect.IntConst(call.Common().Args[1])
			return !isConst || mode&openToOthers == 0
		}
		return limitsReaders.HasFunc(callee)
	}) || slices.ContainsFunc(fn.AnonFuncs, limitsAccess)
}
