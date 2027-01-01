package errcheck

import (
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	copiesData = engine.NewFuncSet(map[string]string{"io": "Copy CopyBuffer", "(*os.File)": "ReadFrom"})
	savesData  = engine.NewFuncSet(map[string]string{"os io/ioutil": "WriteFile", "(*os.File)": "Write"})
	readsAll   = engine.NewFuncSet(map[string]string{"io io/ioutil": "ReadAll"})
	opensFile  = engine.NewFuncSet(map[string]string{"os": "Create CreateTemp OpenFile", "io/ioutil": "TempFile"})
	// passesData matches the functions that give a reader or a writer that passes the data without a change.
	passesData = engine.NewFuncSet(map[string]string{"io": "TeeReader LimitReader MultiWriter", "bufio": "NewReader NewReaderSize NewWriter NewWriterSize"})
	// namesDownloadCheck matches the names of functions that can find an incorrect file.
	namesDownloadCheck = inspect.NameWords{Contains: inspect.Words("checksum sha1 sha256 sha512 md5 hash digest verif valid signature status unzip untar extract decompress unpack")}
	// readsKnownData matches the paths of packages that calculate a hash, or that find an error page because it is no archive.
	readsKnownData = inspect.NameWords{Contains: inspect.Words("crypto/ hash digest checksum sha256 blake archive compress/")}
	// readsArchive matches the programs that find an error page, because it is no archive: exec.Command("tar", "xzf", path).
	readsArchive = inspect.NameWords{Is: inspect.Words("tar unzip gunzip gzip dpkg rpm")}
	// namesBodyKind matches the headers that tell which kind of data the server sends.
	namesBodyKind = inspect.NameWords{Is: inspect.Words("content-type content-range etag")}
)

// CheckDownloads reports a file that gets the body of an HTTP response, although no code examines the status:
//
//	resp, err := http.Get(url)
//	...
//	io.Copy(file, resp.Body) // for the status 404, the file contains the error page
//
// The rule is silent if the function or its callers in the package possibly find an incorrect file, for example with a hash.
func CheckDownloads(c *inspect.Checker) {
	if inspect.IsTestPackage(c.Pass.Pkg.Path()) {
		return
	}
	reportSave := func(fn *ssa.Function, save *ssa.Call, body *ssa.FieldAddr) {
		get := responseCall(body.X)
		if get == nil || !inspect.IsHTTPResponseCall(&get.Call) ||
			c.HelpsTestsAt(save.Pos()) || examinesDownload(engine.Frame(fn)) || callersExamine(c, engine.Frame(fn)) {
			return
		}
		c.Emit(fn, report.RuleUncheckedDownload, save.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"a file can contain the error page of a server",
			"the code saves the body of the response in a file, but does not examine its status, so the file contains the error page for a status such as 404 or 500; compare resp.StatusCode with http.StatusOK first",
			[]report.Evidence{
				{Pos: get.Pos(), Label: "an error status is not an error of this call"},
				{Pos: save.Pos(), Label: "the code saves the body here", Kind: report.StepConflict},
			})
	}
	c.EachCallIn(func(fn *ssa.Function, call *ssa.Call, name string) {
		if copiesData.Has(name) {
			if body := bodyIn(call.Call.Args[1]); body != nil && isFile(call.Call.Args[0]) {
				reportSave(fn, call, body)
			}
			return
		}
		data, ok := engine.Origin(call.Call.Args[1]).(*ssa.Extract)
		if !ok || name == "(*os.File).Write" && !isFile(call.Call.Args[0]) {
			return
		}
		if read, ok := data.Tuple.(*ssa.Call); ok && readsAll.HasFunc(engine.CalleeOf(&read.Call)) {
			if body := bodyIn(read.Call.Args[0]); body != nil {
				reportSave(fn, call, body)
			}
		}
	}, copiesData, savesData)
}

// bodyIn returns the address of the field Body of an HTTP response, if reader gives the data of this body without a change.
func bodyIn(reader ssa.Value) *ssa.FieldAddr {
	for range engine.MaxSteps {
		switch x := engine.Origin(inspect.MadeFrom(reader)).(type) {
		case *ssa.UnOp:
			addr, ok := x.X.(*ssa.FieldAddr)
			if ok && fieldOfResponse(addr) == "Body" {
				return addr
			}
			return nil
		case *ssa.Call:
			if !passesData.HasFunc(engine.CalleeOf(&x.Call)) {
				return nil
			}
			reader = x.Call.Args[0]
		default:
			return nil
		}
	}
	return nil
}

// fieldOfResponse returns the name of the field of an HTTP response at addr, or "".
func fieldOfResponse(addr *ssa.FieldAddr) string {
	if field, ok := engine.FieldVar(addr); ok && engine.PointsTo(addr.X.Type(), "net/http.Response") {
		return field.Name()
	}
	return ""
}

// responseCall returns the call that gives the response, or nil.
func responseCall(response ssa.Value) *ssa.Call {
	if result, ok := engine.Origin(response).(*ssa.Extract); ok && result.Index == 0 {
		call, _ := result.Tuple.(*ssa.Call)
		return call
	}
	return nil
}

// isFile reports whether writer writes to a file that the function opens.
func isFile(writer ssa.Value) bool { return isFileSeen(writer, make(map[ssa.Value]bool)) }

// isFileSeen is isFile. seen has the writers that the search already followed.
func isFileSeen(writer ssa.Value, seen map[ssa.Value]bool) bool {
	writer = engine.Origin(inspect.MadeFrom(writer))
	if seen[writer] {
		return false
	}
	seen[writer] = true
	switch x := writer.(type) {
	case *ssa.Extract:
		open, ok := x.Tuple.(*ssa.Call)
		return ok && opensFile.HasFunc(engine.CalleeOf(&open.Call))
	case *ssa.Call:
		return passesData.HasFunc(engine.CalleeOf(&x.Call)) && slices.ContainsFunc(inspect.ArgsOf(&x.Call), func(arg ssa.Value) bool {
			return isFileSeen(arg, seen)
		})
	}
	return false
}

// examinesDownload reports whether fn, or a function literal in it, possibly examines the status of a response or the data. A
// function that gets the full response can also examine it.
func examinesDownload(fn *ssa.Function) bool {
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.FieldAddr:
			return strings.HasPrefix(fieldOfResponse(x), "Status")
		case ssa.CallInstruction:
			callee := engine.CalleeOf(x.Common())
			if callee == nil {
				return false
			}
			return namesDownloadCheck.Matches(callee.Name()) || callee.Pkg() != nil && readsKnownData.Matches(callee.Pkg().Path()) || slices.ContainsFunc(inspect.ArgsOf(x.Common()), func(arg ssa.Value) bool {
				name, isConst := inspect.StringConst(arg)
				return isConst && (callee.Name() == "Get" && namesBodyKind.Matches(name) || readsArchive.Matches(name)) || engine.PointsTo(arg.Type(), "net/http.Response")
			})
		}
		return false
	}) || slices.ContainsFunc(fn.AnonFuncs, examinesDownload)
}

// callersExamine reports whether a function of the package that calls fn possibly examines the file.
func callersExamine(c *inspect.Checker, fn *ssa.Function) bool {
	return slices.ContainsFunc(c.Prog.Funcs, func(caller *ssa.Function) bool {
		return engine.AnyInstr(caller, func(instr ssa.Instruction) bool {
			call, ok := instr.(ssa.CallInstruction)
			return ok && call.Common().StaticCallee() == fn
		}) && examinesDownload(engine.Frame(caller))
	})
}
