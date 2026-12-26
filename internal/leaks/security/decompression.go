package security

import (
	"fmt"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

const zipPackages = "(*archive/zip.File) (*archive/zip.Reader) (*github.com/klauspost/compress/zip.File) (*github.com/klauspost/compress/zip.Reader)"

var (
	// decompresses matches the functions that make a reader of decompressed data from a reader, the first argument.
	decompresses = engine.NewFuncSet(map[string]string{
		"compress/gzip compress/bzip2 github.com/klauspost/compress/gzip github.com/klauspost/pgzip":           "NewReader",
		"compress/zlib compress/flate github.com/klauspost/compress/zlib github.com/klauspost/compress/flate":  "NewReader NewReaderDict",
		"github.com/klauspost/compress/zstd github.com/andybalholm/brotli github.com/google/brotli/go/cbrotli": "NewReader",
	})
	// readsAllData matches the functions that keep all data of a reader, the first argument, in memory.
	readsAllData = engine.NewFuncSet(map[string]string{"io io/ioutil": "ReadAll"})
	// keepsData matches the functions whose result gives the full data of the first argument.
	keepsData = engine.NewFuncSet(map[string]string{
		"bytes": "NewReader NewBuffer NewBufferString", "strings": "NewReader", "bufio": "NewReader NewReaderSize",
		"io io/ioutil": "NopCloser", "(*github.com/klauspost/compress/zstd.Decoder)": "IOReadCloser",
	})
	// decodesData matches the methods that read a full value, and makesDecoder the functions that make their receiver.
	decodesData  = engine.NewFuncSet(map[string]string{"(*encoding/json.Decoder) (*encoding/xml.Decoder)": "Decode"})
	makesDecoder = engine.NewFuncSet(map[string]string{"encoding/json encoding/xml": "NewDecoder"})
	// opensZipFile matches the methods that open one file of a ZIP archive.
	opensZipFile = engine.NewFuncSet(map[string]string{zipPackages: "Open"})
	limitsData   = engine.NewFuncSet(map[string]string{"io": "LimitReader", "net/http": "MaxBytesReader"})
)

// smallCompressed is the length of compressed data that is not a problem. Data can become about 1000 times as long.
const smallCompressed = 4 << 20

// isData reports whether t can have compressed data: a text, a list of bytes, a reader, or a ZIP archive.
func isData(t types.Type) bool {
	return inspect.IsString(t) || inspect.IsBytes(t) || inspect.IsReader(t) || isZip(t)
}

// isZip reports whether t is a ZIP archive, its list of files, or one of its files.
func isZip(t types.Type) bool {
	if list, ok := t.Underlying().(*types.Slice); ok {
		t = list.Elem()
	}
	return inspect.TypeIs(t, "archive/zip.File", "archive/zip.Reader", "github.com/klauspost/compress/zip.File", "github.com/klauspost/compress/zip.Reader")
}

// archiveOf returns the value from which the code gets v: the archive that has the file v, or the data of the archive v.
// The result is nil if v is not of a ZIP archive.
func archiveOf(v ssa.Value) ssa.Value {
	switch x := v.(type) {
	case *ssa.UnOp: // archive.File, or files[i]
		switch addr := x.X.(type) {
		case *ssa.FieldAddr:
			if field, ok := engine.FieldVar(addr); ok && field.Name() == "File" && isZip(addr.X.Type()) {
				return addr.X
			}
		case *ssa.IndexAddr:
			if isZip(addr.X.Type()) {
				return addr.X
			}
		}
	case *ssa.Call:
		callee := engine.CalleeOf(&x.Call)
		if engine.FuncIs(callee, "archive/zip.NewReader") || engine.FuncIs(callee, "github.com/klauspost/compress/zip.NewReader") {
			return x.Call.Args[0]
		}
	}
	return nil
}

// readsZipSize reports whether fn reads the size of the decompressed file in a ZIP archive.
func readsZipSize(fn *ssa.Function) bool {
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.FieldAddr:
			field, ok := engine.FieldVar(x)
			return ok && strings.HasPrefix(field.Name(), "UncompressedSize")
		case *ssa.Call: // file.FileInfo().Size(), or info.Size() after info, err := opened.Stat()
			return engine.FuncIs(engine.CalleeOf(&x.Call), "(io/fs.FileInfo).Size") && usedInExpression(x)
		}
		return false
	})
}

// expandsData returns the compressed data whose full decompressed data call keeps in memory. The result is nil if there is
// none, or if the code limits the decompressed data.
func expandsData(call *ssa.Call) ssa.Value {
	callee, args := engine.CalleeOf(&call.Call), call.Call.Args
	switch {
	case readsAllData.HasFunc(callee):
		return compressedBy(args[0], make(map[ssa.Value]bool))
	case engine.FuncIs(callee, "io/fs.ReadFile") && isZip(inspect.MadeFrom(args[0]).Type()):
		return args[0]
	case engine.FuncIs(callee, "(*bytes.Buffer).ReadFrom"):
		return compressedBy(args[1], make(map[ssa.Value]bool))
	case engine.FuncIs(callee, "io.Copy"):
		if to := inspect.MadeFrom(args[0]).Type(); engine.TypeIs(to, "*bytes.Buffer") || engine.TypeIs(to, "*strings.Builder") {
			return compressedBy(args[1], make(map[ssa.Value]bool))
		}
	case decodesData.HasFunc(callee):
		if decoder, ok := inspect.MadeFrom(args[0]).(*ssa.Call); ok && makesDecoder.HasFunc(engine.CalleeOf(&decoder.Call)) {
			return compressedBy(decoder.Call.Args[0], make(map[ssa.Value]bool))
		}
	}
	return nil
}

// usedInExpression reports whether the code compares the number v, or calculates with it.
func usedInExpression(v ssa.Value) bool {
	return slices.ContainsFunc(*v.Referrers(), func(ref ssa.Instruction) bool {
		if converted, ok := ref.(*ssa.Convert); ok {
			return usedInExpression(converted)
		}
		_, ok := ref.(*ssa.BinOp)
		return ok
	})
}

// compressedBy returns the argument of the function that decompresses, if reader gives all its data. seen has the values
// that the search examined before.
func compressedBy(reader ssa.Value, seen map[ssa.Value]bool) ssa.Value {
	reader = inspect.MadeFrom(reader)
	if seen[reader] {
		return nil
	}
	seen[reader] = true
	switch x := reader.(type) {
	case *ssa.Extract:
		return compressedBy(x.Tuple, seen)
	case *ssa.Phi:
		for _, edge := range x.Edges {
			if data := compressedBy(edge, seen); data != nil {
				return data
			}
		}
	case *ssa.Call:
		callee := engine.CalleeOf(&x.Call)
		if decompresses.HasFunc(callee) || opensZipFile.HasFunc(callee) {
			return x.Call.Args[0]
		}
		if keepsData.HasFunc(callee) {
			return compressedBy(x.Call.Args[0], seen)
		}
	}
	return nil
}

// dataIn returns the value for which isSource is true, if use gets all data of this value. The result is nil if the code
// possibly refuses the data before use.
func dataIn(use memoryUse, isSource func(ssa.Value) bool) ssa.Value {
	return dataInSeen(use.value, use, isSource, make(map[ssa.Value]bool))
}

func dataInSeen(data ssa.Value, use memoryUse, isSource func(ssa.Value) bool, seen map[ssa.Value]bool) ssa.Value {
	data = inspect.MadeFrom(data)
	if seen[data] {
		return nil
	}
	seen[data] = true
	if use.kind == facts.MemoryImage && refusesData(data, use.at) || use.kind == facts.MemoryDecompress && limitsDataLength(data, use.at) {
		return nil
	}
	if isSource(data) {
		return data
	}
	if archive := archiveOf(data); archive != nil {
		return dataInSeen(archive, use, isSource, seen)
	}
	switch x := data.(type) {
	case *ssa.Extract:
		return dataInSeen(x.Tuple, use, isSource, seen)
	case *ssa.Convert:
		return dataInSeen(x.X, use, isSource, seen)
	case *ssa.Phi:
		for _, edge := range x.Edges {
			if source := dataInSeen(edge, use, isSource, seen); source != nil {
				return source
			}
		}
	case *ssa.Call:
		callee := engine.CalleeOf(&x.Call)
		if readsAllData.HasFunc(callee) || keepsData.HasFunc(callee) {
			return dataInSeen(x.Call.Args[0], use, isSource, seen)
		}
		// The file of an image with a very large size can be very short.
		if limitsData.HasFunc(callee) && (use.kind == facts.MemoryImage || !isSmallLimit(x)) {
			return dataInSeen(x.Call.Args[len(x.Call.Args)-2], use, isSource, seen)
		}
	}
	return nil
}

// isSmallLimit reports whether the limit of call, its last argument, is possibly less than smallCompressed.
func isSmallLimit(call *ssa.Call) bool {
	limit, ok := inspect.IntConst(call.Call.Args[len(call.Call.Args)-1])
	return !ok || limit < smallCompressed
}

// limitsDataLength reports whether the code possibly refuses long data before at, as in if len(data) > max { return }.
func limitsDataLength(data ssa.Value, at ssa.Instruction) bool {
	if data.Referrers() == nil || isZip(data.Type()) { // the length of a list of files
		return false
	}
	return slices.ContainsFunc(*data.Referrers(), func(ref ssa.Instruction) bool {
		length, ok := ref.(*ssa.Call)
		return ok && inspect.IsBuiltin(&length.Call, "len") && hasSmallLimit(length, at, true)
	})
}

// hasSmallLimit reports whether the code compares length before at with a limit that is less than smallCompressed. If at is
// nil, the comparison can be at any location. unknown tells whether a limit that is not a constant is such a limit.
func hasSmallLimit(length ssa.Value, at ssa.Instruction, unknown bool) bool {
	return slices.ContainsFunc(*length.Referrers(), func(ref ssa.Instruction) bool {
		if converted, ok := ref.(*ssa.Convert); ok {
			return hasSmallLimit(converted, at, unknown)
		}
		compare, ok := ref.(*ssa.BinOp)
		if !ok || !slices.Contains([]token.Token{token.LSS, token.LEQ, token.GTR, token.GEQ}, compare.Op) || at != nil && !canPrecede(compare, at) {
			return false
		}
		other := compare.X
		if other == length {
			other = compare.Y
		}
		limit, ok := inspect.IntConst(other)
		return !ok && unknown || limit >= smallestLimit && limit < smallCompressed
	})
}

// isRequestBody reports whether v is the body of a request that the server gets.
func isRequestBody(v ssa.Value) bool {
	if call, ok := v.(*ssa.Call); ok {
		return inspect.GivesBody(call)
	}
	request := requestOf(v, "Body")
	if request == nil || engine.Frame(v.Parent()).Name() == "RoundTrip" { // the request of a client
		return false
	}
	switch x := engine.Origin(request).(type) {
	case *ssa.Alloc: // &http.Request{...}
		return false
	case *ssa.Extract:
		call, ok := x.Tuple.(*ssa.Call)
		return !ok || !makesRequest.HasFunc(engine.CalleeOf(&call.Call))
	}
	return true
}

// isUpload reports whether v is a call that gives a file of a request.
func isUpload(v ssa.Value) bool {
	call, ok := v.(*ssa.Call)
	return ok && opensUpload.HasFunc(engine.CalleeOf(&call.Call))
}

// isUploadSize reports whether v is the length of a file of a request, as in header.Size.
func isUploadSize(v *ssa.UnOp) bool {
	addr, ok := v.X.(*ssa.FieldAddr)
	if !ok || !engine.TypeIs(addr.X.Type(), "*mime/multipart.FileHeader") {
		return false
	}
	field, ok := engine.FieldVar(addr)
	return ok && field.Name() == "Size"
}

// isLongBody reports whether v is the body or a file of a request that the server gets, and the function does not limit it
// to a small length.
func isLongBody(v ssa.Value) bool {
	if !isRequestBody(v) && !isUpload(v) {
		return false
	}
	body, ok := v.(ssa.Instruction)
	return !ok || !engine.AnyInstr(engine.Frame(body.Parent()), func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.Call: // r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
			return limitsData.HasFunc(engine.CalleeOf(&x.Call)) && isSmallLimit(x) &&
				requestOf(inspect.MadeFrom(x.Call.Args[len(x.Call.Args)-2]), "Body") != nil
		case *ssa.UnOp:
			// A limit in a variable is often for the usual body, and larger than smallCompressed.
			return requestOf(x, "ContentLength") != nil && hasSmallLimit(x, body, false) || isUpload(v) && isUploadSize(x) && hasSmallLimit(x, nil, false)
		}
		return false
	})
}

// requestOf returns the http.Request whose field v is, or nil.
func requestOf(v ssa.Value, field string) ssa.Value {
	load, ok := v.(*ssa.UnOp)
	if !ok {
		return nil
	}
	addr, ok := load.X.(*ssa.FieldAddr)
	if !ok || !engine.TypeIs(addr.X.Type(), "*net/http.Request") || loadedField(load).Name() != field {
		return nil
	}
	return addr.X
}

// CheckDecompression reports the code that decompresses the body or a file of a request, also a file in a ZIP
// archive, and keeps all data in memory:
//
//	zr, err := gzip.NewReader(r.Body)
//	data, err := io.ReadAll(zr)
//
// A test showed that a request with 3 MB becomes 3 GB, and that the Go runtime stops the server if it does not have this
// memory. A limit for the length of the body, such as http.MaxBytesReader(w, r.Body, 10<<20), does not prevent it.
func CheckDecompression(c *inspect.Checker) {
	checkData(c, facts.MemoryDecompress, isLongBody, func(use memoryUse, body ssa.Value) {
		data := "the body of the request"
		if isUpload(body) {
			data = "a file of the request"
		}
		why, label := "the code decompresses "+data+", and keeps all data in memory", "the code reads all data here"
		if use.callee != "" {
			why = fmt.Sprintf("%s decompresses %s, and keeps all data in memory at %s", use.callee, data, use.place)
			label = use.callee + " decompresses the data"
		}
		fn := use.at.Parent()
		c.Emit(fn, report.RuleUnlimitedDecompression, use.at.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"a small compressed request can stop the server",
			why+", without a limit, so a request of 3 MB can use 3 GB and stop the program; read the decompressed data through io.LimitReader",
			[]report.Evidence{
				{Pos: body.Pos(), Label: data + " comes from here"},
				{Pos: use.at.Pos(), Label: label, Kind: report.StepConflict},
			})
	})
}

// checkData calls emit for each statement that gets memory of this kind for the data of a request. isRequest reports whether
// a value is such data.
func checkData(c *inspect.Checker, kind facts.MemoryKind, isRequest func(ssa.Value) bool, emit func(use memoryUse, data ssa.Value)) {
	m := c.Pass.ResultOf[MemoryAnalyzer].(*memoryUses)
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		for use := range m.in(fn) {
			if use.kind != kind {
				continue
			}
			if data := dataIn(use, isRequest); data != nil && !isForTests(c, fn, use.at.Pos()) {
				emit(use, data)
			}
		}
	}
}
