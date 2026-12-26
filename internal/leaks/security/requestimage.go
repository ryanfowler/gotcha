package security

import (
	"fmt"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// decodesImage matches the functions that get memory for the size that the header of an image tells. Tests showed it for
	// PNG, JPEG, and GIF. The other formats permit only smaller images, or are not usual.
	decodesImage = engine.NewFuncSet(map[string]string{
		"image image/png image/jpeg github.com/disintegration/imaging github.com/kovidgoyal/imaging": "Decode",
		"image/gif": "Decode DecodeAll",
	})
	// opensUpload matches the functions that give a file of a request.
	opensUpload = engine.NewFuncSet(map[string]string{"(*net/http.Request)": "FormFile", "(*mime/multipart.FileHeader)": "Open"})
)

// readsImageSize reports whether fn reads only the header of an image, as in image.DecodeConfig(file).
func readsImageSize(fn *ssa.Function) bool {
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if !ok {
			return false
		}
		callee := engine.CalleeOf(&call.Call)
		return callee != nil && callee.Name() == "DecodeConfig"
	})
}

// refusesData reports whether code before at possibly examines the image in data: it gives data, or the header of its file,
// to an unknown function that can refuse it, as in if err := checkImage(file); err != nil { return err }, or it reads a
// number from the bytes.
func refusesData(data ssa.Value, at ssa.Instruction) bool {
	return refusesDataSeen(data, at, make(map[ssa.Value]bool))
}

func refusesDataSeen(data ssa.Value, at ssa.Instruction, seen map[ssa.Value]bool) bool {
	if seen[data] || data.Referrers() == nil {
		return false
	}
	seen[data] = true
	if open, ok := data.(*ssa.Call); ok && inspect.CalleeName(open) == "(*mime/multipart.FileHeader).Open" && refusesDataSeen(open.Call.Args[0], at, seen) {
		return true
	}
	return slices.ContainsFunc(*data.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.MakeInterface, *ssa.ChangeInterface, *ssa.Convert, *ssa.Slice:
			return refusesDataSeen(x.(ssa.Value), at, seen)
		case *ssa.Extract:
			return !inspect.IsError(x.Type()) && refusesDataSeen(x, at, seen)
		case *ssa.Call:
			callee := engine.CalleeOf(&x.Call)
			if keepsData.HasFunc(callee) || limitsData.HasFunc(callee) {
				return refusesDataSeen(x, at, seen)
			}
			if x == at || !canPrecede(x, at) || decodesImage.HasFunc(callee) {
				return false
			}
			fromStdlib := callee != nil && callee.Pkg() != nil && engine.IsStdlibPkg(callee.Pkg().Path())
			return decodesLength.HasFunc(callee) || !fromStdlib && inspect.CanRefuse(x)
		}
		return false
	})
}

// CheckRequestImages reports the code that decodes an image of a request, and does not examine its size first:
//
//	file, _, err := r.FormFile("avatar")
//	img, _, err := image.Decode(file)
//
// The decoder gets the memory for the width and the height in the header of the file. In a test, a PNG file with 80 bytes, a
// GIF file with 35 bytes, and a JPEG file with 132 bytes stopped a server: the Go runtime did not have the memory.
func CheckRequestImages(c *inspect.Checker) {
	isUpload := func(v ssa.Value) bool {
		call, ok := v.(*ssa.Call)
		return ok && opensUpload.HasFunc(engine.CalleeOf(&call.Call)) || isRequestBody(v)
	}
	seen := make(map[ssa.Value]bool)
	checkData(c, facts.MemoryImage, isUpload, func(use memoryUse, data ssa.Value) {
		if seen[data] {
			return // the first decoder already gets the memory, and the code can then examine the size
		}
		seen[data] = true
		why, label := "the code decodes an image of the request", "the code decodes the image here"
		if use.callee != "" {
			why = fmt.Sprintf("%s decodes an image of the request at %s", use.callee, use.place)
			label = use.callee + " decodes the image"
		}
		fn := use.at.Parent()
		c.Emit(fn, report.RuleUnlimitedImageSize, use.at.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"a small image file can stop the server",
			why+", and gets the memory for the size that the file tells, so a file of 100 bytes can use 6 GB and stop the program; examine the size with image.DecodeConfig first",
			[]report.Evidence{
				{Pos: data.Pos(), Label: "the image of the request comes from here"},
				{Pos: use.at.Pos(), Label: label, Kind: report.StepConflict},
			})
	})
}
