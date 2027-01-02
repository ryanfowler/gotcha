package resource

import (
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// CheckClosedResults reports a function that returns an object, or a reader of it, that a deferred call of the same
// function closes. The caller always gets a closed object. If the function also gives an error, the caller does not use the object:
//
//	func open(name string) (io.Reader, error) {
//		f, err := os.Open(name)
//		if err != nil {
//			return nil, err
//		}
//		defer f.Close()
//		return bufio.NewReader(f), nil
//	}
func CheckClosedResults(c *inspect.Checker) {
	type closedDefer struct {
		d      *ssa.Defer
		object ssa.Value
	}
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) || fn.Signature.Results().Len() == 0 {
			continue
		}
		var defers []closedDefer
		for _, b := range fn.Blocks {
			if inspect.UnreachableBlock(b) {
				continue
			}
			for _, instr := range b.Instrs {
				if d, ok := instr.(*ssa.Defer); ok {
					if object := closedAtEnd(d); object != nil {
						defers = append(defers, closedDefer{d, object})
					}
				}
			}
		}
		if len(defers) == 0 {
			continue
		}
		var returns []goodReturn
		for _, b := range fn.Blocks {
			if b == fn.Recover || len(b.Instrs) == 0 {
				continue
			}
			ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
			if !ok || inspect.ReturnsFailure(ret) {
				continue
			}
			vals := make([]ssa.Value, len(ret.Results))
			for i := range ret.Results {
				vals[i] = engine.ReturnedValue(ret, i)
			}
			returns = append(returns, goodReturn{ret, vals})
		}
		if len(returns) == 0 {
			continue
		}
		for _, cd := range defers {
			checkClosedResult(c, fn, cd.d, cd.object, returns)
		}
	}
}

type goodReturn struct {
	ret  *ssa.Return
	vals []ssa.Value
}

// closedTypes are the types whose objects give only errors after Close.
var closedTypes = []string{
	"os.File", "net.Conn", "net.TCPConn", "net.UDPConn", "net.UnixConn", "net.Listener", "net.PacketConn", "crypto/tls.Conn",
	"io.ReadCloser", "io.WriteCloser", "io.ReadWriteCloser", "archive/zip.ReadCloser",
	"database/sql.DB", "database/sql.Conn", "database/sql.Rows", "database/sql.Stmt",
	"google.golang.org/grpc.ClientConn", "golang.org/x/crypto/ssh.Client", "golang.org/x/crypto/ssh.Session",
	"github.com/gorilla/websocket.Conn",
}

// closedAtEnd returns the object that the deferred call always closes, or nil.
func closedAtEnd(d *ssa.Defer) ssa.Value {
	if object := closedBy(&d.Call); object != nil {
		return object
	}
	lit, ok := d.Call.Value.(*ssa.MakeClosure)
	if !ok {
		return nil
	}
	blocks := lit.Fn.(*ssa.Function).Blocks
	if len(blocks) == 0 {
		return nil
	}
	for _, instr := range blocks[0].Instrs {
		if call, ok := instr.(*ssa.Call); ok {
			if object := closedBy(&call.Call); object != nil {
				return object
			}
		}
	}
	// if f != nil { f.Close() }
	branch, ok := blocks[0].Instrs[len(blocks[0].Instrs)-1].(*ssa.If)
	if !ok {
		return nil
	}
	test, ok := branch.Cond.(*ssa.BinOp)
	if !ok || test.Op != token.NEQ || !engine.IsNilConst(test.Y) || len(blocks[0].Succs[0].Preds) != 1 {
		return nil
	}
	for _, instr := range blocks[0].Succs[0].Instrs {
		if call, ok := instr.(*ssa.Call); ok {
			if object := closedBy(&call.Call); object != nil && inspect.SameOrigin(valueOf(test.X), object) {
				return object
			}
		}
	}
	return nil
}

// closedBy returns the object that call closes, or nil.
func closedBy(call *ssa.CallCommon) ssa.Value {
	var object ssa.Value
	switch callee := call.StaticCallee(); {
	case call.IsInvoke() && call.Method.Name() == "Close":
		object = call.Value
	case callee != nil && callee.Name() == "Close" && callee.Signature.Recv() != nil && len(call.Args) == 1:
		object = call.Args[0]
	default:
		return nil
	}
	if !inspect.TypeIs(object.Type(), closedTypes...) {
		return nil
	}
	return valueOf(object)
}

// valueOf returns the value that v copies.
func valueOf(v ssa.Value) ssa.Value { return engine.Origin(engine.LastValue(v)) }

func checkClosedResult(c *inspect.Checker, fn *ssa.Function, d *ssa.Defer, object ssa.Value, returns []goodReturn) {
	for _, r := range returns {
		if !engine.Dominates(d, r.ret) {
			continue
		}
		for i, result := range r.vals {
			if !readsFrom(result, object) || !needsOpen(c, fn, i, createsFile(object)) {
				continue
			}
			c.Emit(fn, report.RuleClosedResult, d.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
				"the function returns an object that it closes",
				"this deferred call closes the object that the function returns at "+c.At(r.ret.Pos())+
					", so the caller can only get errors from it; let the caller close the object",
				[]report.Evidence{
					{Pos: d.Pos(), Label: "this call runs when the function returns", Kind: report.StepConflict},
					{Pos: r.ret.Pos(), Label: "the caller gets the closed object"},
				})
			return
		}
	}
}

// readerFuncs are the functions whose result reads from the object that they get, or writes to it, when the caller
// uses the result.
var readerFuncs = []string{
	"bufio.NewReader", "bufio.NewReaderSize", "bufio.NewScanner", "bufio.NewWriter", "bufio.NewWriterSize",
	"encoding/json.NewDecoder", "encoding/json.NewEncoder", "encoding/csv.NewReader", "encoding/csv.NewWriter",
	"encoding/xml.NewDecoder", "encoding/gob.NewDecoder", "compress/gzip.NewReader", "io.LimitReader", "io.TeeReader",
	"io.NopCloser", "io.NewSectionReader", "archive/tar.NewReader", "io.MultiReader",
}

// readsFrom reports whether the result is the object, or reads from it when the caller uses it.
func readsFrom(result, object ssa.Value) bool {
	for range engine.MaxSteps {
		result = valueOf(result)
		if inspect.SameOrigin(result, object) {
			return true
		}
		switch x := result.(type) {
		case *ssa.MakeInterface:
			result = x.X
		case *ssa.ChangeInterface:
			result = x.X
		case *ssa.Extract:
			call, ok := x.Tuple.(*ssa.Call)
			if !ok || x.Index != 0 {
				return false
			}
			result = call
		case *ssa.Call:
			callee := engine.CalleeOf(&x.Call)
			if callee == nil || !slices.Contains(readerFuncs, callee.FullName()) || len(x.Call.Args) == 0 {
				return false
			}
			result = x.Call.Args[0]
		default:
			return false
		}
	}
	return false
}

// createsFile reports whether the object is a file that a function makes or opens to write. The function usually writes
// the complete file, and the caller can need only its name.
func createsFile(object ssa.Value) bool {
	result, ok := object.(*ssa.Extract)
	if !ok {
		return false
	}
	call, ok := result.Tuple.(*ssa.Call)
	if !ok {
		return false
	}
	callee := engine.CalleeOf(&call.Call)
	return callee != nil && slices.Contains([]string{"os.Create", "os.CreateTemp", "io/ioutil.TempFile", "os.OpenFile"}, callee.FullName())
}

// needsOpen reports whether the callers of fn need the result with the index i to be open. If the package does not show
// this, the result is false for a created file, and also if the callers in the package use only data that stays correct
// after Close, for example the name of a file.
func needsOpen(c *inspect.Checker, fn *ssa.Function, i int, created bool) bool {
	uses := c.FindCallers()[fn]
	for _, use := range uses {
		call, ok := use.(*ssa.Call)
		if !ok || call.Call.Value != fn {
			return !created
		}
		results := []ssa.Value{call}
		if fn.Signature.Results().Len() > 1 {
			results = nil
			for _, ref := range *call.Referrers() {
				if x, ok := ref.(*ssa.Extract); ok && x.Index == i {
					results = append(results, x)
				}
			}
		}
		for _, result := range results {
			for _, use := range inspect.UsesOfObject(result) {
				if _, returns := use.(*ssa.Return); !staysCorrect(use, result, 3) && !(created && returns) {
					return true
				}
			}
		}
	}
	return len(uses) == 0 && !created
}

// staysCorrect reports whether use needs only data of the object v that stays correct after Close. It follows v into the
// functions of the package, with the given number of calls.
func staysCorrect(use ssa.Instruction, v ssa.Value, calls int) bool {
	if test, ok := use.(*ssa.BinOp); ok {
		return test.Op == token.EQL || test.Op == token.NEQ
	}
	call, ok := use.(ssa.CallInstruction)
	if !ok {
		return false
	}
	callee := engine.CalleeOf(call.Common())
	if callee != nil && slices.Contains([]string{"Name", "Close", "LocalAddr", "RemoteAddr", "Addr"}, callee.Name()) {
		return true
	}
	fn := call.Common().StaticCallee()
	if fn == nil || len(fn.Blocks) == 0 || calls == 0 || fn.Pkg != use.Parent().Pkg {
		return false
	}
	for i, arg := range call.Common().Args {
		if engine.Origin(arg) == engine.Origin(v) && slices.ContainsFunc(inspect.UsesOfObject(fn.Params[i]), func(use ssa.Instruction) bool {
			return !staysCorrect(use, fn.Params[i], calls-1)
		}) {
			return false
		}
	}
	return true
}
