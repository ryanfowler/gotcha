package errcheck

import (
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
)

// This file tells what a call can do to the objects and the names that a different call uses. Each function that it does not know can do
// everything.

// onlyComputes reports whether call, whose code is not known, only calculates its results.
func onlyComputes(call *ssa.CallCommon) bool {
	if builtin, ok := call.Value.(*ssa.Builtin); ok {
		return !slices.Contains([]string{"print", "println", "close", "delete", "copy", "clear"}, builtin.Name())
	}
	callee := engine.CalleeOf(call)
	return callee != nil && (onlyMakesError(call) || onlyMakesText(callee))
}

// onlyMakesText reports whether fn is a function of the standard library that only calculates its results from its arguments.
func onlyMakesText(fn *types.Func) bool {
	if fn.Pkg() == nil || fn.Signature().Recv() != nil {
		return false
	}
	switch fn.Pkg().Path() {
	case "strings", "strconv", "errors", "path", "unicode", "unicode/utf8", "net/url", "html":
		return true
	case "fmt":
		return strings.HasPrefix(fn.Name(), "Sprint") || fn.Name() == "Errorf"
	case "path/filepath":
		return slices.Contains([]string{"Base", "Clean", "Dir", "Ext", "FromSlash", "Join", "Rel", "Split", "ToSlash"}, fn.Name())
	}
	return false
}

// keepsOpen has the methods of the standard library that do not release their object, and do not tell if it is open.
var keepsOpen = inspect.Words("Read ReadAt ReadByte ReadFrom ReadRune ReadString ReadDir Readdir Readdirnames Write WriteAt WriteByte WriteRune WriteString " +
	"WriteTo WriteHeader Seek Sync Flush Stat Name Fd Chmod Chown Truncate SetDeadline SetReadDeadline SetWriteDeadline LocalAddr RemoteAddr " +
	"Exec ExecContext Query QueryContext QueryRow QueryRowContext Prepare PrepareContext Ping PingContext Scan Columns Create CreateHeader")

// changesNothing reports whether call does not change what a later call of a different function gives, and tells the code nothing about it.
func changesNothing(call ssa.CallInstruction) bool {
	if onlyComputes(call.Common()) {
		return true
	}
	callee := engine.CalleeOf(call.Common())
	if !isStandard(callee) {
		return false
	}
	recv := callee.Signature().Recv()
	switch callee.Pkg().Path() {
	case "log", "log/slog", "time", "context":
		return true
	case "io", "fmt":
		return recv == nil
	case "sync":
		return recv != nil && (engine.PointsTo(recv.Type(), "sync.Mutex") || engine.PointsTo(recv.Type(), "sync.RWMutex"))
	}
	return false
}

// concerns reports whether instr is a call that can decide or tell what other gives, because both use one object or one name.
func concerns(instr ssa.Instruction, other ssa.CallInstruction) bool {
	call, ok := instr.(ssa.CallInstruction)
	return ok && call != other && !changesNothing(call) && slices.ContainsFunc(objectsOf(call), func(got ssa.Value) bool {
		return slices.ContainsFunc(objectsOf(other), func(used ssa.Value) bool { return isPartOf(got, used) || isPartOf(used, got) })
	})
}

// objectsOf returns the receiver and the arguments of call.
func objectsOf(call ssa.CallInstruction) []ssa.Value {
	common := call.Common()
	args := inspect.ArgsOf(common)
	if common.IsInvoke() {
		args = append([]ssa.Value{common.Value}, args...)
	}
	for i, arg := range args {
		args[i] = inspect.MadeFrom(engine.Origin(arg))
	}
	return args
}

// isPartOf reports whether the function calculates v from part. Two equal constants are the same value.
func isPartOf(part, v ssa.Value) bool {
	return inspect.DependsOn(v, func(x ssa.Value) bool {
		x = engine.Origin(x)
		known, ok := part.(*ssa.Const)
		other, ok2 := x.(*ssa.Const)
		return x == part || ok && ok2 && known.Value != nil && other.Value != nil && known.Type() == other.Type() && known.Value.ExactString() == other.Value.ExactString()
	})
}
