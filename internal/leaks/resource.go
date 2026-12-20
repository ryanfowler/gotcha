package leaks

import (
	"fmt"
	"go/token"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// resource is a kind of value that its user must release.
type resource struct {
	name     string   // such as "file"
	releases []string // the methods that release it
	// done is the method that also releases it when it returns false, or "".
	done string
	// failed is the method that returns an error only after a release, or "".
	failed string
	fix    string
}

var (
	file        = &resource{"file", []string{"Close"}, "", "", "call defer Close after the error check"}
	rootDir     = &resource{"root directory", []string{"Close"}, "", "", "call defer Close after the error check"}
	zipReader   = &resource{"zip reader", []string{"Close"}, "", "", "call defer Close after the error check"}
	dbConn      = &resource{"database connection", []string{"Close"}, "", "", "call defer conn.Close() after the error check"}
	netConn     = &resource{"network connection", []string{"Close"}, "", "", "call defer conn.Close() after the error check"}
	packetConn  = &resource{"packet connection", []string{"Close"}, "", "", "call defer conn.Close() after the error check"}
	netListener = &resource{"network listener", []string{"Close"}, "", "", "call defer ln.Close() after the error check"}
	rows        = &resource{"result set", []string{"Close"}, "Next", "Err", "call defer rows.Close() after the error check"}
	statement   = &resource{"prepared statement", []string{"Close"}, "", "", "call defer Close after the error check"}
	transaction = &resource{"transaction", []string{"Commit", "Rollback"}, "", "", "call defer tx.Rollback() after the error check; it does nothing after a Commit"}
)

// acquirers maps a function to the resource that it returns. The end of a
// transaction also closes its result sets and statements, so the methods of
// sql.Tx are not here.
var acquirers = map[string]*resource{
	"os.Open":             file,
	"os.Create":           file,
	"os.OpenFile":         file,
	"os.CreateTemp":       file,
	"os.OpenRoot":         rootDir,
	"(*os.Root).Open":     file,
	"(*os.Root).Create":   file,
	"(*os.Root).OpenFile": file,
	"(*os.Root).OpenRoot": rootDir,

	"archive/zip.OpenReader": zipReader,

	"net.Dial":                         netConn,
	"net.DialTimeout":                  netConn,
	"net.DialTCP":                      netConn,
	"net.DialUDP":                      netConn,
	"net.DialUnix":                     netConn,
	"net.DialIP":                       netConn,
	"(*net.Dialer).Dial":               netConn,
	"(*net.Dialer).DialContext":        netConn,
	"net.Listen":                       netListener,
	"net.ListenTCP":                    netListener,
	"net.ListenUnix":                   netListener,
	"net.ListenUDP":                    packetConn,
	"net.ListenMulticastUDP":           packetConn,
	"net.ListenUnixgram":               packetConn,
	"net.ListenIP":                     packetConn,
	"net.ListenPacket":                 packetConn,
	"net.FileConn":                     netConn,
	"net.FileListener":                 netListener,
	"net.FilePacketConn":               packetConn,
	"(*net.ListenConfig).Listen":       netListener,
	"(*net.ListenConfig).ListenPacket": packetConn,
	"crypto/tls.Dial":                  netConn,
	"crypto/tls.DialWithDialer":        netConn,
	"(*crypto/tls.Dialer).Dial":        netConn,
	"(*crypto/tls.Dialer).DialContext": netConn,
	"crypto/tls.Listen":                netListener,

	"(*database/sql.DB).Conn":             dbConn,
	"(*database/sql.DB).Query":            rows,
	"(*database/sql.DB).QueryContext":     rows,
	"(*database/sql.Conn).QueryContext":   rows,
	"(*database/sql.Stmt).Query":          rows,
	"(*database/sql.Stmt).QueryContext":   rows,
	"(*database/sql.DB).Prepare":          statement,
	"(*database/sql.DB).PrepareContext":   statement,
	"(*database/sql.Conn).PrepareContext": statement,
	"(*database/sql.DB).Begin":            transaction,
	"(*database/sql.DB).BeginTx":          transaction,
	"(*database/sql.Conn).BeginTx":        transaction,
}

// checkResources reports a file or a database resource that a function gets and
// does not release on a path to a return. It reports nothing if other code can
// get the resource.
func (c *checker) checkResources() {
	for _, fn := range c.prog.Funcs {
		// The files of a command close when the command stops.
		if fn.Name() == "main" && fn.Parent() == nil && c.pass.Pkg.Name() == "main" {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok || call.Call.StaticCallee() == nil || unreachableBlock(b) {
					continue
				}
				if r := acquirers[call.Call.StaticCallee().RelString(nil)]; r != nil {
					c.checkResource(fn, call, r)
				}
			}
		}
	}
}

func (c *checker) checkResource(fn *ssa.Function, call *ssa.Call, r *resource) {
	a := acquisition{call: call}
	for _, ref := range *call.Referrers() {
		if ext, ok := ref.(*ssa.Extract); ok && ext.Index == 0 {
			a.value = ext
		} else if ok {
			a.err = ext
		}
	}
	if a.value == nil {
		return
	}
	uses := resourceUses{resource: r, fn: fn, acquisition: &a, seen: make(map[ssa.Value]bool)}
	a.unused = len(*a.value.Referrers()) == 0
	uses.visit(a.value, true)
	if uses.escapes {
		return
	}
	ret, pos := a.leakingReturn(fn)
	if ret == nil {
		return
	}
	evidence := []report.Evidence{{Pos: call.Pos(), Label: "the function gets the " + r.name + " here", Kind: report.StepConflict}}
	where := ""
	if pos.IsValid() {
		where = " at " + c.at(pos)
		evidence = append(evidence, report.Evidence{Pos: pos, Label: "the function can return here without a call of " + strings.Join(r.releases, " or "), Kind: report.StepConflict})
	}
	c.emit(fn, report.RuleResourceLeak, call.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		r.name+" is not closed on each path",
		fmt.Sprintf("the %s from %s is not closed if the function returns%s; %s", r.name, call.Call.StaticCallee().Name(), where, r.fix),
		evidence)
}

// resourceUses finds the releases of a resource in the function that gets it.
type resourceUses struct {
	*resource
	fn          *ssa.Function
	acquisition *acquisition
	seen        map[ssa.Value]bool
	escapes     bool // other code can release the resource
}

// readers are the packages whose functions use a file and do not keep it or
// close it. A value that they return, such as a bufio.Reader, uses the file.
var readers = []string{"io", "bufio", "fmt", "encoding/json", "encoding/xml", "encoding/csv", "encoding/gob", "encoding/binary", "encoding/pem", "compress/gzip", "archive/tar", "archive/zip", "text/template", "html/template"}

// visit examines the uses of v. own is true for the resource itself, and false
// for a value that only uses the resource.
func (u *resourceUses) visit(v ssa.Value, own bool) {
	if u.seen[v] || v.Referrers() == nil {
		return
	}
	u.seen[v] = true
	for _, ref := range *v.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef, *ssa.BinOp:
		case *ssa.MakeInterface:
			u.visit(x, own)
		case *ssa.ChangeInterface:
			if own {
				u.acquisition.nothing = append(u.acquisition.nothing, nilCheckEdges(x, true)...)
			}
			u.visit(x, own)
		case *ssa.Extract:
			u.visit(x, false)
		case *ssa.FieldAddr:
			if x.X == v {
				u.visitField(x, own)
			} else {
				u.escapes = true
			}
		case *ssa.Call:
			u.call(x, v, own)
		case *ssa.Defer:
			if own && u.isRelease(&x.Call, v) {
				u.acquisition.releases = append(u.acquisition.releases, x)
			} else if own {
				u.escapes = true
			}
		case *ssa.Store:
			cell, ok := x.Addr.(*ssa.Alloc)
			if !ok || x.Val != v || soleAllocStore(u.fn, cell) != x {
				u.escapes = true
				return
			}
			u.cell(cell, own)
		default:
			u.escapes = true
		}
	}
}

func (u *resourceUses) isRelease(call *ssa.CallCommon, v ssa.Value) bool {
	if call.IsInvoke() {
		return call.Value == v && slices.Contains(u.releases, call.Method.Name())
	}
	callee := call.StaticCallee()
	return callee != nil && callee.Signature.Recv() != nil && call.Args[0] == v && slices.Contains(u.releases, callee.Name())
}

func (u *resourceUses) visitField(fa *ssa.FieldAddr, own bool) {
	if u.seen[fa] || fa.Referrers() == nil {
		return
	}
	u.seen[fa] = true
	fv, ok := engine.FieldVar(fa)
	embedded := ok && fv.Embedded()
	for _, ref := range *fa.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.FieldAddr:
			if x.X == fa {
				u.visitField(x, own && embedded)
			} else {
				u.escapes = true
			}
		case *ssa.UnOp:
			if x.Op == token.MUL && x.X == fa {
				u.visit(x, false)
			} else {
				u.escapes = true
			}
		case *ssa.Call:
			if embedded {
				u.call(x, fa, own)
			} else {
				u.escapes = true
			}
		case *ssa.Defer:
			if embedded && own && u.isRelease(&x.Call, fa) {
				u.acquisition.releases = append(u.acquisition.releases, x)
			} else {
				u.escapes = true
			}
		default:
			u.escapes = true
		}
	}
}

func (u *resourceUses) call(x *ssa.Call, v ssa.Value, own bool) {
	if !own {
		if b, ok := x.Call.Value.(*ssa.Builtin); ok && (b.Name() == "len" || b.Name() == "cap") {
			return
		}
	}
	callee := x.Call.StaticCallee()
	switch {
	case own && u.isRelease(&x.Call, v):
		u.acquisition.releases = append(u.acquisition.releases, x)
	case x.Call.IsInvoke():
		if x.Call.Value != v || !isNonEscapingIfaceMethod(x.Call.Method.Name()) {
			u.escapes = true
		}
	case callee == nil || callee.Pkg == nil:
		u.escapes = true
	case callee.Signature.Recv() != nil && x.Call.Args[0] == v:
		switch name := callee.Name(); {
		case own && name == u.done:
			for _, ref := range *x.Referrers() {
				if branch, ok := ref.(*ssa.If); ok {
					u.acquisition.nothing = append(u.acquisition.nothing, edge{branch.Block(), branch.Block().Succs[1]})
				} else {
					u.escapes = true
				}
			}
		case own && name == u.failed:
			u.acquisition.nothing = append(u.acquisition.nothing, nilCheckEdges(x, false)...)
		case own && name == "FS":
			u.visit(x, false)
		case own && u.resource == zipReader && name == "Open":
			// The opened fs.File reads from the zip reader; the error result does not.
			if x.Referrers() != nil {
				for _, ref := range *x.Referrers() {
					if ext, ok := ref.(*ssa.Extract); ok && ext.Index == 1 {
						continue
					} else if ok {
						u.visit(ext, false)
					} else if _, ok := ref.(*ssa.DebugRef); !ok {
						u.escapes = true
					}
				}
			}
		case own && (name == "Fd" || name == "File" || name == "SyscallConn" || name == "NextResultSet" || name == "Stmt" || name == "NetConn"):
			// Conservatively treat raw FD/connection handoff (including File(),
			// e.g. UnixListener socket lifecycle) as escaping.
			u.escapes = true
		}
	case slices.Contains(readers, callee.Pkg.Pkg.Path()):
		// A Reset method stores the resource into an existing wrapper owned by
		// the caller. Wrapper constructors (New*, LimitReader, TeeReader,
		// NopCloser) keep the resource in their return value.
		switch name := callee.Name(); {
		case callee.Signature.Recv() != nil && name == "Reset":
			u.escapes = true
		case strings.HasPrefix(name, "New") || name == "LimitReader" || name == "TeeReader" || name == "NopCloser":
			u.visit(x, false)
		}
	default:
		u.escapes = true
	}
}

// cell examines the uses of the variable that holds the resource.
func (u *resourceUses) cell(cell *ssa.Alloc, own bool) {
	for _, ref := range *cell.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef, *ssa.Store:
		case *ssa.UnOp:
			u.visit(x, own)
		case *ssa.MakeClosure:
			lit := x.Fn.(*ssa.Function)
			d := soleDeferOfClosure(x)
			if d == nil || !u.releasedIn(lit, lit.FreeVars[slices.Index(x.Bindings, ssa.Value(cell))]) {
				u.escapes = true
				return
			}
			u.acquisition.releases = append(u.acquisition.releases, d)
		default:
			u.escapes = true
		}
	}
}

// releasedIn reports whether the function literal lit, which captures the
// resource as cell, contains a release (directly or via a promoted method on
// an embedded struct field).
func (u *resourceUses) releasedIn(lit *ssa.Function, cell ssa.Value) bool {
	for _, ref := range *cell.Referrers() {
		load, ok := ref.(*ssa.UnOp)
		if !ok || load.Op != token.MUL {
			continue
		}
		for _, use := range *load.Referrers() {
			switch x := use.(type) {
			case ssa.CallInstruction:
				if u.isRelease(x.Common(), load) {
					return true
				}
			case *ssa.FieldAddr:
				if x.X != load || x.Referrers() == nil {
					continue
				}
				if fv, ok := engine.FieldVar(x); ok && fv.Embedded() {
					for _, fuse := range *x.Referrers() {
						if call, ok := fuse.(ssa.CallInstruction); ok && u.isRelease(call.Common(), x) {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

func isNonEscapingIfaceMethod(name string) bool {
	switch name {
	case "Read", "Write", "ReadFrom", "WriteTo",
		"LocalAddr", "RemoteAddr",
		"SetDeadline", "SetReadDeadline", "SetWriteDeadline",
		"Addr", "Accept":
		return true
	}
	return false
}
