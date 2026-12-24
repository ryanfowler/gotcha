package leaks

import (
	"fmt"
	"go/token"
	"go/types"
	"net/http"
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
	// failed holds the methods that also release it when they return an error.
	failed []string
	fix    string
}

var (
	file        = &resource{"file", []string{"Close"}, "", nil, "call defer Close after the error check"}
	rootDir     = &resource{"root directory", []string{"Close"}, "", nil, "call defer Close after the error check"}
	zipReader   = &resource{"zip reader", []string{"Close"}, "", nil, "call defer Close after the error check"}
	dbConn      = &resource{"database connection", []string{"Close"}, "", nil, "call defer conn.Close() after the error check"}
	netConn     = &resource{"network connection", []string{"Close"}, "", nil, "call defer conn.Close() after the error check"}
	packetConn  = &resource{"packet connection", []string{"Close"}, "", nil, "call defer conn.Close() after the error check"}
	netListener = &resource{"network listener", []string{"Close"}, "", nil, "call defer ln.Close() after the error check"}
	rows        = &resource{"result set", []string{"Close"}, "Next", []string{"Err"}, "call defer rows.Close() after the error check"}
	statement   = &resource{"prepared statement", []string{"Close"}, "", nil, "call defer Close after the error check"}
	transaction = &resource{"transaction", []string{"Commit", "Rollback"}, "", nil, "call defer tx.Rollback() after the error check; it does nothing after a Commit"}
)

// The resources of packages outside the standard library.
var (
	upload        = &resource{"uploaded file", []string{"Close"}, "", nil, "call defer Close after the error check"}
	grpcConn      = &resource{"gRPC connection", []string{"Close"}, "", nil, "call defer conn.Close() after the error check"}
	websocketConn = &resource{"WebSocket connection", []string{"Close", "CloseNow"}, "", nil, "call defer conn.Close() after the error check"}
	sshConn       = &resource{"SSH connection", []string{"Close"}, "", nil, "call defer client.Close() after the error check"}
	brokerConn    = &resource{"connection to the message broker", []string{"Close", "CloseDeadline", "Drain"}, "", nil, "call defer conn.Close() after the error check"}
	brokerChannel = &resource{"channel of the message broker", []string{"Close"}, "", nil, "call defer ch.Close() after the error check"}
	etcdClient    = &resource{"etcd client", []string{"Close"}, "", nil, "call defer client.Close() after the error check"}
	watcher       = &resource{"file watcher", []string{"Close"}, "", nil, "call defer watcher.Close() after the error check"}
	pgxRows       = &resource{"result set", []string{"Close"}, "Next", []string{"Err", "Scan", "Values"}, "call defer rows.Close() after the error check"}
	pooledConn    = &resource{"pooled database connection", []string{"Release", "Hijack"}, "", nil, "call defer conn.Release() after the error check"}
	cursor        = &resource{"cursor", []string{"Close", "All"}, "Next", nil, "call defer cursor.Close(ctx) after the error check"}
	objectReader  = &resource{"object reader", []string{"Close"}, "", nil, "call defer Close after the error check"}
	// The object of MinIO has a goroutine that waits for Close. The goroutine also stops if
	// the server gives an error, for example for a call of Stat.
	minioObject = &resource{"MinIO object", []string{"Close"}, "", []string{"Stat"}, "call defer Close after the error check"}
	openReader  = &resource{"reader", []string{"Close"}, "", nil, "call defer Close after the error check"}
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
	"os.OpenInRoot":       file,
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

	"io/ioutil.TempFile":                                 file,
	"debug/elf.Open":                                     file,
	"debug/macho.Open":                                   file,
	"debug/pe.Open":                                      file,
	"(*net/http.Request).FormFile":                       upload,
	"(*mime/multipart.FileHeader).Open":                  upload,
	"net/smtp.Dial":                                      {"SMTP connection", []string{"Close", "Quit"}, "", nil, "call defer client.Close() after the error check"},
	"google.golang.org/grpc.Dial":                        grpcConn,
	"google.golang.org/grpc.DialContext":                 grpcConn,
	"google.golang.org/grpc.NewClient":                   grpcConn,
	"golang.org/x/crypto/ssh.Dial":                       sshConn,
	"github.com/fsnotify/fsnotify.NewWatcher":            watcher,
	"(*github.com/gorilla/websocket.Dialer).Dial":        websocketConn,
	"(*github.com/gorilla/websocket.Dialer).DialContext": websocketConn,
	"(*github.com/gorilla/websocket.Upgrader).Upgrade":   websocketConn,
	"github.com/coder/websocket.Dial":                    websocketConn,
	"github.com/coder/websocket.Accept":                  websocketConn,
	"nhooyr.io/websocket.Dial":                           websocketConn,
	"nhooyr.io/websocket.Accept":                         websocketConn,

	"github.com/nats-io/nats.go.Connect":                   brokerConn,
	"github.com/rabbitmq/amqp091-go.Dial":                  brokerConn,
	"github.com/streadway/amqp.Dial":                       brokerConn,
	"(*github.com/rabbitmq/amqp091-go.Connection).Channel": brokerChannel,
	"(*github.com/streadway/amqp.Connection).Channel":      brokerChannel,
	"go.etcd.io/etcd/client/v3.New":                        etcdClient,
	"go.etcd.io/etcd/clientv3.New":                         etcdClient,

	"(*github.com/jmoiron/sqlx.DB).Queryx":            rows,
	"(*github.com/jmoiron/sqlx.DB).QueryxContext":     rows,
	"(*github.com/jmoiron/sqlx.DB).NamedQuery":        rows,
	"(*github.com/jmoiron/sqlx.DB).NamedQueryContext": rows,
	"(*github.com/jmoiron/sqlx.DB).Preparex":          statement,
	"(*github.com/jmoiron/sqlx.DB).PreparexContext":   statement,
	"(*github.com/jmoiron/sqlx.DB).PrepareNamed":      statement,
	"(*github.com/jmoiron/sqlx.DB).Beginx":            transaction,
	"(*github.com/jmoiron/sqlx.DB).BeginTxx":          transaction,
	"(*gorm.io/gorm.DB).Rows":                         rows,
	"(*github.com/jinzhu/gorm.DB).Rows":               rows,

	"(*github.com/jackc/pgx/v4/pgxpool.Pool).Acquire": pooledConn,
	"(*github.com/jackc/pgx/v4/pgxpool.Pool).Query":   pgxRows,
	"(*github.com/jackc/pgx/v4/pgxpool.Pool).Begin":   transaction,
	"(*github.com/jackc/pgx/v4/pgxpool.Pool).BeginTx": transaction,
	"(*github.com/jackc/pgx/v5/pgxpool.Pool).Acquire": pooledConn,
	"(*github.com/jackc/pgx/v5/pgxpool.Pool).Query":   pgxRows,
	"(*github.com/jackc/pgx/v5/pgxpool.Pool).Begin":   transaction,
	"(*github.com/jackc/pgx/v5/pgxpool.Pool).BeginTx": transaction,

	"(*go.mongodb.org/mongo-driver/mongo.Collection).Find":         cursor,
	"(*go.mongodb.org/mongo-driver/mongo.Collection).Aggregate":    cursor,
	"(*go.mongodb.org/mongo-driver/v2/mongo.Collection).Find":      cursor,
	"(*go.mongodb.org/mongo-driver/v2/mongo.Collection).Aggregate": cursor,

	"(*github.com/minio/minio-go/v6.Client).GetObject":            minioObject,
	"(*github.com/minio/minio-go/v6.Client).GetObjectWithContext": minioObject,
	"(*github.com/minio/minio-go/v7.Client).GetObject":            minioObject,

	"(*cloud.google.com/go/storage.ObjectHandle).NewReader":      objectReader,
	"(*cloud.google.com/go/storage.ObjectHandle).NewRangeReader": objectReader,
}

// resourceFrom returns the resource that a call gives to its caller, or nil. A function
// outside the standard library with the results (io.ReadCloser, error) opens something,
// such as a log or an object of a store, and its type tells the caller to close it. The
// same is true for an interface method. But a function that gets a reader only decorates it,
// as a decompressor does. A function of this package can give such a type to data in
// memory, and a file in a zip archive has only data of the archive. Other packages have a
// copy of archive/zip.
func (c *checker) resourceFrom(call *ssa.CallCommon) *resource {
	callee := calleeOf(call)
	if callee == nil {
		return nil
	}
	if fn := call.StaticCallee(); fn != nil {
		if r := acquirers[fn.RelString(nil)]; r != nil {
			return r
		}
		if h := c.helperOf(fn); h != nil {
			return h.resource
		}
	}
	if callee.Pkg() == nil || slices.ContainsFunc(call.Args, func(arg ssa.Value) bool { return isReader(arg.Type()) }) {
		return nil
	}
	if callee.Pkg().Name() == "zip" {
		return nil
	}
	domain, _, _ := strings.Cut(callee.Pkg().Path(), "/")
	results := call.Signature().Results()
	if !strings.Contains(domain, ".") || callee.Pkg() == c.pass.Pkg && !call.IsInvoke() ||
		results.Len() != 2 || types.TypeString(results.At(0).Type(), nil) != "io.ReadCloser" ||
		!types.Identical(results.At(1).Type(), types.Universe.Lookup("error").Type()) {
		return nil
	}
	return openReader
}

// isReader reports whether t has the method Read of an io.Reader.
func isReader(t types.Type) bool {
	m, _, _ := types.LookupFieldOrMethod(t, false, nil, "Read")
	fn, ok := m.(*types.Func)
	return ok && fn.Signature().Params().Len() == 1 && fn.Signature().Results().Len() == 2
}

// calleeOf returns the function or the interface method that the code calls by name,
// or nil. A call of a method value, such as rows.Close in a variable, gives nil: it has no
// argument for the receiver.
func calleeOf(call *ssa.CallCommon) *types.Func {
	if call.IsInvoke() {
		return call.Method
	}
	if fn := call.StaticCallee(); fn != nil && !strings.HasPrefix(fn.Synthetic, "bound method") {
		obj, _ := fn.Object().(*types.Func)
		return obj
	}
	return nil
}

// checkResources reports a file or a database resource that a function gets and
// does not release on a path to a return. It reports nothing if other code can
// get the resource.
func (c *checker) checkResources() {
	for _, fn := range c.prog.Funcs {
		// The files of a command close when the command stops.
		if fn.Name() == "main" && fn.Parent() == nil && fn.Signature.Recv() == nil {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok || unreachableBlock(b) {
					continue
				}
				if r := c.resourceFrom(&call.Call); r != nil {
					c.checkResource(fn, call, r)
				}
			}
		}
	}
}

func (c *checker) checkResource(fn *ssa.Function, call *ssa.Call, r *resource) {
	source := calleeOf(&call.Call).Name()
	a := acquired(call)
	if a.value == nil {
		c.traceAt(call.Pos(), "resource-leak: %s from %s silent (disproven: return value ignored)", r.name, source)
		return
	}
	a.unused = len(*a.value.Referrers()) == 0
	if a.unused && r == openReader {
		c.traceAt(call.Pos(), "resource-leak: %s from %s silent (the code does not use the reader, so it can know that there is nothing to read)", r.name, source)
		return
	}
	c.inspectResource(fn, &a, r)
	a.nothing = append(a.nothing, c.notFoundEdges(call)...)
	a.endless = c.endlessEdges(fn)
	if r == websocketConn {
		a.status = http.StatusSwitchingProtocols
	}
	out := a.analyzeLeak(fn)
	if out.witness == nil {
		if c.cfg.Trace != nil {
			detail := out.suppress
			if out.pos.IsValid() {
				detail += " at " + c.at(out.pos)
			}
			c.traceAt(call.Pos(), "resource-leak: %s from %s silent (%s)", r.name, source, detail)
		}
		return
	}
	pos := out.witness.pos
	evidence := []report.Evidence{{Pos: call.Pos(), Label: "the function gets the " + r.name + " here", Kind: report.StepConflict}}
	if at := c.helperPos(call); at.IsValid() {
		evidence = append([]report.Evidence{{Pos: at, Label: source + " opens the " + r.name + " here"}}, evidence...)
	}
	where := ""
	if pos.IsValid() {
		where = " at " + c.at(pos)
		evidence = append(evidence, report.Evidence{Pos: pos, Label: "the function can return here without a call of " + strings.Join(r.releases, " or "), Kind: report.StepConflict})
	}
	fix := r.fix
	if a.hasTransfers() || a.hasUnknowns() {
		fix = "call " + strings.Join(r.releases, " or ") + " before returning on this path"
	}
	c.traceAt(call.Pos(), "resource-leak: %s from %s reported (leaks%s)", r.name, source, where)
	c.emit(fn, report.RuleResourceLeak, call.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		r.name+" is not closed on each path",
		fmt.Sprintf("the %s from %s is not closed if the function returns%s; %s", r.name, source, where, fix),
		evidence)
}

// inspectResource adds to a what fn does with the resource r that a gives.
func (c *checker) inspectResource(fn *ssa.Function, a *acquisition, r *resource) {
	uses := resourceUses{
		resource:    r,
		fn:          fn,
		acquisition: a,
		seen:        make(map[ssa.Value]bool),
		phiScopes:   make(map[*ssa.Phi]*phiScope),
		visitedFn:   map[*ssa.Function]bool{fn: true},
	}
	uses.visit(a.value, true)
	if r == statement || r == brokerChannel {
		a.addCloses(a.call.Call.Args[0])
	}
}

// addCloses adds each close of db, the database that made the statement a, or the
// connection that made the channel a. Such a close also closes what db made.
func (a *acquisition) addCloses(db ssa.Value) {
	for _, call := range closesOf(db) {
		a.addRelease(call, nil)
	}
	load, ok := db.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return
	}
	// A closure captures the variable that holds db.
	cell, ok := load.X.(*ssa.Alloc)
	if !ok || soleAllocStore(load.Parent(), cell) == nil {
		return
	}
	for _, ref := range *cell.Referrers() {
		switch x := ref.(type) {
		case *ssa.UnOp:
			if x == load {
				continue
			}
			for _, call := range closesOf(x) {
				a.addRelease(call, nil)
			}
		case *ssa.MakeClosure:
			if calls, ok := boundReleaseCalls(x); ok && closesCaptured(x, cell) {
				for _, call := range calls {
					a.addRelease(call, nil)
				}
			}
		}
	}
}

// closesOf returns the calls that can close v.
func closesOf(v ssa.Value) []ssa.Instruction {
	var calls []ssa.Instruction
	if v.Referrers() != nil {
		for _, ref := range *v.Referrers() {
			if call, ok := ref.(ssa.CallInstruction); ok && closesArg(call.Common(), v) {
				calls = append(calls, ref)
			}
		}
	}
	return calls
}

// closesCaptured reports whether the closure can close the value in the variable cell.
func closesCaptured(closure *ssa.MakeClosure, cell *ssa.Alloc) bool {
	captured := closure.Fn.(*ssa.Function).FreeVars[slices.Index(closure.Bindings, ssa.Value(cell))]
	return slices.ContainsFunc(*captured.Referrers(), func(ref ssa.Instruction) bool {
		load, ok := ref.(*ssa.UnOp)
		return ok && len(closesOf(load)) > 0
	})
}

// closesArg reports whether call can close v: it is v.Close, or a function that
// calls v.Close. A helper that closes v only for an error counts too, because the
// callers use it on the paths of an error. If the body of the function is not known,
// as for a function of a different package, its name must tell.
func closesArg(call *ssa.CallCommon, v ssa.Value) bool {
	callee := call.StaticCallee()
	if callee == nil {
		return false
	}
	i := slices.Index(call.Args, v)
	if i < 0 {
		return false
	}
	if callee.Signature.Recv() != nil && i == 0 {
		return callee.Name() == "Close"
	}
	if len(callee.Blocks) == 0 {
		return strings.HasPrefix(strings.ToLower(callee.Name()), "close")
	}
	param := callee.Params[i]
	return slices.ContainsFunc(*param.Referrers(), func(ref ssa.Instruction) bool {
		inner, ok := ref.(ssa.CallInstruction)
		if !ok || inner.Common().StaticCallee() == nil || inner.Common().StaticCallee().Signature.Recv() == nil {
			return false
		}
		return inner.Common().Args[0] == param && inner.Common().StaticCallee().Name() == "Close"
	})
}

// resourceUses finds the releases, transfers, and unknown uses of a resource
// in the function that gets it.
type resourceUses struct {
	*resource
	fn              *ssa.Function
	acquisition     *acquisition
	seen            map[ssa.Value]bool
	phiScopes       map[*ssa.Phi]*phiScope
	activePhi       *phiScope
	implicitRelease bool
	depth           int
	visitedFn       map[*ssa.Function]bool
	// inMethod is true in a method of the resource and in the functions that it calls. A
	// method can use the fields of its receiver, and this does not keep the receiver.
	inMethod bool
}

// The number of nested calls that classifyHelperCall follows. The methods of a resource
// often call other small methods, such as one that gets the connection.
const (
	maxHelperDepth = 2
	maxMethodDepth = 4
)

type helperEffect int

const (
	helperUnknown helperEffect = iota
	helperBorrow
	helperRelease
)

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
			// Code that gets a pipe as an io.Writer does not close it.
			if u.resource != pipeWriter || canClose(x.Type()) {
				u.visit(x, own)
			}
		case *ssa.ChangeInterface:
			if own && u.activePhi == nil {
				u.acquisition.nothing = append(u.acquisition.nothing, nilCheckEdges(x, true)...)
			}
			u.visit(x, own)
		case *ssa.TypeAssert:
			// go/ssa emits a discarded typeassert v.(I) as a nil check before
			// creating a bound interface method closure (e.g. c.Close).
			if !x.CommaOk && x.X == v && types.IsInterface(x.AssertedType) && types.AssignableTo(v.Type(), x.AssertedType) && (x.Referrers() == nil || len(*x.Referrers()) == 0) {
				continue
			}
			u.acquisition.addUnknown(x, u.activePhi)
		case *ssa.Extract:
			// An error does not use the resource.
			if !types.Identical(x.Type(), types.Universe.Lookup("error").Type()) {
				u.visit(x, false)
			}
		case *ssa.FieldAddr:
			if x.X == v {
				u.visitField(x, own)
			} else {
				u.acquisition.addUnknown(x, u.activePhi)
			}
		case *ssa.Return:
			if slices.Contains(x.Results, v) {
				u.acquisition.addTransfer(x, u.activePhi)
			} else {
				u.acquisition.addUnknown(x, u.activePhi)
			}
		case *ssa.Phi:
			scope, existed := u.phiScopes[x]
			if !existed {
				scope = &phiScope{phi: x}
				if own {
					scope.nilEdges = nilCheckEdges(x, true)
				}
				u.phiScopes[x] = scope
			}
			scope.add(v, u.activePhi)
			if existed {
				continue
			}
			before := u.activePhi
			u.activePhi = scope
			u.visit(x, own)
			u.activePhi = before
		case *ssa.Call:
			u.call(x, v, own)
		case *ssa.Defer:
			if own && u.isRelease(&x.Call, v) {
				u.acquisition.addRelease(x, u.activePhi)
			} else if own {
				u.acquisition.addUnknown(x, u.activePhi)
			}
		case *ssa.Store:
			cell, ok := x.Addr.(*ssa.Alloc)
			if !ok || x.Val != v || soleAllocStore(u.fn, cell) != x {
				u.acquisition.addUnknown(x, u.activePhi)
				continue
			}
			u.cell(cell, x, own)
		case *ssa.MakeClosure:
			// Recognize bound release method values such as:
			//   closer := f.Close
			//   defer closer()
			if u.isBoundReleaseMethod(x, v) {
				if calls, ok := boundReleaseCalls(x); ok {
					if own {
						for _, ci := range calls {
							u.acquisition.addRelease(ci, u.activePhi)
						}
					}
					continue
				}
			}
			u.acquisition.addUnknown(x, u.activePhi)
		default:
			u.acquisition.addUnknown(ref, u.activePhi)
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

// isBoundReleaseMethod reports whether mc is a bound method value for one of
// u.releases on receiver v (e.g. `f.Close` bound to a func value).
func (u *resourceUses) isBoundReleaseMethod(mc *ssa.MakeClosure, v ssa.Value) bool {
	return isBoundMethod(mc, v, u.releases)
}

func isBoundMethod(mc *ssa.MakeClosure, v ssa.Value, names []string) bool {
	if len(mc.Bindings) != 1 || mc.Bindings[0] != v {
		return false
	}
	fn, ok := mc.Fn.(*ssa.Function)
	if !ok || !strings.HasPrefix(fn.Synthetic, "bound method wrapper") {
		return false
	}
	name := strings.TrimSuffix(fn.Name(), "$bound")
	return slices.Contains(names, name)
}

// boundReleaseCalls returns all direct *ssa.Call and *ssa.Defer instructions
// that invoke mc, returning false if mc has any non-debug referrer that is not
// a direct call/defer of mc. An unused bound method value (zero non-debug
// referrers, e.g. `_ = f.Close`) returns (nil, true) so it does not suppress a
// leak as an unknown escape.
func boundReleaseCalls(mc *ssa.MakeClosure) ([]ssa.Instruction, bool) {
	refs := mc.Referrers()
	if refs == nil {
		return nil, true
	}
	var calls []ssa.Instruction
	for _, r := range *refs {
		switch x := r.(type) {
		case *ssa.DebugRef:
		case *ssa.Call:
			if x.Call.Value != mc {
				return nil, false
			}
			calls = append(calls, x)
		case *ssa.Defer:
			if x.Call.Value != mc {
				return nil, false
			}
			calls = append(calls, x)
		default:
			return nil, false
		}
	}
	return calls, true
}

func (u *resourceUses) visitField(fa *ssa.FieldAddr, own bool) {
	if u.seen[fa] || fa.Referrers() == nil {
		return
	}
	u.seen[fa] = true
	fv, ok := engine.FieldVar(fa)
	embedded := ok && fv.Embedded()
	if u.inMethod && !embedded {
		return
	}
	for _, ref := range *fa.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.FieldAddr:
			if x.X == fa {
				u.visitField(x, own && embedded)
			} else {
				u.acquisition.addUnknown(x, u.activePhi)
			}
		case *ssa.UnOp:
			if x.Op == token.MUL && x.X == fa {
				// The Close method of an ssh.Client is that of its embedded Conn.
				u.visit(x, own && embedded)
			} else {
				u.acquisition.addUnknown(x, u.activePhi)
			}
		case *ssa.Call:
			if embedded {
				u.call(x, fa, own)
			} else {
				u.acquisition.addUnknown(x, u.activePhi)
			}
		case *ssa.Defer:
			if embedded && own && u.isRelease(&x.Call, fa) {
				u.acquisition.addRelease(x, u.activePhi)
			} else {
				u.acquisition.addUnknown(x, u.activePhi)
			}
		default:
			u.acquisition.addUnknown(ref, u.activePhi)
		}
	}
}

// packagePath returns the path of the package of fn, or "" for a wrapper that go/ssa makes.
// The field Pkg is nil for a function of a package that the code does not import itself.
func packagePath(fn *ssa.Function) string {
	switch {
	case fn == nil:
	case fn.Pkg != nil:
		return fn.Pkg.Pkg.Path()
	case fn.Object() != nil && fn.Object().Pkg() != nil && !strings.Contains(fn.Synthetic, "wrapper") && !strings.HasPrefix(fn.Synthetic, "thunk"):
		return fn.Object().Pkg().Path()
	}
	return ""
}

func (u *resourceUses) call(x *ssa.Call, v ssa.Value, own bool) {
	if !own {
		if b, ok := x.Call.Value.(*ssa.Builtin); ok && (b.Name() == "len" || b.Name() == "cap") {
			return
		}
	}
	callee := x.Call.StaticCallee()
	pkg := packagePath(callee)
	switch {
	case own && u.isRelease(&x.Call, v):
		u.acquisition.addRelease(x, u.activePhi)
	case x.Call.IsInvoke():
		name := x.Call.Method.Name()
		switch {
		case x.Call.Value != v:
			u.acquisition.addUnknown(x, u.activePhi)
		case own && u.endedBy(x, name):
		case own && v == u.acquisition.value && name != "Conn":
			// The resource itself is an interface, such as a net.Conn.
		case !own && u.resource == grpcConn:
			// v is a client that uses the connection. A stream that it opens also does.
			if results := x.Call.Signature().Results(); results.Len() > 1 && types.IsInterface(results.At(0).Type()) {
				u.visit(x, false)
			}
		case !isNonEscapingIfaceMethod(name):
			u.acquisition.addUnknown(x, u.activePhi)
		}
	case callee == nil || pkg == "":
		u.acquisition.addUnknown(x, u.activePhi)
	case callee.Signature.Recv() != nil && x.Call.Args[0] == v:
		switch name := callee.Name(); {
		case own && u.endedBy(x, name):
		case own && name == "FS":
			u.visit(x, false)
		case own && u.resource == zipReader && name == "Open":
			u.visit(x, false) // the opened fs.File reads from the zip reader
		case own && (name == "Fd" || name == "File" || name == "SyscallConn" || name == "NextResultSet" || name == "Stmt" || name == "NetConn" || name == "UnderlyingConn"):
			// Conservatively treat raw FD/connection handoff (including File(),
			// e.g. UnixListener socket lifecycle) as escaping.
			u.acquisition.addUnknown(x, u.activePhi)
		case own && callee.Pkg == u.fn.Pkg && len(callee.Blocks) > 0 && !u.visitedFn[callee]:
			// A method of this package can keep its receiver, for example in a value
			// that it returns, or release it. A method with an unknown body only uses it.
			if u.depth < maxMethodDepth {
				u.helperCall(callee, x, v)
			} else {
				u.acquisition.addUnknown(x, u.activePhi)
			}
		}
	case u.resource == grpcConn && strings.HasPrefix(callee.Name(), "New") && strings.HasSuffix(callee.Name(), "Client"):
		u.visit(x, false) // the generated client of a service
	case slices.Contains(readers, pkg):
		// A Reset method stores the resource into an existing wrapper owned by
		// the caller. Wrapper constructors (New*, LimitReader, TeeReader,
		// NopCloser) keep the resource in their return value.
		switch name := callee.Name(); {
		case callee.Signature.Recv() != nil && name == "Reset":
			u.acquisition.addUnknown(x, u.activePhi)
		case strings.HasPrefix(name, "New") || name == "LimitReader" || name == "TeeReader" || name == "NopCloser":
			u.visit(x, false)
		}
	case own && u.canInspect(callee):
		u.helperCall(callee, x, v)
	default:
		u.acquisition.addUnknown(x, u.activePhi)
	}
}

// canInspect reports whether classifyHelperCall can examine the body of callee.
func (u *resourceUses) canInspect(callee *ssa.Function) bool {
	limit := maxHelperDepth
	if u.inMethod {
		limit = maxMethodDepth
	}
	return callee != nil && callee.Pkg == u.fn.Pkg && len(callee.Blocks) > 0 && u.depth < limit && !u.visitedFn[callee]
}

// helperCall records what x, a call of the function callee of this package, does with v.
func (u *resourceUses) helperCall(callee *ssa.Function, x *ssa.Call, v ssa.Value) {
	switch u.classifyHelperCall(callee, x, v) {
	case helperBorrow:
		// The helper borrows v without releasing or retaining it.
	case helperRelease:
		u.acquisition.addRelease(x, u.activePhi)
	default:
		u.acquisition.addUnknown(x, u.activePhi)
	}
}

// endedBy reports whether the result of x, a call of the method name of the resource,
// tells if the resource is still open. It records the paths on which it is not.
func (u *resourceUses) endedBy(x *ssa.Call, name string) bool {
	switch {
	case name == u.done:
		u.implicitRelease = true
		for _, ref := range *x.Referrers() {
			if branch, ok := ref.(*ssa.If); ok {
				u.acquisition.nothing = append(u.acquisition.nothing, edge{branch.Block(), branch.Block().Succs[1]})
			} else {
				u.acquisition.addUnknown(ref, u.activePhi)
			}
		}
		return true
	case slices.Contains(u.failed, name):
		u.implicitRelease = true
		if isError(x.Type()) {
			u.acquisition.nothing = append(u.acquisition.nothing, nilCheckEdges(x, false)...)
		} else if err := acquired(x).err; err != nil {
			u.acquisition.nothing = append(u.acquisition.nothing, nilCheckEdges(err, false)...)
		}
		return true
	}
	return false
}

// classifyHelperCall inspects a same-package helper function or method to determine
// whether it borrows, unconditionally releases, or potentially retains v.
func (u *resourceUses) classifyHelperCall(callee *ssa.Function, call *ssa.Call, v ssa.Value) helperEffect {
	effect := helperBorrow
	matched := false
	for i, arg := range call.Call.Args {
		if arg != v || i >= len(callee.Params) {
			continue
		}
		matched = true
		param := callee.Params[i]
		subAcq := acquisition{value: param}
		subVisited := make(map[*ssa.Function]bool, len(u.visitedFn)+1)
		for k, val := range u.visitedFn {
			subVisited[k] = val
		}
		subVisited[callee] = true
		subUses := resourceUses{
			resource:    u.resource,
			fn:          callee,
			acquisition: &subAcq,
			seen:        make(map[ssa.Value]bool),
			phiScopes:   make(map[*ssa.Phi]*phiScope),
			depth:       u.depth + 1,
			visitedFn:   subVisited,
			inMethod:    u.inMethod || i == 0 && callee.Signature.Recv() != nil,
		}
		subUses.visit(param, true)
		releases := len(subAcq.releases) > 0 || subUses.implicitRelease
		// A function that only returns v does not keep it if the caller ignores the result.
		returned := len(subAcq.transfers) > 0 && (releases || len(*call.Referrers()) > 0)
		if len(subAcq.unknowns) > 0 || returned {
			return helperUnknown
		}
		if releases {
			if subAcq.leakingReturnFromEntry(callee) {
				// Released only on some paths: treat conservatively as unknown.
				return helperUnknown
			}
			effect = helperRelease
		}
	}
	if !matched {
		return helperUnknown
	}
	return effect
}

// cell examines the uses of the variable that holds the resource. Only store
// assigns the variable.
func (u *resourceUses) cell(cell *ssa.Alloc, store *ssa.Store, own bool) {
	for _, ref := range *cell.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.Store:
			if x.Val == cell { // the variable has a longer life than the function
				u.acquisition.addUnknown(x, u.activePhi)
			}
		case *ssa.UnOp:
			if own && u.activePhi == nil && u.alwaysStoredBefore(store, x) {
				u.acquisition.nothing = append(u.acquisition.nothing, nilCheckEdges(x, true)...)
			}
			u.visit(x, own)
		case *ssa.MakeClosure:
			lit := x.Fn.(*ssa.Function)
			d := soleDeferOfClosure(x)
			captured := lit.FreeVars[slices.Index(x.Bindings, ssa.Value(cell))]
			if d == nil || !u.releasedIn(lit, captured) {
				if d != nil && own && u.inMethod && u.borrowedIn(lit, captured) {
					continue
				}
				if u.acquisition.call != nil && engine.MayPrecede(x, u.acquisition.call, nil) {
					u.acquisition.addUnknown(store, u.activePhi)
				} else {
					u.acquisition.addUnknown(x, u.activePhi)
				}
				continue
			}
			u.acquisition.addRelease(d, u.activePhi)
		default:
			if u.acquisition.call != nil && engine.MayPrecede(ref, u.acquisition.call, nil) {
				u.acquisition.addUnknown(store, u.activePhi)
			} else {
				u.acquisition.addUnknown(ref, u.activePhi)
			}
		}
	}
}

// alwaysStoredBefore reports whether each path from the successful call to load
// passes store. The variable then holds the resource and is not nil:
//
//	for _, name := range names {
//		if f, err := os.Open(name); err == nil {
//			file = f
//			break
//		}
//	}
//	if file == nil { return } // no file is open here
func (u *resourceUses) alwaysStoredBefore(store *ssa.Store, load *ssa.UnOp) bool {
	a := u.acquisition
	return a.call != nil && !engine.Reaches(a.call, load, func(instr ssa.Instruction) bool { return instr == store }, a.nothingAfter())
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
				if call, ok := x.(*ssa.Call); ok {
					callee := call.Call.StaticCallee()
					if u.canInspect(callee) {
						if u.classifyHelperCall(callee, call, load) == helperRelease && closureAlwaysReaches(lit, call.Block(), load) {
							return true
						}
					}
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
						inner, ok := fuse.(*ssa.UnOp)
						if ok && inner.Op == token.MUL && slices.ContainsFunc(*inner.Referrers(), func(ref ssa.Instruction) bool {
							call, ok := ref.(ssa.CallInstruction)
							return ok && u.isRelease(call.Common(), inner)
						}) {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

// borrowedIn reports whether the function literal lit, which captures the resource as
// cell, only uses it, as in defer func() { c.mu.Unlock() }().
func (u *resourceUses) borrowedIn(lit *ssa.Function, cell ssa.Value) bool {
	acq := acquisition{}
	uses := resourceUses{
		resource:    u.resource,
		fn:          lit,
		acquisition: &acq,
		seen:        make(map[ssa.Value]bool),
		phiScopes:   make(map[*ssa.Phi]*phiScope),
		depth:       u.depth,
		visitedFn:   u.visitedFn,
		inMethod:    u.inMethod,
	}
	for _, ref := range *cell.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.UnOp:
			uses.visit(x, true)
		default:
			return false
		}
	}
	return len(acq.unknowns) == 0 && len(acq.transfers) == 0 && len(acq.releases) == 0 && !uses.implicitRelease
}

// closureAlwaysReaches reports whether every non-nil path through lit from its
// entry block to a return passes through target. Edges where val is proven nil
// are skipped so `defer func() { if f != nil { closeHelper(f) } }()` is accepted.
func closureAlwaysReaches(lit *ssa.Function, target *ssa.BasicBlock, val ssa.Value) bool {
	if len(lit.Blocks) == 0 {
		return false
	}
	nilEdges := nilCheckEdges(val, true)
	seen := make([]bool, len(lit.Blocks))
	queue := []*ssa.BasicBlock{lit.Blocks[0]}
	seen[lit.Blocks[0].Index] = true
	for len(queue) > 0 {
		b := queue[0]
		queue = queue[1:]
		if b == target || unreachableBlock(b) {
			continue
		}
		if len(b.Instrs) > 0 {
			if _, isRet := b.Instrs[len(b.Instrs)-1].(*ssa.Return); isRet {
				return false
			}
		}
		for _, succ := range b.Succs {
			if seen[succ.Index] || slices.Contains(nilEdges, edge{b, succ}) {
				continue
			}
			seen[succ.Index] = true
			queue = append(queue, succ)
		}
	}
	return true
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
