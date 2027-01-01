package inspect

import (
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// Resource is a kind of value that its user must release.
type Resource struct {
	ID       string   // names the kind in a fact; no other kind has the same ID
	Name     string   // the text for the user, such as "file"; two kinds can have the same Name
	Releases []string // the methods that release it
	// done is the method that also releases it when it returns false, or "".
	done string
	// failed holds the methods that also release it when they return an error.
	failed []string
	Fix    string
}

// FixFor returns the correction for a, a leak of r. Code that ignores a result set usually wants no result.
func (r *Resource) FixFor(a *Acquisition) string {
	if a.Unused && (r == Rows || r == PgxRows) {
		return r.Fix + "; use Exec for a statement without a result"
	}
	return r.Fix
}

var (
	file        = &Resource{"file", "file", []string{"Close"}, "", nil, "call defer Close after the error check"}
	rootDir     = &Resource{"rootDir", "root directory", []string{"Close"}, "", nil, "call defer Close after the error check"}
	zipReader   = &Resource{"zipReader", "zip reader", []string{"Close"}, "", nil, "call defer Close after the error check"}
	dbConn      = &Resource{"dbConn", "database connection", []string{"Close"}, "", nil, "call defer conn.Close() after the error check"}
	netConn     = &Resource{"netConn", "network connection", []string{"Close"}, "", nil, "call defer conn.Close() after the error check"}
	packetConn  = &Resource{"packetConn", "packet connection", []string{"Close"}, "", nil, "call defer conn.Close() after the error check"}
	netListener = &Resource{"netListener", "network listener", []string{"Close"}, "", nil, "call defer ln.Close() after the error check"}
	Rows        = &Resource{"rows", "result set", []string{"Close"}, "Next", []string{"Err"}, "call defer rows.Close() after the error check"}
	// A sql.Row keeps its result set and the connection until Scan. Its method Err does not release them.
	row         = &Resource{"row", "row", []string{"Scan"}, "", []string{"Err"}, "call Scan, which also closes the row; use Exec for a statement without a result"}
	statement   = &Resource{"statement", "prepared statement", []string{"Close"}, "", nil, "call defer Close after the error check"}
	Transaction = &Resource{"transaction", "transaction", []string{"Commit", "Rollback"}, "", nil, "call defer tx.Rollback() after the error check; it does nothing after a Commit"}
)

// The resources of packages outside the standard library.
var (
	// The result of Begin of gorm is a *gorm.DB with the error in a field. Each method for a query returns the same
	// transaction.
	gormTransaction = &Resource{"gormTransaction", "gorm transaction", []string{"Commit", "Rollback", "RollbackUnlessCommitted"}, "", nil, "call defer tx.Rollback() after the error check; it does nothing after a Commit"}

	upload        = &Resource{"upload", "uploaded file", []string{"Close"}, "", nil, "call defer Close after the error check"}
	grpcConn      = &Resource{"grpcConn", "gRPC connection", []string{"Close"}, "", nil, "call defer conn.Close() after the error check"}
	WebsocketConn = &Resource{"websocketConn", "WebSocket connection", []string{"Close", "CloseNow"}, "", nil, "call defer conn.Close() after the error check"}
	sshConn       = &Resource{"sshConn", "SSH connection", []string{"Close"}, "", nil, "call defer client.Close() after the error check"}
	brokerConn    = &Resource{"brokerConn", "connection to the message broker", []string{"Close", "CloseDeadline", "Drain"}, "", nil, "call defer conn.Close() after the error check"}
	brokerChannel = &Resource{"brokerChannel", "channel of the message broker", []string{"Close"}, "", nil, "call defer ch.Close() after the error check"}
	etcdClient    = &Resource{"etcdClient", "etcd client", []string{"Close"}, "", nil, "call defer client.Close() after the error check"}
	watcher       = &Resource{"watcher", "file watcher", []string{"Close"}, "", nil, "call defer watcher.Close() after the error check"}
	PgxRows       = &Resource{"pgxRows", "result set", []string{"Close"}, "Next", []string{"Err", "Scan", "Values"}, "call defer rows.Close() after the error check"}
	pooledConn    = &Resource{"pooledConn", "pooled database connection", []string{"Release", "Hijack"}, "", nil, "call defer conn.Release() after the error check"}
	cursor        = &Resource{"cursor", "cursor", []string{"Close", "All"}, "Next", nil, "call defer cursor.Close(ctx) after the error check"}
	ObjectReader  = &Resource{"objectReader", "object reader", []string{"Close"}, "", nil, "call defer Close after the error check"}
	// The object of MinIO has a goroutine that waits for Close. The goroutine also stops if
	// the server gives an error, for example for a call of Stat.
	MinioObject = &Resource{"minioObject", "MinIO object", []string{"Close"}, "", []string{"Stat"}, "call defer Close after the error check"}
	OpenReader  = &Resource{"openReader", "reader", []string{"Close"}, "", nil, "call defer Close after the error check"}
)

// Acquirers maps a function to the resource that it returns. The end of a
// transaction also closes its result sets, rows, and statements, so the methods of
// sql.Tx are not here. A function that does not end the transaction has a finding
// about the transaction itself.
var Acquirers = engine.NewFuncTable(map[string]*Resource{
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

	"(*database/sql.DB).Conn":              dbConn,
	"(*database/sql.DB).Query":             Rows,
	"(*database/sql.DB).QueryContext":      Rows,
	"(*database/sql.Conn).QueryContext":    Rows,
	"(*database/sql.Stmt).Query":           Rows,
	"(*database/sql.Stmt).QueryContext":    Rows,
	"(*database/sql.DB).QueryRow":          row,
	"(*database/sql.DB).QueryRowContext":   row,
	"(*database/sql.Conn).QueryRowContext": row,
	"(*database/sql.Stmt).QueryRow":        row,
	"(*database/sql.Stmt).QueryRowContext": row,
	"(*database/sql.DB).Prepare":           statement,
	"(*database/sql.DB).PrepareContext":    statement,
	"(*database/sql.Conn).PrepareContext":  statement,
	"(*database/sql.DB).Begin":             Transaction,
	"(*database/sql.DB).BeginTx":           Transaction,
	"(*database/sql.Conn).BeginTx":         Transaction,

	"io/ioutil.TempFile":                                 file,
	"debug/elf.Open":                                     file,
	"debug/macho.Open":                                   file,
	"debug/pe.Open":                                      file,
	"(*net/http.Request).FormFile":                       upload,
	"(*mime/multipart.FileHeader).Open":                  upload,
	"net/smtp.Dial":                                      {"smtpConn", "SMTP connection", []string{"Close", "Quit"}, "", nil, "call defer client.Close() after the error check"},
	"google.golang.org/grpc.Dial":                        grpcConn,
	"google.golang.org/grpc.DialContext":                 grpcConn,
	"google.golang.org/grpc.NewClient":                   grpcConn,
	"golang.org/x/crypto/ssh.Dial":                       sshConn,
	"github.com/fsnotify/fsnotify.NewWatcher":            watcher,
	"(*github.com/gorilla/websocket.Dialer).Dial":        WebsocketConn,
	"(*github.com/gorilla/websocket.Dialer).DialContext": WebsocketConn,
	"(*github.com/gorilla/websocket.Upgrader).Upgrade":   WebsocketConn,
	"github.com/coder/websocket.Dial":                    WebsocketConn,
	"github.com/coder/websocket.Accept":                  WebsocketConn,
	"nhooyr.io/websocket.Dial":                           WebsocketConn,
	"nhooyr.io/websocket.Accept":                         WebsocketConn,

	"github.com/nats-io/nats.go.Connect":                   brokerConn,
	"github.com/rabbitmq/amqp091-go.Dial":                  brokerConn,
	"github.com/streadway/amqp.Dial":                       brokerConn,
	"(*github.com/rabbitmq/amqp091-go.Connection).Channel": brokerChannel,
	"(*github.com/streadway/amqp.Connection).Channel":      brokerChannel,
	"go.etcd.io/etcd/client/v3.New":                        etcdClient,
	"go.etcd.io/etcd/clientv3.New":                         etcdClient,

	"(*github.com/jmoiron/sqlx.DB).Queryx":            Rows,
	"(*github.com/jmoiron/sqlx.DB).QueryxContext":     Rows,
	"(*github.com/jmoiron/sqlx.DB).NamedQuery":        Rows,
	"(*github.com/jmoiron/sqlx.DB).NamedQueryContext": Rows,
	"(*github.com/jmoiron/sqlx.DB).Preparex":          statement,
	"(*github.com/jmoiron/sqlx.DB).PreparexContext":   statement,
	"(*github.com/jmoiron/sqlx.DB).PrepareNamed":      statement,
	"(*github.com/jmoiron/sqlx.DB).Beginx":            Transaction,
	"(*github.com/jmoiron/sqlx.DB).BeginTxx":          Transaction,
	"(*gorm.io/gorm.DB).Rows":                         Rows,
	"(*gorm.io/gorm.DB).Begin":                        gormTransaction,
	"(*github.com/jinzhu/gorm.DB).Begin":              gormTransaction,
	"(*github.com/jinzhu/gorm.DB).BeginTx":            gormTransaction,
	"(*github.com/jinzhu/gorm.DB).Rows":               Rows,

	"(*github.com/jackc/pgx/v4/pgxpool.Pool).Acquire": pooledConn,
	"(*github.com/jackc/pgx/v4/pgxpool.Pool).Query":   PgxRows,
	"(*github.com/jackc/pgx/v4/pgxpool.Pool).Begin":   Transaction,
	"(*github.com/jackc/pgx/v4/pgxpool.Pool).BeginTx": Transaction,
	"(*github.com/jackc/pgx/v5/pgxpool.Pool).Acquire": pooledConn,
	"(*github.com/jackc/pgx/v5/pgxpool.Pool).Query":   PgxRows,
	"(*github.com/jackc/pgx/v5/pgxpool.Pool).Begin":   Transaction,
	"(*github.com/jackc/pgx/v5/pgxpool.Pool).BeginTx": Transaction,

	"(*go.mongodb.org/mongo-driver/mongo.Collection).Find":         cursor,
	"(*go.mongodb.org/mongo-driver/mongo.Collection).Aggregate":    cursor,
	"(*go.mongodb.org/mongo-driver/v2/mongo.Collection).Find":      cursor,
	"(*go.mongodb.org/mongo-driver/v2/mongo.Collection).Aggregate": cursor,

	"(*github.com/minio/minio-go/v6.Client).GetObject":            MinioObject,
	"(*github.com/minio/minio-go/v6.Client).GetObjectWithContext": MinioObject,
	"(*github.com/minio/minio-go/v7.Client).GetObject":            MinioObject,

	"(*cloud.google.com/go/storage.ObjectHandle).NewReader":      ObjectReader,
	"(*cloud.google.com/go/storage.ObjectHandle).NewRangeReader": ObjectReader,
	"(github.com/aliyun/aliyun-oss-go-sdk/oss.Bucket).GetObject": ObjectReader,
})

// ResourceFrom returns the resource that a call gives to its caller, or nil. A function
// outside the standard library with the results (io.ReadCloser, error) opens something,
// such as a log or an object of a store, and its type tells the caller to close it. The
// same is true for an interface method. But a function that gets a reader only decorates it,
// as a decompressor does. A function of this package can give such a type to data in
// memory, and a file in a zip archive has only data of the archive. Other packages have a
// copy of archive/zip. No code shows that an OpenReader has something to close: a store in memory can also give one.
func (c *Checker) ResourceFrom(call *ssa.CallCommon) *Resource {
	callee := engine.CalleeOf(call)
	if callee == nil {
		return nil
	}
	if fn := call.StaticCallee(); fn != nil {
		if r, ok := Acquirers.Of(fn); ok {
			if r == gormTransaction && isNested(call) || (r == Rows || r == row) && isTransactionStatement(call.Args[0]) {
				return nil
			}
			return r
		}
		if h := c.HelperOf(fn); h != nil {
			return h.resource
		}
	}
	if callee.Pkg() == nil || slices.ContainsFunc(call.Args, func(arg ssa.Value) bool { return IsReader(arg.Type()) }) {
		return nil
	}
	if callee.Pkg().Name() == "zip" {
		return nil
	}
	domain, _, _ := strings.Cut(callee.Pkg().Path(), "/")
	results := call.Signature().Results()
	if !strings.Contains(domain, ".") || callee.Pkg() == c.Pass.Pkg && !call.IsInvoke() ||
		results.Len() != 2 || !engine.TypeIs(results.At(0).Type(), "io.ReadCloser") ||
		!IsError(results.At(1).Type()) {
		return nil
	}
	return OpenReader
}

// configuresGorm matches the methods of gorm that prepare a query, but do not run one.
var configuresGorm = engine.NewFuncSet(map[string]string{
	"(*gorm.io/gorm.DB) (*github.com/jinzhu/gorm.DB)": "Debug WithContext Session Set Where Model Table Clauses Omit Select Preload",
})

// configuredFrom returns the value from which a chain such as db.Begin().Debug() gets v.
func configuredFrom(v ssa.Value) ssa.Value {
	for range engine.MaxSteps {
		v = engine.Origin(v)
		call, ok := v.(*ssa.Call)
		if !ok || !configuresGorm.HasFunc(engine.CalleeOf(&call.Call)) {
			break
		}
		v = call.Call.Args[0]
	}
	return v
}

// isNested reports whether begin, a call of Begin of gorm, starts a transaction in a different transaction. The end of the
// outer one also ends it.
func isNested(begin *ssa.CallCommon) bool {
	switch outer := configuredFrom(begin.Args[0]).(type) {
	case *ssa.Call:
		return outer.Call.StaticCallee() != nil && outer.Call.StaticCallee().Name() == "Begin"
	case *ssa.Parameter:
		return outer.Name() == "tx"
	case *ssa.FreeVar:
		return outer.Name() == "tx"
	}
	return false
}

// IsReader reports whether t has the method Read of an io.Reader.
func IsReader(t types.Type) bool {
	m, _, _ := types.LookupFieldOrMethod(t, false, nil, "Read")
	fn, ok := m.(*types.Func)
	return ok && fn.Signature().Params().Len() == 1 && fn.Signature().Results().Len() == 2
}

// InspectResource adds to a what fn does with the resource r that a gives.
func (c *Checker) InspectResource(fn *ssa.Function, a *Acquisition, r *Resource) {
	uses := resourceUses{
		Resource:    r,
		fn:          fn,
		acquisition: a,
		seen:        make(map[ssa.Value]bool),
		phiScopes:   make(map[*ssa.Phi]*phiScope),
		visitedFn:   map[*ssa.Function]bool{fn: true},
	}
	if a.Value != nil {
		uses.visit(a.Value, true)
	}
	if r == OpenReader && a.Call.Call.IsInvoke() && (a.Call.Call.Method.Name() == "StdoutPipe" || a.Call.Call.Method.Name() == "StderrPipe") {
		a.addWaits(a.Call.Call.Value)
	}
	if r != statement && r != brokerChannel {
		return
	}
	if maker := a.Call.Call.Args[0]; engine.PointsTo(maker.Type(), "database/sql.Conn") {
		a.inspectPooled(fn, maker)
	} else {
		a.addCloses(maker)
	}
}

// addWaits adds each call of Wait of cmd, the command that made the pipe a. The interface of cmd has the methods of an exec.Cmd, and its
// method Wait closes the pipes of the command.
func (a *Acquisition) addWaits(cmd ssa.Value) {
	for _, ref := range *cmd.Referrers() {
		if wait, ok := ref.(ssa.CallInstruction); ok && wait.Common().IsInvoke() && wait.Common().Value == cmd && wait.Common().Method.Name() == "Wait" {
			a.AddRelease(wait, nil)
		}
	}
}

// addCloses adds each close of db, the database that made the statement a, or the
// connection that made the channel a. Such a close also closes what db made.
func (a *Acquisition) addCloses(db ssa.Value) {
	for _, call := range closesOf(db) {
		a.AddRelease(call, nil)
	}
	load, ok := db.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return
	}
	// A closure captures the variable that holds db.
	cell, ok := load.X.(*ssa.Alloc)
	if !ok || SoleAllocStore(load.Parent(), cell) == nil {
		return
	}
	for _, ref := range *cell.Referrers() {
		switch x := ref.(type) {
		case *ssa.UnOp:
			if x == load {
				continue
			}
			for _, call := range closesOf(x) {
				a.AddRelease(call, nil)
			}
		case *ssa.MakeClosure:
			if calls, ok := boundReleaseCalls(x); ok && closesCaptured(x, cell) {
				for _, call := range calls {
					a.AddRelease(call, nil)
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
	*Resource
	fn              *ssa.Function
	acquisition     *Acquisition
	seen            map[ssa.Value]bool
	phiScopes       map[*ssa.Phi]*phiScope
	activePhi       *phiScope
	implicitRelease bool
	depth           int
	visitedFn       map[*ssa.Function]bool
	// inMethod is true in a method of the resource and in the functions that it calls. A
	// method can use the fields of its receiver, and this does not keep the receiver.
	inMethod bool
	// inSlice is true for an element of a slice.
	inSlice bool
}

// The number of nested calls that classifyHelperCall follows. The methods of a resource
// often call other small methods, such as one that gets the connection.
const (
	maxHelperDepth = 2
	maxMethodDepth = 4
)

const doubtCloseRead = "The peer keeps the connection open, and the context of CloseRead does not end: CloseRead closes the connection after each of them."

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
			if u.Resource != PipeWriter || HasMethod(x.Type(), "Close") {
				u.visit(x, own)
			}
		case *ssa.ChangeInterface:
			if own && u.activePhi == nil {
				u.acquisition.Nothing = append(u.acquisition.Nothing, NilCheckEdges(x, true)...)
			}
			u.visit(x, own)
		case *ssa.TypeAssert:
			// go/ssa emits a discarded typeassert v.(I) as a nil check before
			// creating a bound interface method closure (e.g. c.Close).
			if !x.CommaOk && x.X == v && types.IsInterface(x.AssertedType) && types.AssignableTo(v.Type(), x.AssertedType) && (x.Referrers() == nil || len(*x.Referrers()) == 0) {
				continue
			}
			u.acquisition.AddUnknown(x, u.activePhi)
		case *ssa.Extract:
			// An error does not use the resource.
			if !IsError(x.Type()) {
				u.visit(x, false)
			}
		case *ssa.FieldAddr:
			if x.X == v {
				u.visitField(x, own)
			} else {
				u.acquisition.AddUnknown(x, u.activePhi)
			}
		case *ssa.Return:
			if slices.Contains(x.Results, v) {
				u.acquisition.addTransfer(x, u.activePhi)
			} else {
				u.acquisition.AddUnknown(x, u.activePhi)
			}
		case *ssa.Phi:
			scope, existed := u.phiScopes[x]
			if !existed {
				scope = &phiScope{phi: x}
				if own {
					scope.nilEdges = NilCheckEdges(x, true)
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
				u.acquisition.AddRelease(x, u.activePhi)
			} else if own {
				u.acquisition.AddUnknown(x, u.activePhi)
			}
		case *ssa.Store:
			if own && x.Val == v && u.staysInSlice(x) {
				continue
			}
			cell, ok := x.Addr.(*ssa.Alloc)
			if !ok || x.Val != v || SoleAllocStore(u.fn, cell) != x {
				u.acquisition.AddUnknown(x, u.activePhi)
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
							u.acquisition.AddRelease(ci, u.activePhi)
						}
					}
					continue
				}
			}
			u.acquisition.AddUnknown(x, u.activePhi)
		default:
			u.acquisition.AddUnknown(ref, u.activePhi)
		}
	}
}

// staysInSlice reports whether store only puts the resource into a slice of the function, and no use of an element releases it or gives it away.
func (u *resourceUses) staysInSlice(store *ssa.Store) bool {
	if u.inSlice {
		return false
	}
	elements, private := elementsOfSlice(store)
	if !private {
		return false
	}
	uses, acq := *u, Acquisition{}
	uses.acquisition, uses.activePhi, uses.implicitRelease, uses.inSlice = &acq, nil, false, true
	uses.seen, uses.phiScopes = make(map[ssa.Value]bool), make(map[*ssa.Phi]*phiScope)
	for _, element := range elements {
		uses.visit(element, true)
	}
	return !uses.implicitRelease && len(acq.Releases)+len(acq.Transfers)+len(acq.Unknowns) == 0
}

func (u *resourceUses) isRelease(call *ssa.CallCommon, v ssa.Value) bool {
	if call.IsInvoke() {
		return call.Value == v && slices.Contains(u.Releases, call.Method.Name())
	}
	callee := call.StaticCallee()
	return callee != nil && callee.Signature.Recv() != nil && call.Args[0] == v && slices.Contains(u.Releases, callee.Name())
}

// isBoundReleaseMethod reports whether mc is a bound method value for one of
// u.releases on receiver v (e.g. `f.Close` bound to a func value).
func (u *resourceUses) isBoundReleaseMethod(mc *ssa.MakeClosure, v ssa.Value) bool {
	return isBoundMethod(mc, v, u.Releases)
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
	// (*smtp.Client).Close only closes the field Text.
	embedded := ok && (fv.Embedded() || fv.Name() == "Text" && engine.PointsTo(fa.X.Type(), "net/smtp.Client"))
	if ok && u.Resource == gormTransaction && fv.Name() == "Error" {
		if configuredFrom(fa.X) == u.acquisition.Value { // the error of Begin, and not that of a later query
			for _, ref := range *fa.Referrers() {
				if load, ok := ref.(*ssa.UnOp); ok && load.Op == token.MUL {
					u.acquisition.Nothing = append(u.acquisition.Nothing, NilCheckEdges(load, false)...)
				}
			}
		}
		return
	}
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
				u.acquisition.AddUnknown(x, u.activePhi)
			}
		case *ssa.UnOp:
			if x.Op == token.MUL && x.X == fa {
				// The Close method of an ssh.Client is that of its embedded Conn.
				u.visit(x, own && embedded)
			} else {
				u.acquisition.AddUnknown(x, u.activePhi)
			}
		case *ssa.Call:
			if embedded {
				u.call(x, fa, own)
			} else {
				u.acquisition.AddUnknown(x, u.activePhi)
			}
		case *ssa.Defer:
			if embedded && own && u.isRelease(&x.Call, fa) {
				u.acquisition.AddRelease(x, u.activePhi)
			} else {
				u.acquisition.AddUnknown(x, u.activePhi)
			}
		default:
			u.acquisition.AddUnknown(ref, u.activePhi)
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
		u.acquisition.AddRelease(x, u.activePhi)
	case x.Call.IsInvoke():
		name := x.Call.Method.Name()
		switch {
		case x.Call.Value != v:
			u.acquisition.AddUnknown(x, u.activePhi)
		case own && u.endedBy(x, name):
		case own && v == u.acquisition.Value && name != "Conn":
			// The resource itself is an interface, such as a net.Conn.
		case !own && u.Resource == grpcConn:
			// v is a client that uses the connection. A stream that it opens also does.
			if results := x.Call.Signature().Results(); results.Len() > 1 && types.IsInterface(results.At(0).Type()) {
				u.visit(x, false)
			}
		case !isNonEscapingIfaceMethod(name):
			u.acquisition.AddUnknown(x, u.activePhi)
		}
	case callee == nil || pkg == "":
		u.acquisition.AddUnknown(x, u.activePhi)
	case callee.Signature.Recv() != nil && x.Call.Args[0] == v:
		if err := errorResult(x); own && u.Resource == Transaction && err != nil {
			u.acquisition.Nothing = append(u.acquisition.Nothing, transactionDone(err)...)
		}
		switch name := callee.Name(); {
		case own && u.endedBy(x, name):
		case own && u.Resource == gormTransaction && types.Identical(x.Type(), v.Type()):
			u.visit(x, true) // tx.Where(...) also has the methods Commit and Rollback
		case own && engine.SSAFuncIs(callee, "(*database/sql.Conn).Raw"):
			if !onlyGivesNil(x.Call.Args[1]) {
				u.acquisition.assumeOnce(doubtRaw)
			}
		case own && u.Resource == WebsocketConn && name == "CloseRead":
			// This starts a goroutine that closes the connection after the end of the context, or if the peer closes it.
			if ctx, ok := engine.Origin(x.Call.Args[1]).(*ssa.Call); ok && engine.SSAFuncIs(ctx.Call.StaticCallee(), "(*net/http.Request).Context") {
				u.acquisition.AddRelease(x, u.activePhi)
			} else {
				u.acquisition.assumeOnce(doubtCloseRead)
			}
		case own && name == "FS":
			u.visit(x, false)
		case own && u.Resource == zipReader && name == "Open":
			u.visit(x, false) // the opened fs.File reads from the zip reader
		case own && (name == "Fd" || name == "File" || name == "SyscallConn" || name == "NextResultSet" || name == "NetConn" || name == "UnderlyingConn"):
			// Conservatively treat raw FD/connection handoff (including File(),
			// e.g. UnixListener socket lifecycle) as escaping.
			u.acquisition.AddUnknown(x, u.activePhi)
		case own && callee.Pkg == u.fn.Pkg && len(callee.Blocks) > 0 && !u.visitedFn[callee]:
			// A method of this package can keep its receiver, for example in a value
			// that it returns, or release it. A method with an unknown body only uses it.
			if u.depth < maxMethodDepth {
				u.helperCall(callee, x, v)
			} else {
				u.acquisition.AddUnknown(x, u.activePhi)
			}
		}
	case u.Resource == grpcConn && strings.HasPrefix(callee.Name(), "New") && strings.HasSuffix(callee.Name(), "Client"):
		u.visit(x, false) // the generated client of a service
	case slices.Contains(readers, pkg):
		// A Reset method stores the resource into an existing wrapper owned by
		// the caller. Wrapper constructors (New*, LimitReader, TeeReader,
		// NopCloser) keep the resource in their return value.
		switch name := callee.Name(); {
		case callee.Signature.Recv() != nil && name == "Reset":
			u.acquisition.AddUnknown(x, u.activePhi)
		case strings.HasPrefix(name, "New") || name == "LimitReader" || name == "TeeReader" || name == "NopCloser":
			u.visit(x, false)
		}
	case own && u.canInspect(callee):
		u.helperCall(callee, x, v)
	default:
		u.acquisition.AddUnknown(x, u.activePhi)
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
		u.acquisition.AddRelease(x, u.activePhi)
	default:
		u.acquisition.AddUnknown(x, u.activePhi)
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
				u.acquisition.Nothing = append(u.acquisition.Nothing, Edge{branch.Block(), branch.Block().Succs[1]})
			} else {
				u.acquisition.AddUnknown(ref, u.activePhi)
			}
		}
		return true
	case slices.Contains(u.failed, name):
		u.implicitRelease = true
		if IsError(x.Type()) {
			u.acquisition.Nothing = append(u.acquisition.Nothing, NilCheckEdges(x, false)...)
		} else if err := Acquired(x).Err; err != nil {
			u.acquisition.Nothing = append(u.acquisition.Nothing, NilCheckEdges(err, false)...)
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
		subAcq := Acquisition{Value: param}
		subVisited := make(map[*ssa.Function]bool, len(u.visitedFn)+1)
		for k, val := range u.visitedFn {
			subVisited[k] = val
		}
		subVisited[callee] = true
		subUses := resourceUses{
			Resource:    u.Resource,
			fn:          callee,
			acquisition: &subAcq,
			seen:        make(map[ssa.Value]bool),
			phiScopes:   make(map[*ssa.Phi]*phiScope),
			depth:       u.depth + 1,
			visitedFn:   subVisited,
			inMethod:    u.inMethod || i == 0 && callee.Signature.Recv() != nil,
		}
		subUses.visit(param, true)
		for _, doubt := range subAcq.Assumes {
			u.acquisition.assumeOnce(doubt)
		}
		switch subAcq.effectIn(callee, call, subUses.implicitRelease) {
		case helperUnknown:
			return helperUnknown
		case helperRelease:
			effect = helperRelease
		}
	}
	if !matched {
		return helperUnknown
	}
	return effect
}

// effectIn tells what call, a call or a defer statement of the function callee, does with the parameter a.Value of callee. The actions of a must be known.
// possiblyEnds is true if callee can also end the ownership without an action. A release on only some of the paths is unknown.
func (a *Acquisition) effectIn(callee *ssa.Function, call ssa.CallInstruction, possiblyEnds bool) helperEffect {
	releases := possiblyEnds || len(a.Releases) > 0
	// A function that only returns the value does not keep it if the caller ignores the result.
	result := call.Value() // nil for a defer statement
	returned := a.HasTransfers() && (releases || result != nil && len(*result.Referrers()) > 0)
	switch {
	case a.HasUnknowns() || returned:
		return helperUnknown
	case !releases:
		return helperBorrow
	case a.leakingReturnFromEntry(callee):
		return helperUnknown
	}
	return helperRelease
}

// cell examines the uses of the variable that holds the resource. Only store
// assigns the variable.
func (u *resourceUses) cell(cell *ssa.Alloc, store *ssa.Store, own bool) {
	for _, ref := range *cell.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.Store:
			if x.Val == cell { // the variable has a longer life than the function
				u.acquisition.AddUnknown(x, u.activePhi)
			}
		case *ssa.UnOp:
			if own && u.activePhi == nil && u.alwaysStoredBefore(store, x) {
				u.acquisition.Nothing = append(u.acquisition.Nothing, NilCheckEdges(x, true)...)
			}
			u.visit(x, own)
		case *ssa.MakeClosure:
			lit := x.Fn.(*ssa.Function)
			d, _ := SoleCallOf(x).(*ssa.Defer)
			captured := lit.FreeVars[slices.Index(x.Bindings, ssa.Value(cell))]
			if d != nil && own && onlyAfterPanic(captured) {
				continue
			}
			if d == nil || !u.releasedIn(lit, captured) {
				if d != nil && own && u.inMethod && u.borrowedIn(lit, captured) {
					continue
				}
				if u.acquisition.Call != nil && engine.MayPrecede(x, u.acquisition.Call, nil) {
					u.acquisition.AddUnknown(store, u.activePhi)
				} else {
					u.acquisition.AddUnknown(x, u.activePhi)
				}
				continue
			}
			u.acquisition.AddRelease(d, u.activePhi)
		default:
			if u.acquisition.Call != nil && engine.MayPrecede(ref, u.acquisition.Call, nil) {
				u.acquisition.AddUnknown(store, u.activePhi)
			} else {
				u.acquisition.AddUnknown(ref, u.activePhi)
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
	return a.Call != nil && !engine.Reaches(a.Call, load, func(instr ssa.Instruction) bool { return instr == store }, a.NothingAfter())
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

// onlyAfterPanic reports whether a deferred function literal uses the captured variable only after a panic. The variable then
// keeps its resource at a normal return:
//
//	defer func() {
//		if r := recover(); r != nil {
//			tx.Rollback()
//		}
//	}()
func onlyAfterPanic(captured *ssa.FreeVar) bool {
	return !slices.ContainsFunc(*captured.Referrers(), func(ref ssa.Instruction) bool {
		if _, ok := ref.(*ssa.DebugRef); ok {
			return false
		}
		afterPanic := false
		engine.Conditions(ref, func(branch *ssa.If, holds bool) {
			compare, ok := branch.Cond.(*ssa.BinOp)
			if !ok || holds != (compare.Op == token.NEQ) {
				return
			}
			got := compare.X
			if engine.IsNilConst(got) {
				got = compare.Y
			} else if !engine.IsNilConst(compare.Y) {
				return
			}
			call, ok := engine.Origin(got).(*ssa.Call)
			afterPanic = afterPanic || ok && IsBuiltin(&call.Call, "recover")
		})
		return !afterPanic
	})
}

// borrowedIn reports whether the function literal lit, which captures the resource as
// cell, only uses it, as in defer func() { c.mu.Unlock() }().
func (u *resourceUses) borrowedIn(lit *ssa.Function, cell ssa.Value) bool {
	acq := Acquisition{}
	uses := resourceUses{
		Resource:    u.Resource,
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
	return len(acq.Unknowns) == 0 && len(acq.Transfers) == 0 && len(acq.Releases) == 0 && !uses.implicitRelease
}

// closureAlwaysReaches reports whether every non-nil path through lit from its
// entry block to a return passes through target. Edges where val is proven nil
// are skipped so `defer func() { if f != nil { closeHelper(f) } }()` is accepted.
func closureAlwaysReaches(lit *ssa.Function, target *ssa.BasicBlock, val ssa.Value) bool {
	if len(lit.Blocks) == 0 {
		return false
	}
	nilEdges := NilCheckEdges(val, true)
	seen := make([]bool, len(lit.Blocks))
	queue := []*ssa.BasicBlock{lit.Blocks[0]}
	seen[lit.Blocks[0].Index] = true
	for len(queue) > 0 {
		b := queue[0]
		queue = queue[1:]
		if b == target || UnreachableBlock(b) {
			continue
		}
		if len(b.Instrs) > 0 {
			if _, isRet := b.Instrs[len(b.Instrs)-1].(*ssa.Return); isRet {
				return false
			}
		}
		for _, succ := range b.Succs {
			if seen[succ.Index] || slices.Contains(nilEdges, Edge{b, succ}) {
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
