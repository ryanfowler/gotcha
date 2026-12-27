package integration

import (
	"os/exec"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
)

// sqlContexts has functions that get a database resource and return after an error. The comment of each function tells the confidence of its
// finding, as in responses.
const sqlContexts = `package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"time"

	"example.com/demo/dep"
)

func main() {}

func work() error {
	_, err := os.Stat("missing")
	return err
}

var functions = map[string]func(*sql.DB){
	"query": query, "background": background, "withValue": withValue, "deferred": deferred, "timeLimit": timeLimit, "literal": literal,
	"cause": cause, "derived": derived, "detached": detached, "begin": begin, "beginBackground": beginBackground, "connection": connection,
	"connectionQuery": connectionQuery, "statement": statement, "statementQuery": statementQuery, "ofTransaction": ofTransaction,
	"canceledBefore": canceledBefore, "neverCanceled": neverCanceled, "onePath": onePath, "conditional": conditional, "lateDefer": lateDefer,
	"loop": loop, "loopCanceled": loopCanceled, "unknownContext": unknownContext, "onlyBackground": onlyBackground, "field": field,
	"helperCancel": helperCancel, "ownRequest": ownRequest, "middleware": middleware,
	"handler": handler, "handlerHelper": handlerHelper, "handlerDetached": handlerDetached, "received": received, "selected": selected, "examined": examined,
	"done": done, "helper": helper, "helperDeferred": helperDeferred, "helperParameter": helperParameter, "helperNone": helperNone, "other": other,
	"otherDeferred": otherDeferred, "otherParameter": otherParameter, "givenAway": givenAway, "literalMaybe": literalMaybe, "parameterStatement": parameterStatement,
	"goCancel": goCancel, "ignoredCancel": ignoredCancel, "variable": variable, "changedVariable": changedVariable, "outerContext": outerContext,
	"fieldStatement": fieldStatement, "either": either, "expired": expired, "mapStatement": mapStatement, "mapOfTransaction": mapOfTransaction,
	"endedBefore": endedBefore,
	"endedBegin": endedBegin,
	"endedConnection": endedConnection,
	"endedStatement": endedStatement,
	"endedParent": endedParent,
	"endedReceive": endedReceive,
	"endedSelect": endedSelect,
	"endedBothPaths": endedBothPaths,
	"noTime": noTime,
	"endedOnePath": endedOnePath,
	"endedOnePathConnection": endedOnePathConnection,
	"endedOther": endedOther,
	"endedReplaced": endedReplaced,
	"endedNewCancel": endedNewCancel,
	"endedVariable": endedVariable,
	"endedLoop": endedLoop,
	"endedSecond": endedSecond,
	"endedGoroutine": endedGoroutine,
	"endedHelper": endedHelper,
	"endedInCaller": endedInCaller,
	"openInCaller": openInCaller,
	"endedInHelper": endedInHelper,
	"eitherEnded": eitherEnded,
	"endedOuter": endedOuter,
	"transactionRows": transactionRows,
	"transactionParts": transactionParts,
	"transactionHelper": transactionHelper,
	"transactionOpen": transactionOpen,
	"transactionStatement": transactionStatement,
	"transactionStatementEnds": transactionStatementEnds,
	"unusedRow": unusedRow,
	"rowError": rowError,
	"rowCondition": rowCondition,
	"scannedRow": scannedRow,
	"scannedByHelper": scannedByHelper,
	"canceledRow": canceledRow,
	"statementRow": statementRow,
	"connectionRow": connectionRow,
	"connectionStatement": connectionStatement,
	"connectionNoPool": connectionNoPool,
	"connectionOpen": connectionOpen,
	"connectionStatementClosed": connectionStatementClosed,
	"connectionDatabaseClosed": connectionDatabaseClosed,
	"connectionHelperDatabaseClosed": connectionHelperDatabaseClosed,
	"connectionDiscarded": connectionDiscarded,
	"rowsInSlice": rowsInSlice,
	"statementsInSlice": statementsInSlice,
	"rowsInSliceRead": rowsInSliceRead,
	"canceledInSlice": canceledInSlice,
	"otherClosed": otherClosed,
	"otherClosedDefer": otherClosedDefer,
	"otherClosedLiteral": otherClosedLiteral,
	"otherClosedHelper": otherClosedHelper,
	"databaseClosedLiteral": databaseClosedLiteral,
	"rawNil": rawNil,
	"rawError": rawError,
	"rawPanic": rawPanic,
	"rawOther": rawOther,
	"eitherClosed": eitherClosed,
	"fieldClosed": fieldClosed,
	"noTimeCause": noTimeCause,
	"negativeTime": negativeTime,
	"pastDeadline": pastDeadline,
	"pastDeadlineCause": pastDeadlineCause,
	"zeroDeadline": zeroDeadline,
	"someTime": someTime,
	"laterDeadline": laterDeadline,
	"possiblyNoTime": possiblyNoTime,
	"negatedTime": negatedTime,
	"parsedTime": parsedTime,
	"limitedCaller": limitedCaller,
	"limitedNone": limitedNone,
	"limitedHour": limitedHour,
	"otherLimited": otherLimited,
	"testedContext": testedContext,
	"literalClosesMaybe": literalClosesMaybe,
	"literalClosesNotNil": literalClosesNotNil,
	"literalClosesBoth": literalClosesBoth,
	"nestedCloses": nestedCloses,
	"nestedClosesMaybe": nestedClosesMaybe,
	"nestedMaybeCloses": nestedMaybeCloses,
	"goCloses": goCloses,
	"rawNested": rawNested,
	"rawNestedMaybe": rawNestedMaybe,
	"deadlineUTC": deadlineUTC,
	"deadlineTruncated": deadlineTruncated,
	"deadlineChain": deadlineChain,
	"deadlineRounded": deadlineRounded,
	"deadlineDate": deadlineDate,
	"deadlineLaterUTC": deadlineLaterUTC,
	"deadlineBackAgain": deadlineBackAgain,
	"deadlineLaterTruncated": deadlineLaterTruncated,
	"deadlineAfterTruncated": deadlineAfterTruncated,
	"deadlineEither": deadlineEither,
	"ignoredQuery": ignoredQuery, "ignoredStatement": ignoredStatement, "ignoredBegin": ignoredBegin, "ignoredConnection": ignoredConnection, "ignoredTimeLimit": ignoredTimeLimit, "ignoredCanceled": ignoredCanceled, "ignoredEnded": ignoredEnded, "ignoredInTransaction": ignoredInTransaction, "ignoredConnectionStatement": ignoredConnectionStatement,
}

// A statement that ignores each result also gets a resource.
func ignoredQuery(db *sql.DB) { // proven
	db.Query("x")
}

func ignoredStatement(db *sql.DB) { // proven
	db.Prepare("x")
}

func ignoredBegin(db *sql.DB) { // proven
	db.Begin()
}

func ignoredConnection(db *sql.DB) { // proven
	db.Conn(context.Background())
}

func ignoredTimeLimit(db *sql.DB) { // likely
	ctx, _ := context.WithTimeout(context.Background(), time.Hour)
	db.QueryContext(ctx, "x")
}

func ignoredCanceled(db *sql.DB) { // none
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	db.QueryContext(ctx, "x")
	db.BeginTx(ctx, nil)
}

func ignoredEnded(db *sql.DB) { // none
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	db.QueryContext(ctx, "x")
	db.PrepareContext(ctx, "x")
	db.Conn(ctx)
}

func ignoredInTransaction(db *sql.DB) { // none
	tx, err := db.Begin()
	if err != nil {
		return
	}
	defer tx.Rollback()
	tx.Query("x")
	tx.Prepare("x")
}

func ignoredConnectionStatement(db *sql.DB) { // likely: pool keeps the connection
	conn, err := db.Conn(context.Background())
	if err != nil {
		return
	}
	defer conn.Close()
	conn.PrepareContext(context.Background(), "x")
}

func query(db *sql.DB) { // proven
	rows, err := db.Query("x")
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func background(db *sql.DB) { // proven
	rows, err := db.QueryContext(context.Background(), "x")
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func withValue(db *sql.DB) { // proven
	ctx := context.WithValue(context.TODO(), "key", 1)
	rows, err := db.QueryContext(ctx, "x")
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func deferred(db *sql.DB) { // none
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rows, err := db.QueryContext(ctx, "x")
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func timeLimit(db *sql.DB) { // likely
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	go func() { time.Sleep(time.Hour); cancel() }()
	rows, err := db.QueryContext(ctx, "x")
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func expired(db *sql.DB) { // likely, released: of the query
	ctx, _ := context.WithTimeout(context.Background(), 10*time.Millisecond)
	rows, err := db.QueryContext(ctx, "x")
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func literal(db *sql.DB) { // none
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer func() { cancel() }()
	rows, err := db.QueryContext(ctx, "x")
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func literalMaybe(db *sql.DB) { // likely
	keep := os.Getenv("NO_SUCH_NAME") == ""
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer func() {
		if !keep {
			cancel()
		}
	}()
	rows, err := db.QueryContext(ctx, "x")
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func cause(db *sql.DB) { // none
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	rows, err := db.QueryContext(ctx, "x")
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func derived(db *sql.DB) { // none
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	inner, _ := context.WithTimeout(context.WithValue(ctx, "key", 1), time.Hour)
	rows, err := db.QueryContext(inner, "x")
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func detached(db *sql.DB) { // proven
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rows, err := db.QueryContext(context.WithoutCancel(ctx), "x")
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func begin(db *sql.DB) { // none
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil || work() != nil {
		return
	}
	tx.Commit()
}

func beginBackground(db *sql.DB) { // proven
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil || work() != nil {
		return
	}
	tx.Commit()
}

// The end of the context does not close a connection or a statement.
func connection(db *sql.DB) { // proven
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func statement(db *sql.DB) { // proven
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st, err := db.PrepareContext(ctx, "x")
	if err != nil || work() != nil {
		return
	}
	st.Close()
}

func connectionQuery(db *sql.DB) { // none
	conn, err := db.Conn(context.Background())
	if err != nil {
		return
	}
	defer conn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rows, err := conn.QueryContext(ctx, "x")
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func statementQuery(db *sql.DB) { // proven
	st, err := db.Prepare("x")
	if err != nil {
		return
	}
	defer st.Close()
	rows, err := st.Query()
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func ofTransaction(db *sql.DB) { // none
	tx, err := db.Begin()
	if err != nil {
		return
	}
	defer tx.Rollback()
	st, err := tx.Prepare("x")
	if err != nil {
		return
	}
	rows, err := st.Query()
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func parameterStatement(db *sql.DB) {
	tx, err := db.Begin()
	if err != nil {
		return
	}
	defer tx.Rollback()
	st, err := tx.Prepare("x")
	if err == nil {
		ask(st)
	}
}

func ask(st *sql.Stmt) { // likely
	rows, err := st.Query()
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

type asker struct{ st *sql.Stmt }

func fieldStatement(db *sql.DB) {
	st, err := db.Prepare("x")
	if err != nil {
		return
	}
	defer st.Close()
	a := &asker{st: st}
	a.askField()
}

func (a *asker) askField() { // proven by fieldStatement
	rows, err := a.st.Query()
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

type askers struct{ all map[string]*sql.Stmt }

func mapStatement(db *sql.DB) {
	a := &askers{all: make(map[string]*sql.Stmt)}
	st, err := db.Prepare("x")
	if err != nil {
		return
	}
	defer st.Close()
	a.all["x"] = st
	a.askMap()
}

func (a *askers) askMap() { // proven by mapStatement
	rows, err := a.all["x"].Query()
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

type mixed struct{ all map[string]*sql.Stmt }

func mapOfTransaction(db *sql.DB) {
	tx, err := db.Begin()
	if err != nil {
		return
	}
	defer tx.Rollback()
	a := &mixed{all: make(map[string]*sql.Stmt)}
	if st, err := tx.Prepare("x"); err == nil {
		a.all["x"] = st
		a.askMixed()
	}
}

func (a *mixed) askMixed() { // likely, released by mapOfTransaction
	rows, err := a.all["x"].Query()
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func canceledBefore(db *sql.DB) { // none
	ctx, cancel := context.WithCancel(context.Background())
	rows, err := db.QueryContext(ctx, "x")
	if err != nil {
		cancel()
		return
	}
	if work() != nil {
		cancel()
		return
	}
	rows.Close()
	cancel()
}

func neverCanceled(db *sql.DB) { // proven
	ctx, cancel := context.WithCancel(context.Background())
	rows, err := db.QueryContext(ctx, "x")
	if err != nil {
		cancel()
		return
	}
	if work() != nil {
		return
	}
	rows.Close()
	cancel()
}

func onePath(db *sql.DB) { // proven
	ctx, cancel := context.WithCancel(context.Background())
	rows, err := db.QueryContext(ctx, "x")
	if err != nil {
		cancel()
		return
	}
	if _, err := os.ReadFile("go.mod"); err != nil {
		cancel()
		return
	}
	if work() != nil {
		return
	}
	rows.Close()
	cancel()
}

func conditional(db *sql.DB) { // likely, released
	ctx := context.Background()
	if limit, ok := os.LookupEnv("NO_SUCH_NAME"); !ok {
		c, cancel := context.WithCancel(ctx)
		defer cancel()
		ctx = context.WithValue(c, "key", limit)
	}
	rows, err := db.QueryContext(ctx, "x")
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func lateDefer(db *sql.DB) { // proven
	ctx, cancel := context.WithCancel(context.Background())
	rows, err := db.QueryContext(ctx, "x")
	if err != nil || work() != nil {
		return
	}
	defer cancel()
	if work() != nil {
		return
	}
	rows.Close()
}

// The result sets stay open while the loop runs.
func loop(db *sql.DB) { // likely, released: The loop gets many
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for range 3 {
		rows, err := db.QueryContext(ctx, "x")
		if err != nil || work() != nil {
			continue
		}
		rows.Close()
	}
}

func loopCanceled(db *sql.DB) { // none
	for range 3 {
		ctx, cancel := context.WithCancel(context.Background())
		rows, err := db.QueryContext(ctx, "x")
		if err != nil || work() != nil {
			cancel()
			continue
		}
		rows.Close()
		cancel()
	}
}

func unknownContext(db *sql.DB) {
	ctx, cancel := context.WithCancel(context.Background())
	unknown(ctx, db)
	cancel()
	unknown(context.Background(), db)
}

func unknown(ctx context.Context, db *sql.DB) { // likely: of the query
	rows, err := db.QueryContext(ctx, "x")
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func onlyBackground(db *sql.DB) {
	known(context.Background(), db)
}

func known(ctx context.Context, db *sql.DB) { // proven by onlyBackground
	rows, err := db.QueryContext(ctx, "x")
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

type store struct {
	ctx context.Context
	db  *sql.DB
}

func field(db *sql.DB) { (&store{context.Background(), db}).read() }

func (s *store) read() { // proven by field
	rows, err := s.db.QueryContext(s.ctx, "x")
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

var fixed = context.Background()

func variable(db *sql.DB) { // proven
	rows, err := db.QueryContext(fixed, "x")
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

var changed = context.Background()

func setChanged(ctx *context.Context) (cancel func()) {
	*ctx, cancel = context.WithCancel(*ctx)
	return cancel
}

func changedVariable(db *sql.DB) { // likely, released
	defer setChanged(&changed)()
	rows, err := db.QueryContext(changed, "x")
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func either(db *sql.DB) { // proven
	ctx := context.Background()
	if os.Getenv("NO_SUCH_NAME") != "" {
		ctx = context.TODO()
	}
	rows, err := db.QueryContext(ctx, "x")
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func outerContext(db *sql.DB) { // likely, released
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	func() {
		rows, err := db.QueryContext(ctx, "x")
		if err != nil || work() != nil {
			return
		}
		rows.Close()
	}()
}

func serve(h http.HandlerFunc) {
	server := httptest.NewServer(h)
	defer server.Close()
	resp, err := http.Get(server.URL)
	if err == nil {
		resp.Body.Close()
	}
}

func contextOnly() (context.Context, context.CancelFunc) { return context.Background(), func() {} }

func helperCancel(db *sql.DB) { // likely
	ctx, cancel := contextOnly()
	defer cancel()
	rows, err := db.QueryContext(ctx, "x")
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func ownRequest(db *sql.DB) {
	answer(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil), db)
}

func answer(w http.ResponseWriter, r *http.Request, db *sql.DB) { // likely
	rows, err := db.QueryContext(r.Context(), "x")
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func middleware(db *sql.DB) {
	serve(func(w http.ResponseWriter, r *http.Request) {
		answerNext(w, r.WithContext(context.WithValue(r.Context(), "x", 1)), db)
	})
}

func answerNext(w http.ResponseWriter, r *http.Request, db *sql.DB) { // none
	rows, err := db.QueryContext(r.Context(), "x")
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func handler(db *sql.DB) { // none
	serve(func(w http.ResponseWriter, r *http.Request) {
		ctx, _ := context.WithTimeout(r.Context(), time.Hour)
		rows, err := db.QueryContext(ctx, "x")
		if err != nil || work() != nil {
			return
		}
		rows.Close()
	})
}

func handlerDetached(db *sql.DB) { // proven
	serve(func(w http.ResponseWriter, r *http.Request) {
		rows, err := db.QueryContext(context.WithoutCancel(r.Context()), "x")
		if err != nil || work() != nil {
			return
		}
		rows.Close()
	})
}

func handlerHelper(db *sql.DB) {
	serve(func(w http.ResponseWriter, r *http.Request) { forRequest(r, db) })
}

func forRequest(r *http.Request, db *sql.DB) { // likely, released
	rows, err := db.QueryContext(r.Context(), "x")
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func received(db *sql.DB) { // none
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(10*time.Millisecond, cancel)
	rows, err := db.QueryContext(ctx, "x")
	if err != nil {
		return
	}
	if work() != nil {
		<-ctx.Done()
		return
	}
	rows.Close()
}

func selected(db *sql.DB) { // none
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(10*time.Millisecond, cancel)
	rows, err := db.QueryContext(ctx, "x")
	if err != nil {
		return
	}
	select {
	case <-ctx.Done():
		return
	case <-time.After(time.Hour):
	}
	rows.Close()
}

func examined(db *sql.DB) { // none
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(10*time.Millisecond, cancel)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return
	}
	for {
		time.Sleep(time.Millisecond)
		if err := ctx.Err(); err != nil {
			return
		}
		if work() == nil {
			break
		}
	}
	tx.Rollback()
}

func done(db *sql.DB) { // none
	tx, err := db.Begin()
	if err != nil {
		return
	}
	if _, err := tx.Exec("x"); errors.Is(err, sql.ErrTxDone) {
		return
	}
	tx.Rollback()
}

func open(ctx context.Context, db *sql.DB, name string) (*sql.Rows, error) {
	return db.QueryContext(context.WithValue(ctx, "key", 1), name)
}

func helper(db *sql.DB) { // proven
	rows, err := open(context.Background(), db, "x")
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func helperDeferred(db *sql.DB) { // none
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rows, err := open(ctx, db, "x")
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func helperParameter(db *sql.DB) {
	ctx, cancel := context.WithCancel(context.Background())
	helperAny(ctx, db)
	cancel()
}

func helperAny(ctx context.Context, db *sql.DB) { // likely, released: of the query
	rows, err := open(ctx, db, "x")
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func openCanceled(db *sql.DB) (*sql.Rows, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	return db.QueryContext(ctx, "x")
}

func helperNone(db *sql.DB) { // none
	rows, err := openCanceled(db)
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func other(db *sql.DB) { // proven
	rows, err := dep.Open(db)
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func otherDeferred(db *sql.DB) { // none
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tx, err := dep.Begin(db, ctx)
	if err != nil || work() != nil {
		return
	}
	tx.Rollback()
}

func otherParameter(db *sql.DB) { // likely, released: The context of the transaction
	tx, err := dep.BeginSoon(db)
	if err != nil || work() != nil {
		return
	}
	tx.Rollback()
}

var cancels []func()

func givenAway(db *sql.DB) { // likely
	ctx, cancel := context.WithCancel(context.Background())
	cancels = append(cancels[:0], cancel)
	rows, err := db.QueryContext(ctx, "x")
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func goCancel(db *sql.DB) { // likely, released
	ctx, cancel := context.WithCancel(context.Background())
	go cancel()
	time.Sleep(time.Millisecond)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil || work() != nil {
		return
	}
	tx.Rollback()
}

func ignoredCancel(db *sql.DB) { // proven
	ctx, _ := context.WithCancel(context.Background())
	rows, err := db.QueryContext(ctx, "x")
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func endedBefore(db *sql.DB) { // none
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rows, err := db.QueryContext(ctx, "x")
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func endedBegin(db *sql.DB) { // none
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	cancel()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil || work() != nil {
		return
	}
	tx.Rollback()
}

func endedConnection(db *sql.DB) { // none
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	conn, err := db.Conn(context.WithValue(ctx, "key", 1))
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func endedStatement(db *sql.DB) { // none
	ctx, cancel := context.WithCancel(context.Background())
	func() { cancel() }()
	st, err := db.PrepareContext(ctx, "x")
	if err != nil || work() != nil {
		return
	}
	st.Close()
}

func endedParent(db *sql.DB) { // none
	ctx, cancel := context.WithCancel(context.Background())
	inner, stop := context.WithTimeout(ctx, time.Hour)
	defer time.AfterFunc(time.Hour, stop)
	cancel()
	conn, err := db.Conn(inner)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func endedReceive(db *sql.DB) { // none
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(time.Millisecond, cancel)
	<-ctx.Done()
	conn, err := db.Conn(ctx)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func endedSelect(db *sql.DB) { // none
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(time.Millisecond, cancel)
	select {
	case <-ctx.Done():
	case <-time.After(time.Hour):
		return
	}
	conn, err := db.Conn(ctx)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func endedBothPaths(db *sql.DB) { // none
	ctx, cancel := context.WithCancel(context.Background())
	if work() != nil {
		cancel()
	} else {
		cancel()
	}
	conn, err := db.Conn(ctx)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func noTime(db *sql.DB) { // none
	ctx, _ := context.WithTimeout(context.Background(), 0)
	conn, err := db.Conn(ctx)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func endedOnePath(db *sql.DB) { // likely, released: ended before the call
	ctx, cancel := context.WithCancel(context.Background())
	if os.Getenv("NO_SUCH_NAME") == "" {
		cancel()
	}
	rows, err := db.QueryContext(ctx, "x")
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func endedOnePathConnection(db *sql.DB) { // likely, released: ended before the call
	ctx, cancel := context.WithCancel(context.Background())
	if os.Getenv("NO_SUCH_NAME") == "" {
		cancel()
	}
	conn, err := db.Conn(ctx)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func endedOther(db *sql.DB) { // proven
	ctx := context.Background()
	other, cancel := context.WithCancel(ctx)
	cancel()
	if other.Err() == nil {
		return
	}
	rows, err := db.QueryContext(ctx, "x")
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func endedReplaced(db *sql.DB) { // proven
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ctx, cancel = context.WithCancel(context.Background())
	conn, err := db.Conn(ctx)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
	cancel()
}

// The cancel function belongs to the second context.
func endedNewCancel(db *sql.DB) { // proven
	ctx, cancel := context.WithCancel(context.Background())
	_, cancel = context.WithCancel(context.Background())
	cancel()
	conn, err := db.Conn(ctx)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func endedVariable(db *sql.DB) { // likely, released: ended before the call
	ctx, cancel := context.WithCancel(context.Background())
	use := func() { cancel() }
	if work() == nil {
		cancel = func() {}
	}
	use()
	conn, err := db.Conn(ctx)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func endedLoop(db *sql.DB) { // proven
	for range 3 {
		ctx, cancel := context.WithCancel(context.Background())
		conn, err := db.Conn(ctx)
		cancel()
		if err != nil || work() != nil {
			return
		}
		conn.Close()
	}
}

// Only the first iteration can get a connection, but the return is in the second one.
func endedSecond(db *sql.DB) { // likely, released: ended before the call
	ctx, cancel := context.WithCancel(context.Background())
	for i := range 3 {
		conn, err := db.Conn(ctx)
		if err != nil {
			continue
		}
		if i == 1 {
			return
		}
		conn.Close()
		cancel()
	}
}

func endedGoroutine(db *sql.DB) { // likely, released: ended before the call
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan bool)
	go func() { cancel(); close(stopped) }()
	<-stopped
	conn, err := db.Conn(ctx)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func stop(cancel context.CancelFunc) { cancel() }

func endedHelper(db *sql.DB) { // likely, released: ended before the call
	ctx, cancel := context.WithCancel(context.Background())
	stop(cancel)
	conn, err := db.Conn(ctx)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func connect(ctx context.Context, db *sql.DB) (*sql.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Hour)
	defer cancel()
	return db.Conn(ctx)
}

func endedInCaller(db *sql.DB) { // none
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	conn, err := connect(ctx, db)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func openInCaller(db *sql.DB) { // proven
	conn, err := connect(context.Background(), db)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func connectEnded(db *sql.DB, end bool) (*sql.Conn, error) {
	ctx, cancel := context.WithCancel(context.Background())
	if end {
		cancel()
	}
	return db.Conn(ctx)
}

func endedInHelper(db *sql.DB) { // likely, released: ended before the call
	conn, err := connectEnded(db, true)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func eitherEnded(db *sql.DB) { // likely, released: ended before the call
	ctx, cancel := context.WithCancel(context.Background())
	other, cancelOther := context.WithCancel(context.Background())
	if work() == nil {
		ctx = other
	}
	cancel()
	cancelOther()
	conn, err := db.Conn(ctx)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func endedOuter(db *sql.DB) { // likely, released
	ctx, cancel := context.WithCancel(context.Background())
	func() {
		cancel()
		conn, err := db.Conn(ctx)
		if err != nil || work() != nil {
			return
		}
		conn.Close()
	}()
}

// The end of a transaction closes its result sets, rows, and statements.
func transactionRows(db *sql.DB) { // none
	tx, err := db.Begin()
	if err != nil {
		return
	}
	defer tx.Rollback()
	rows, err := tx.Query("x")
	if err != nil || work() != nil {
		return
	}
	rows.Close()
}

func transactionParts(db *sql.DB) { // none
	tx, err := db.Begin()
	if err != nil {
		return
	}
	defer tx.Commit()
	if _, err := tx.Prepare("x"); err != nil {
		return
	}
	tx.QueryRow("x")
	work()
}

func fromTransaction(tx *sql.Tx) (*sql.Rows, error) { return tx.Query("x") }

func transactionHelper(db *sql.DB) { // none
	tx, err := db.Begin()
	if err != nil {
		return
	}
	if rows, err := fromTransaction(tx); err == nil && work() == nil {
		rows.Close()
	}
	tx.Commit()
}

// The finding is about the transaction.
func transactionOpen(db *sql.DB) { // proven
	tx, err := db.Begin()
	if err != nil {
		return
	}
	rows, err := tx.Query("x")
	if err != nil || work() != nil {
		return
	}
	rows.Close()
	tx.Commit()
}

func transactionStatement(db *sql.DB) { // proven
	st, err := db.Prepare("x")
	if err != nil {
		return
	}
	defer st.Close()
	tx, err := db.Begin()
	if err != nil {
		return
	}
	if _, err := tx.Stmt(st).Exec(); err != nil {
		return
	}
	tx.Commit()
}

func transactionStatementEnds(db *sql.DB) { // none
	st, err := db.Prepare("x")
	if err != nil {
		return
	}
	defer st.Close()
	tx, err := db.Begin()
	if err != nil {
		return
	}
	defer tx.Rollback()
	inner := tx.Stmt(st)
	inner.QueryRow()
	if _, err := inner.Query(); err != nil {
		return
	}
	tx.Commit()
}

func unusedRow(db *sql.DB) { // proven
	db.QueryRow("x")
}

func rowError(db *sql.DB) { // proven
	if err := db.QueryRow("x").Err(); err != nil {
		println(err)
	}
}

func rowCondition(db *sql.DB) { // proven
	row := db.QueryRowContext(context.Background(), "x")
	if work() != nil {
		return
	}
	row.Scan()
}

func scannedRow(db *sql.DB) { // none
	var name string
	row := db.QueryRow("x")
	if row.Err() != nil {
		return
	}
	if err := row.Scan(&name); err != nil {
		return
	}
	work()
}

type scanner interface{ Scan(...any) error }

func scan(s scanner) (name string, err error) {
	err = s.Scan(&name)
	return name, err
}

func scannedByHelper(db *sql.DB) { // none
	scan(db.QueryRow("x"))
}

func canceledRow(db *sql.DB) { // none
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	db.QueryRowContext(ctx, "x")
}

func statementRow(db *sql.DB) { // proven
	st, err := db.Prepare("x")
	if err != nil {
		return
	}
	defer st.Close()
	st.QueryRow()
}

func connectionRow(db *sql.DB) { // none
	conn, err := db.Conn(context.Background())
	if err != nil {
		return
	}
	defer conn.Close()
	var name string
	conn.QueryRowContext(context.Background(), "x").Scan(&name)
}

// The connection goes back to the pool with its statement.
func connectionStatement(db *sql.DB) { // likely: pool keeps the connection
	conn, err := db.Conn(context.Background())
	if err != nil {
		return
	}
	defer conn.Close()
	st, err := conn.PrepareContext(context.Background(), "x")
	if err != nil || work() != nil {
		return
	}
	st.Close()
}

func connectionNoPool(db *sql.DB) { // likely, released: pool keeps the connection
	db.SetMaxIdleConns(-1)
	conn, err := db.Conn(context.Background())
	if err != nil {
		return
	}
	defer func() { conn.Close() }()
	if _, err := conn.PrepareContext(context.Background(), "x"); err != nil {
		return
	}
}

func connectionOpen(db *sql.DB) {
	conn, err := db.Conn(context.Background())
	if err != nil {
		return
	}
	defer conn.Close()
	prepare(conn)
}

func prepare(conn *sql.Conn) error { // likely: pool keeps the connection
	st, err := conn.PrepareContext(context.Background(), "x")
	if err != nil {
		return err
	}
	if err := work(); err != nil {
		return err
	}
	return st.Close()
}

func connectionStatementClosed(db *sql.DB) { // none
	conn, err := db.Conn(context.Background())
	if err != nil {
		return
	}
	defer conn.Close()
	st, err := conn.PrepareContext(context.Background(), "x")
	if err != nil {
		return
	}
	defer st.Close()
	st.Exec()
}

func connectionDatabaseClosed(db *sql.DB) { // none
	defer db.Close()
	conn, err := db.Conn(context.Background())
	if err != nil {
		return
	}
	defer conn.Close()
	if _, err := conn.PrepareContext(context.Background(), "x"); err != nil {
		return
	}
}

func connectionHelperDatabaseClosed(db *sql.DB) { // likely, released
	defer func() { db.Close() }()
	conn, err := connect(context.Background(), db)
	if err != nil {
		return
	}
	defer conn.Close()
	if _, err := conn.PrepareContext(context.Background(), "x"); err != nil {
		return
	}
}

func connectionDiscarded(db *sql.DB) { // likely, released
	conn, err := db.Conn(context.Background())
	if err != nil {
		return
	}
	defer conn.Close()
	if _, err := conn.PrepareContext(context.Background(), "x"); err != nil {
		return
	}
	conn.Raw(func(any) error { return driver.ErrBadConn })
}

func rowsInSlice(db *sql.DB) { // proven
	var all []*sql.Rows
	for range 3 {
		rows, err := db.Query("x")
		if err != nil {
			return
		}
		all = append(all, rows)
	}
	println(len(all))
}

func statementsInSlice(db *sql.DB) { // none
	var all []*sql.Stmt
	defer func() {
		for _, st := range all {
			st.Close()
		}
	}()
	for range 3 {
		st, err := db.Prepare("x")
		if err != nil {
			return
		}
		all = append(all, st)
	}
}

// Next closes a result set after its last row.
func rowsInSliceRead(db *sql.DB) { // none
	var all []*sql.Rows
	for range 3 {
		if rows, err := db.Query("x"); err == nil {
			all = append(all, rows)
		}
	}
	for _, rows := range all {
		for rows.Next() {
		}
	}
}

func canceledInSlice(db *sql.DB) { // likely, released: The loop gets many
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var all []*sql.Rows
	for range 3 {
		if rows, err := db.QueryContext(ctx, "x"); err == nil {
			all = append(all, rows)
		}
	}
	println(len(all))
}

func otherDatabase(db *sql.DB) *sql.DB { return sql.OpenDB(new(noDatabase)) }

type noDatabase struct{}

func (*noDatabase) Connect(context.Context) (driver.Conn, error) { return nil, errors.New("no connection") }
func (*noDatabase) Driver() driver.Driver                        { return nil }

func otherClosed(db *sql.DB) { // likely: pool keeps the connection
	other := otherDatabase(db)
	conn, err := db.Conn(context.Background())
	if err != nil {
		return
	}
	defer conn.Close()
	if _, err := conn.PrepareContext(context.Background(), "x"); err != nil {
		return
	}
	other.Close()
}

func otherClosedDefer(db *sql.DB) { // likely: pool keeps the connection
	other := otherDatabase(db)
	defer other.Close()
	conn, err := db.Conn(context.Background())
	if err != nil {
		return
	}
	defer conn.Close()
	if _, err := conn.PrepareContext(context.Background(), "x"); err != nil {
		return
	}
}

func otherClosedLiteral(db *sql.DB) { // likely: pool keeps the connection
	other := otherDatabase(db)
	defer func() { other.Close() }()
	conn, err := db.Conn(context.Background())
	if err != nil {
		return
	}
	defer conn.Close()
	if _, err := conn.PrepareContext(context.Background(), "x"); err != nil {
		return
	}
}

func otherClosedHelper(db *sql.DB) { // likely
	other := otherDatabase(db)
	defer other.Close()
	conn, err := connect(context.Background(), db)
	if err != nil {
		return
	}
	defer conn.Close()
	if _, err := conn.PrepareContext(context.Background(), "x"); err != nil {
		return
	}
}

func databaseClosedLiteral(db *sql.DB) { // none
	defer func() { db.Close() }()
	conn, err := db.Conn(context.Background())
	if err != nil {
		return
	}
	defer conn.Close()
	if _, err := conn.PrepareContext(context.Background(), "x"); err != nil {
		return
	}
}

func rawNil(db *sql.DB) { // likely: pool keeps the connection
	conn, err := db.Conn(context.Background())
	if err != nil {
		return
	}
	defer conn.Close()
	if _, err := conn.PrepareContext(context.Background(), "x"); err != nil {
		return
	}
	conn.Raw(func(c any) error { _, _ = c.(driver.Pinger); return nil })
}

func rawError(db *sql.DB) { // likely
	conn, err := db.Conn(context.Background())
	if err != nil {
		return
	}
	defer conn.Close()
	if _, err := conn.PrepareContext(context.Background(), "x"); err != nil {
		return
	}
	conn.Raw(func(any) error { return work() })
}

func rawPanic(db *sql.DB) { // likely, released
	defer func() { recover() }()
	conn, err := db.Conn(context.Background())
	if err != nil {
		return
	}
	defer conn.Close()
	if _, err := conn.PrepareContext(context.Background(), "x"); err != nil {
		return
	}
	conn.Raw(func(any) error { panic("stop") })
}

func rawOther(db *sql.DB) { // likely: pool keeps the connection
	other, err := db.Conn(context.Background())
	if err != nil {
		return
	}
	defer other.Close()
	conn, err := db.Conn(context.Background())
	if err != nil {
		return
	}
	defer conn.Close()
	if _, err := conn.PrepareContext(context.Background(), "x"); err != nil {
		return
	}
	other.Raw(func(any) error { return driver.ErrBadConn })
}

func eitherClosed(db *sql.DB) { // likely
	other := otherDatabase(db)
	if os.Getenv("NO_SUCH_NAME") != "" {
		other = db
	}
	defer other.Close()
	conn, err := db.Conn(context.Background())
	if err != nil {
		return
	}
	defer conn.Close()
	if _, err := conn.PrepareContext(context.Background(), "x"); err != nil {
		return
	}
}

type holder struct{ db *sql.DB }

func fieldClosed(db *sql.DB) { (&holder{db}).use() }

func (h *holder) use() { // none by fieldClosed
	defer h.db.Close()
	conn, err := h.db.Conn(context.Background())
	if err != nil {
		return
	}
	defer conn.Close()
	if _, err := conn.PrepareContext(context.Background(), "x"); err != nil {
		return
	}
}

func noTimeCause(db *sql.DB) { // none
	ctx, cancel := context.WithTimeoutCause(context.Background(), 0, errors.New("late"))
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func negativeTime(db *sql.DB) { // none
	ctx, cancel := context.WithTimeout(context.Background(), -time.Second)
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func pastDeadline(db *sql.DB) { // none
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func pastDeadlineCause(db *sql.DB) { // none
	ctx, cancel := context.WithDeadlineCause(context.Background(), time.Now(), nil)
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func zeroDeadline(db *sql.DB) { // none
	ctx, cancel := context.WithDeadline(context.Background(), time.Time{})
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func someTime(db *sql.DB) { // proven
	ctx, cancel := context.WithTimeoutCause(context.Background(), time.Hour, nil)
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func laterDeadline(db *sql.DB) { // proven
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(time.Hour))
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func possiblyNoTime(db *sql.DB) { // likely, released: ended before the call
	limit := time.Hour
	if os.Getenv("NO_SUCH_NAME") == "" {
		limit = 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func negatedTime(db *sql.DB) { // likely, released: ended before the call
	limit, _ := time.ParseDuration("1h")
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-limit))
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func parsedTime(db *sql.DB) { // proven
	limit, _ := time.ParseDuration("1h")
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func limited(db *sql.DB, limit int) (*sql.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(limit)*time.Second)
	defer cancel()
	return db.Conn(ctx)
}

func limitedCaller(db *sql.DB) { // none
	conn, err := limited(db, 0)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func limitedTwo(db *sql.DB, limit time.Duration) (*sql.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	return db.Conn(ctx)
}

func limitedNone(db *sql.DB) { // likely, released: ended before the call
	conn, err := limitedTwo(db, 0)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func limitedHour(db *sql.DB) { // likely: ended before the call
	conn, err := limitedTwo(db, time.Hour)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func otherLimited(db *sql.DB) { // likely, released: ended before the call
	conn, err := dep.Limited(db, 0)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

// The test of the error does not end the context: a run with a live context exists.
func testedContext(db *sql.DB) { // proven
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if os.Getenv("NO_SUCH_NAME") == "" {
		if ctx.Err() != nil {
			println("ended")
		}
	}
	conn, err := db.Conn(ctx)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func literalClosesMaybe(db *sql.DB) { // likely
	defer func() {
		if os.Getenv("NO_SUCH_NAME") != "" {
			_ = db.Close()
		}
	}()
	conn, err := db.Conn(context.Background())
	if err != nil {
		return
	}
	defer conn.Close()
	if _, err := conn.PrepareContext(context.Background(), "x"); err != nil {
		return
	}
}

func literalClosesNotNil(db *sql.DB) { // none
	defer func() {
		if db != nil {
			_ = db.Close()
		}
	}()
	conn, err := db.Conn(context.Background())
	if err != nil {
		return
	}
	defer conn.Close()
	if _, err := conn.PrepareContext(context.Background(), "x"); err != nil {
		return
	}
}

func literalClosesBoth(db *sql.DB) { // none
	defer func() {
		if err := work(); err != nil {
			println("failed")
		}
		if err := db.Close(); err != nil {
			println("open")
		}
	}()
	conn, err := db.Conn(context.Background())
	if err != nil {
		return
	}
	defer conn.Close()
	if _, err := conn.PrepareContext(context.Background(), "x"); err != nil {
		return
	}
}

func nestedCloses(db *sql.DB) { // none
	defer func() {
		func() { defer db.Close() }()
	}()
	conn, err := db.Conn(context.Background())
	if err != nil {
		return
	}
	defer conn.Close()
	if _, err := conn.PrepareContext(context.Background(), "x"); err != nil {
		return
	}
}

func nestedClosesMaybe(db *sql.DB) { // likely
	defer func() {
		func() {
			if work() == nil {
				db.Close()
			}
		}()
	}()
	conn, err := db.Conn(context.Background())
	if err != nil {
		return
	}
	defer conn.Close()
	if _, err := conn.PrepareContext(context.Background(), "x"); err != nil {
		return
	}
}

func nestedMaybeCloses(db *sql.DB) { // likely
	defer func() {
		if work() == nil {
			func() { db.Close() }()
		}
	}()
	conn, err := db.Conn(context.Background())
	if err != nil {
		return
	}
	defer conn.Close()
	if _, err := conn.PrepareContext(context.Background(), "x"); err != nil {
		return
	}
}

func goCloses(db *sql.DB) { // likely
	defer func() { go func() { time.Sleep(time.Hour); db.Close() }() }()
	conn, err := db.Conn(context.Background())
	if err != nil {
		return
	}
	defer conn.Close()
	if _, err := conn.PrepareContext(context.Background(), "x"); err != nil {
		return
	}
}

// The close of the sql.Conn does not end the statement, and Raw is in a nested literal.
func rawNested(db *sql.DB) { // likely, released
	conn, err := db.Conn(context.Background())
	if err != nil {
		return
	}
	defer func() {
		func() { conn.Raw(func(any) error { return driver.ErrBadConn }) }()
		conn.Close()
	}()
	if _, err := conn.PrepareContext(context.Background(), "x"); err != nil {
		return
	}
}

func rawNestedMaybe(db *sql.DB) { // likely
	conn, err := db.Conn(context.Background())
	if err != nil {
		return
	}
	defer func() {
		if work() == nil {
			conn.Raw(func(any) error { return driver.ErrBadConn })
		}
		conn.Close()
	}()
	if _, err := conn.PrepareContext(context.Background(), "x"); err != nil {
		return
	}
}

func deadlineUTC(db *sql.DB) { // none
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().UTC())
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func deadlineTruncated(db *sql.DB) { // none
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Truncate(time.Second))
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func deadlineChain(db *sql.DB) { // none
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().In(time.UTC).Add(-time.Second).Local().Truncate(time.Hour).Add(0))
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func deadlineRounded(db *sql.DB) { // likely: ended before the call
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Round(2 * time.Hour))
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func deadlineDate(db *sql.DB) { // likely, released: ended before the call
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().AddDate(0, 0, -1))
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func deadlineLaterUTC(db *sql.DB) { // proven
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().UTC().Add(time.Hour).Local())
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func deadlineBackAgain(db *sql.DB) { // likely, released: ended before the call
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(time.Hour).Add(-2 * time.Hour))
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func deadlineLaterTruncated(db *sql.DB) { // likely: ended before the call
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(time.Hour).Truncate(time.Second))
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func deadlineAfterTruncated(db *sql.DB) { // likely, released: ended before the call
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Truncate(1000000 * time.Hour).Add(time.Second))
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}

func deadlineEither(db *sql.DB) { // likely, released: ended before the call
	end := time.Now()
	if os.Getenv("NO_SUCH_NAME") != "" {
		end = end.Add(time.Hour)
	}
	ctx, cancel := context.WithDeadline(context.Background(), end)
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil || work() != nil {
		return
	}
	conn.Close()
}
`

const sqlContextsDep = `package dep

import (
	"context"
	"database/sql"
	"time"
)

func Open(db *sql.DB) (*sql.Rows, error) { return db.Query("x") }

func Limited(db *sql.DB, limit time.Duration) (*sql.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	return db.Conn(ctx)
}

func Begin(db *sql.DB, ctx context.Context) (*sql.Tx, error) { return db.BeginTx(ctx, nil) }

func BeginSoon(db *sql.DB) (*sql.Tx, error) {
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(10*time.Millisecond, cancel)
	return db.BeginTx(ctx, nil)
}
`

// sqlContextRun prints the names of the functions that keep a result set, a transaction, a statement, or a connection of the pool.
const sqlContextRun = `package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"sync/atomic"
	"testing"
	"time"
)

type counter struct{ open atomic.Int32 }

func (c *counter) add() *resource {
	c.open.Add(1)
	return &resource{counter: c}
}

func (c *counter) Connect(context.Context) (driver.Conn, error) { return &conn{c: c}, nil }
func (c *counter) Driver() driver.Driver                        { return nil }

// conn is a connection. As on a real server, its end also ends its statements.
type conn struct {
	c     *counter
	stmts []stmt
}

func (c *conn) Prepare(string) (driver.Stmt, error) {
	s := stmt{c.c.add()}
	c.stmts = append(c.stmts, s)
	return s, nil
}

func (c *conn) Close() error {
	for _, s := range c.stmts {
		s.Close()
	}
	return nil
}

func (c *conn) Begin() (driver.Tx, error) { return tx{c.c.add()}, nil }
func (c *conn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) { return c.Begin() }

type resource struct {
	*counter
	closed atomic.Bool
}

func (r *resource) Close() error {
	if r.closed.CompareAndSwap(false, true) {
		r.open.Add(-1)
	}
	return nil
}

type tx struct{ *resource }

func (t tx) Commit() error   { return t.Close() }
func (t tx) Rollback() error { return t.Close() }

type stmt struct{ *resource }

func (stmt) NumInput() int                                { return 0 }
func (stmt) Exec([]driver.Value) (driver.Result, error)   { return nil, errors.New("no change") }
func (s stmt) Query([]driver.Value) (driver.Rows, error) { return rows{s.add()}, nil }

type rows struct{ *resource }

func (rows) Columns() []string         { return []string{"name"} }
func (rows) Next([]driver.Value) error { return io.EOF }

func TestOpen(t *testing.T) {
	for name, f := range functions {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := new(counter)
			db := sql.OpenDB(c)
			for range 5 {
				f(db)
			}
			for range 50 {
				if c.open.Load() == 0 && db.Stats().InUse == 0 {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			fmt.Print("\nKEEPS ", name, "\n") // one write, because println of a function can stop in the middle of a line
		})
	}
}
`

// TestContextsReleaseSQL compares the confidence of resource-leak with what really occurs when the context of a query or of a transaction ends.
func TestContextsReleaseSQL(t *testing.T) {
	t.Parallel()
	dir := clitest.WriteModule(t, map[string]string{"main.go": sqlContexts, "main_test.go": sqlContextRun, "dep/dep.go": sqlContextsDep})
	cmd := exec.Command("go", "test", "-count=1", "-vet=off", "-parallel=64", "-v", ".")
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	compareKept(t, sqlContexts, string(out), clitest.JSONReportIn(t, dir, "--enable=resource-leak", ".").Findings)
}
