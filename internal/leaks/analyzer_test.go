package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

func diagOnly(a *analysis.Analyzer) *analysis.Analyzer {
	cp := *a
	cp.FactTypes = nil
	return &cp
}

func TestGoroutineLeak(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p

import (
	"context"
	"time"
)

// --- Positives ---

func TimeoutLeak(ctx context.Context) (int, error) {
	ch := make(chan int)
	go func() {
		ch <- 42 // want ` + "`" + `blocks forever sending on unbuffered channel` + "`" + `
	}()
	select {
	case v := <-ch:
		return v, nil
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func EarlyReturnLeak(fail bool) int {
	ch := make(chan int)
	go func() {
		ch <- 1 // want ` + "`" + `blocks forever sending on unbuffered channel` + "`" + `
	}()
	if fail {
		return -1
	}
	return <-ch
}

func EarlyGuardBeforeLeak(ctx context.Context, err error) int {
	if err != nil {
		return -1
	}
	ch := make(chan int)
	go func() {
		ch <- 1 // want ` + "`" + `blocks forever sending on unbuffered channel` + "`" + `
	}()
	select {
	case v := <-ch:
		return v
	case <-ctx.Done():
		return 0
	}
}

func ParamChanLeak(ctx context.Context) error {
	ch := make(chan error)
	go func(c chan error) {
		c <- nil // want ` + "`" + `blocks forever sending on unbuffered channel` + "`" + `
	}(ch)
	select {
	case err := <-ch:
		return err
	case <-time.After(time.Second):
		return context.DeadlineExceeded
	}
}

// --- Negatives (safe patterns) ---

func SafeBufferedChan(ctx context.Context) (int, error) {
	ch := make(chan int, 1)
	go func() {
		ch <- 42
	}()
	select {
	case v := <-ch:
		return v, nil
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func SafeSelectInGoroutine(ctx context.Context) (int, error) {
	ch := make(chan int)
	go func() {
		select {
		case ch <- 42:
		case <-ctx.Done():
		}
	}()
	select {
	case v := <-ch:
		return v, nil
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func SafeAlwaysReceives() int {
	ch := make(chan int)
	go func() {
		ch <- 42
	}()
	return <-ch
}

func SafeSingleCaseSelect() int {
	ch := make(chan int)
	go func() {
		ch <- 42
	}()
	select {
	case v := <-ch:
		return v
	}
}

func SafeCorrelatedBranch(cond bool) {
	ch := make(chan int)
	go func() {
		if cond {
			ch <- 1
		}
	}()
	if cond {
		<-ch
	}
}

func SafeFanOutFanIn(items []int) {
	ch := make(chan int)
	for _, x := range items {
		go func(v int) {
			ch <- v
		}(x)
	}
	for range items {
		<-ch
	}
}

func SafeEscapedChan() chan int {
	ch := make(chan int)
	go func() {
		ch <- 1
	}()
	return ch
}

type sink struct{ c chan int }

func drainChan(ch chan int) { <-ch }

func SafeChanEscapesInsideGoroutine(s *sink, fail bool) int {
	ch1 := make(chan int)
	go func() {
		go func() { <-ch1 }()
		ch1 <- 1
	}()
	ch2 := make(chan int)
	go func() {
		go drainChan(ch2)
		ch2 <- 1
	}()
	ch3 := make(chan int)
	go func() {
		s.c = ch3
		ch3 <- 1
	}()
	if fail {
		return -1
	}
	return <-ch1 + <-ch2 + <-ch3
}

func SafeCounterLoopSelect() (int, int) {
	a := make(chan int)
	b := make(chan int)
	go func() { a <- 1 }()
	go func() { b <- 2 }()
	var x, y int
	for i := 0; i < 2; i++ {
		select {
		case x = <-a:
		case y = <-b:
		}
	}
	return x, y
}

func SafeCorrelatedAsyncBranches(async bool) int {
	ch := make(chan int)
	if async {
		go func() { ch <- 1 }()
	}
	if async {
		return <-ch
	}
	return 0
}

type cfg struct{ async bool }

func SafeCorrelatedStructuralConditions(s *cfg, n int, p *int) int {
	ch1 := make(chan int)
	if s.async {
		go func() { ch1 <- 1 }()
	}
	if s.async {
		<-ch1
	}
	ch2 := make(chan int)
	if n > 0 {
		go func() { ch2 <- 2 }()
	}
	if n > 0 {
		<-ch2
	}
	ch3 := make(chan int)
	if p != nil {
		go func() { ch3 <- 3 }()
	}
	if p != nil {
		return <-ch3
	}
	return 0
}

func SafeCorrelatedLenAndMap(items []int, m map[string]bool) {
	ch1 := make(chan int)
	if len(items) > 0 {
		go func() { ch1 <- 1 }()
	}
	if len(items) > 0 {
		<-ch1
	}
	ch2 := make(chan int)
	if m["a"] {
		go func() { ch2 <- 2 }()
	}
	if m["a"] {
		<-ch2
	}
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{
		Rules: map[string]bool{report.RuleGoroutineLeak: true},
	})
	analyzertest.Run(t, dir, diagOnly(a), "p")
}

func TestHTTPBodyLeak(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
)

// --- Positives ---

func MissingClose(url string) ([]byte, error) {
	resp, err := http.Get(url) // want ` + "`" + `HTTP response body from .* is not closed` + "`" + `
	if err != nil {
		return nil, err
	}
	return io.ReadAll(resp.Body)
}

func EarlyReturnBeforeDeferClose(url string) ([]byte, error) {
	resp, err := http.Get(url) // want ` + "`" + `HTTP response body from .* is not closed` + "`" + `
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

func DiscardedResp(c *http.Client, req *http.Request) error {
	_, err := c.Do(req) // want ` + "`" + `HTTP response body from .* is not closed` + "`" + `
	return err
}

func DecodeWithoutClose(url string) (any, error) {
	resp, err := http.Get(url) // want ` + "`" + `HTTP response body from .* is not closed` + "`" + `
	if err != nil {
		return nil, err
	}
	var out any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

// --- Negatives (safe patterns) ---

func SafeDeferClose(url string) ([]byte, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}

func SafeNamedReturnErr(url string) (data []byte, err error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

func SafeDirectClose(url string) ([]byte, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	b, readErr := io.ReadAll(resp.Body)
	resp.Body.Close()
	return b, readErr
}

func SafeDeferClosureClose(url string) ([]byte, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()
	return io.ReadAll(resp.Body)
}

func SafeReturnedResp(url string) (*http.Response, error) {
	return http.Get(url)
}

func consumeResp(r *http.Response) {
	_ = r.Body.Close()
}

func SafePassedToHelper(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	consumeResp(resp)
	return nil
}

func SafeBodyNilGuard(url string) ([]byte, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	if resp != nil && resp.Body != nil {
		defer resp.Body.Close()
		return io.ReadAll(resp.Body)
	}
	return nil, nil
}

func SafeBodyNoBodyGuard(url string) ([]byte, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	if resp.Body != http.NoBody {
		defer resp.Body.Close()
		return io.ReadAll(resp.Body)
	}
	return nil, nil
}

func SafeHeadRequests(ctx context.Context, c *http.Client, url string) error {
	if _, err := http.Head(url); err != nil {
		return err
	}
	if _, err := c.Head(url); err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodHead, url, nil)
	if err != nil {
		return err
	}
	_, err = c.Do(req.WithContext(ctx))
	if err != nil {
		return err
	}
	_, err = c.Do(req.Clone(ctx))
	return err
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func SafeWrappedHead(c *http.Client, url string) error {
	_, err := c.Do(must(http.NewRequest("HEAD", url, nil)))
	return err
}

func newRequest(method string, options ...string) (*http.Request, error) {
	return http.NewRequest(method, "http://example.com", nil)
}

func SafeHelperHead(c *http.Client) error {
	req, err := newRequest("HEAD")
	if err != nil {
		return err
	}
	_, err = c.Do(req)
	return err
}

func refRequest(url, ref string) (*http.Request, error) {
	return http.NewRequest("GET", url+"/"+ref, nil)
}

// HEAD is the name of a git reference here.
func LeakHeadReference(c *http.Client, url string) error {
	req, err := refRequest(url, "HEAD")
	if err != nil {
		return err
	}
	_, err = c.Do(req) // want "HTTP response body from .* is not closed"
	return err
}

func SafeAssignedHead(c *http.Client, url string) error {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return err
	}
	req.Method = http.MethodHead
	_, err = c.Do(req)
	return err
}

func LeakWrappedGet(c *http.Client, url string) error {
	_, err := c.Do(must(http.NewRequest("GET", url, nil))) // want ` + "`" + `HTTP response body` + "`" + `
	return err
}

type pipeConn struct{ net.Conn }

func SafeOwnConnection(req *http.Request) error {
	t := &http.Transport{Dial: func(string, string) (net.Conn, error) { return &pipeConn{}, nil }}
	_, err := t.RoundTrip(req)
	return err
}

func LeakCustomDialer(req *http.Request) error {
	t := &http.Transport{Dial: func(_, addr string) (net.Conn, error) { return net.Dial("tcp", addr) }}
	_, err := t.RoundTrip(req) // want ` + "`" + `HTTP response body` + "`" + `
	return err
}

func isFailed(err error) bool { return err != nil }

func SafeErrorChecks(url string) error {
	resp, err := http.Get(url)
	if errors.Is(err, context.Canceled) {
		return nil
	}
	if os.IsTimeout(err) {
		return err
	}
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return nil
}

func SafeHelperErrorCheck(url string) error {
	resp, err := http.Get(url)
	if isFailed(err) {
		return err
	}
	defer resp.Body.Close()
	return nil
}

func SafeHTTPWrappedErrorCheck(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func LeakHTTPBoolPhiLoopAfterCall(url string) error {
	resp, err := http.Get(url) // want "HTTP response body"
	first := true
	for {
		if err != nil {
			return err
		}
		if first && resp.StatusCode == 500 {
			return io.EOF
		}
		if !first {
			return resp.Body.Close()
		}
		first = false
	}
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{
		Rules: map[string]bool{report.RuleHTTPBodyLeak: true},
	})
	analyzertest.Run(t, dir, diagOnly(a), "p")
}

func TestDeferInLoop(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p

import (
	"bufio"
	"context"
	"database/sql"
	"io"
)

// --- Positives ---

func UnboundedForDefer(open func() (io.Closer, error)) error {
	for {
		c, err := open()
		if err != nil {
			return err
		}
		defer c.Close() // want ` + "`" + `defer at .* is inside an unbounded loop` + "`" + `
	}
}

func RangeChanDefer(ch <-chan io.Closer) {
	for c := range ch {
		defer c.Close() // want ` + "`" + `defer at .* is inside an unbounded loop` + "`" + `
	}
}

func DeferAfterInnerRangeLoop(items []int, open func() (io.Closer, error)) error {
	for {
		for _, v := range items {
			_ = v
		}
		c, err := open()
		if err != nil {
			return err
		}
		defer c.Close() // want ` + "`" + `defer at .* is inside an unbounded loop` + "`" + `
	}
}

func ContextCancelInUnboundedLoop(ctx context.Context) error {
	for {
		sub, cancel := context.WithCancel(ctx)
		defer cancel() // want ` + "`" + `defer at .* is inside an unbounded loop` + "`" + `
		select {
		case <-sub.Done():
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func SQLRowsNextDefer(rows *sql.Rows, open func() (io.Closer, error)) error {
	for rows.Next() {
		c, err := open()
		if err != nil {
			return err
		}
		defer c.Close() // want ` + "`" + `defer at .* is inside an unbounded loop` + "`" + `
	}
	return rows.Err()
}

func BufioScannerScanDefer(sc *bufio.Scanner, open func(string) (io.Closer, error)) error {
	for sc.Scan() {
		c, err := open(sc.Text())
		if err != nil {
			return err
		}
		defer c.Close() // want ` + "`" + `defer at .* is inside an unbounded loop` + "`" + `
	}
	return sc.Err()
}

func ContextErrNilDefer(ctx context.Context, open func() (io.Closer, error)) error {
	for ctx.Err() == nil {
		c, err := open()
		if err != nil {
			return err
		}
		defer c.Close() // want ` + "`" + `defer at .* is inside an unbounded loop` + "`" + `
	}
	return ctx.Err()
}

// --- Negatives (safe patterns) ---

func SafeSQLRowsNextBreaksAfterDefer(rows *sql.Rows, open func() (io.Closer, error)) error {
	for rows.Next() {
		c, err := open()
		if err != nil {
			continue
		}
		defer c.Close()
		break
	}
	return rows.Err()
}

func SafeBufioScannerInClosure(sc *bufio.Scanner, open func(string) (io.Closer, error)) error {
	for sc.Scan() {
		if err := func() error {
			c, err := open(sc.Text())
			if err != nil {
				return err
			}
			defer c.Close()
			return nil
		}(); err != nil {
			return err
		}
	}
	return sc.Err()
}

func SafeSQLRowsNextConditionalDefer(rows *sql.Rows, cleanup func()) {
	once := false
	for rows.Next() {
		if !once {
			once = true
			defer cleanup()
		}
	}
}

func SafeAlwaysBrokenInnerRowsInForTrue(rows *sql.Rows, cleanup func()) {
	for true {
		for rows.Next() {
			defer cleanup()
			break
		}
	}
}

func ContextErrNilReversedDefer(ctx context.Context, cleanup func()) {
	for nil == ctx.Err() {
		defer cleanup() // want ` + "`" + `defer at .* is inside an unbounded loop` + "`" + `
	}
}

type embeddedRows struct{ *sql.Rows }

func EmbeddedRowsDefer(r embeddedRows, cleanup func()) {
	for r.Next() {
		defer cleanup() // want ` + "`" + `defer at .* is inside an unbounded loop` + "`" + `
	}
}

type customRows struct{ *sql.Rows }

func (customRows) Next() bool { return false }

func SafeOverriddenNextDefer(r customRows, cleanup func()) {
	for r.Next() {
		defer cleanup()
	}
}

func OuterCounterReassignedInFor(cleanup func()) int {
	n := 0
	for {
		defer cleanup() // want ` + "`" + `defer at .* is inside an unbounded loop` + "`" + `
		n++
	}
}

func OuterCounterReassignedInRowsNext(rows *sql.Rows, cleanup func()) int {
	n := 0
	for rows.Next() {
		defer cleanup() // want ` + "`" + `defer at .* is inside an unbounded loop` + "`" + `
		n++
	}
	return n
}

func OuterErrReassignedInCtxLoop(ctx context.Context, open func() (io.Closer, error)) error {
	var lastErr error
	for ctx.Err() == nil {
		c, err := open()
		if err != nil {
			lastErr = err
			continue
		}
		defer c.Close() // want ` + "`" + `defer at .* is inside an unbounded loop` + "`" + `
	}
	return lastErr
}

func OuterCounterNoBreakInRowsNext(rows *sql.Rows, cleanup func()) int {
	n := 0
	for rows.Next() {
		defer cleanup() // want ` + "`" + `defer at .* is inside an unbounded loop` + "`" + `
		n++
		if n == 1 {
			println(n)
		}
	}
	return n
}

func SafeOnceBoolFlagInRowsNext(rows *sql.Rows, cleanup func()) {
	first := true
	for rows.Next() {
		if !first {
			continue
		}
		first = false
		defer cleanup()
	}
}

func SafeOnceBoolFlagFalseStart(cleanup func()) {
	done := false
	for {
		if done {
			continue
		}
		done = true
		defer cleanup()
	}
}

func SafeCounterBreakOneInRowsNext(rows *sql.Rows, cleanup func()) {
	n := 0
	for rows.Next() {
		defer cleanup()
		n++
		if n == 1 {
			break
		}
	}
}

func SafeRetryLoopCounterBreak(cleanup func()) {
	retries := 0
	for {
		defer cleanup()
		retries++
		if retries >= 3 {
			break
		}
	}
}

func SafeRetryLoopCountdownBreak(cleanup func()) {
	left := 3
	for {
		defer cleanup()
		left--
		if left <= 0 {
			break
		}
	}
}

func SafeRetryParamLimit(max int, cleanup func(), try func() error) error {
	n := 0
	for {
		defer cleanup()
		if err := try(); err == nil {
			return nil
		}
		n++
		if n >= max {
			return context.Canceled
		}
	}
}

func SafeRetryCountdownParam(retries int, cleanup func(), try func() error) error {
	for {
		defer cleanup()
		if err := try(); err == nil {
			return nil
		}
		retries--
		if retries == 0 {
			return context.Canceled
		}
	}
}

type retryCfg struct{ max int }

func SafeRetryFieldLimit(cfg *retryCfg, cleanup func(), try func() error) error {
	attempt := 0
	for {
		defer cleanup()
		if err := try(); err == nil {
			return nil
		}
		attempt++
		if attempt >= cfg.max {
			return context.Canceled
		}
	}
}

func SafeRetryTwoBranchCountdown(retries int, cleanup func(), try func() int) {
	for {
		defer cleanup()
		switch try() {
		case 0:
			return
		case 1:
			if retries <= 0 {
				return
			}
			retries--
		default:
			if retries <= 0 {
				return
			}
			retries--
		}
	}
}

func SafeRetryOnceFlagAfterDefer(cleanup func(), try func() error) error {
	tried := false
	for {
		defer cleanup()
		err := try()
		if err == nil || tried {
			return err
		}
		tried = true
	}
}

func SafeNestedBrokenLoopRetryOnce(cleanup func()) {
	done := false
	for {
		for {
			defer cleanup()
			break
		}
		if done {
			return
		}
		done = true
	}
}

func SafeOneTimeGuards(rows *sql.Rows, cleanup func()) {
	n := 0
	for rows.Next() {
		if n > 0 {
			continue
		}
		n++
		defer cleanup()
	}
	st := 0
	for rows.Next() {
		if st != 0 {
			continue
		}
		st = 1
		defer cleanup()
	}
	var last *int
	for rows.Next() {
		if last != nil {
			continue
		}
		last = new(int)
		defer cleanup()
	}
	hdr := ""
	for rows.Next() {
		if hdr != "" {
			continue
		}
		hdr = "x"
		defer cleanup()
	}
}

// --- Positives for unsound counter/flag edge cases ---

func UnchangedCounterStillLeaks(rows *sql.Rows, cleanup func(), try func() error) error {
	errs := 0
	for rows.Next() {
		if errs >= 3 {
			return context.Canceled
		}
		defer cleanup() // want ` + "`" + `defer at .* is inside an unbounded loop` + "`" + `
		if err := try(); err != nil {
			errs++
			continue
		}
		println("ok")
	}
	return nil
}

func WrongDirectionCounterLeaks(cleanup func()) {
	n := 0
	for {
		defer cleanup() // want ` + "`" + `defer at .* is inside an unbounded loop` + "`" + `
		n++
		if n < 0 {
			return
		}
	}
}

func StepTwoEqualityLeaks(cleanup func()) {
	n := 0
	for {
		defer cleanup() // want ` + "`" + `defer at .* is inside an unbounded loop` + "`" + `
		n += 2
		if n == 3 {
			return
		}
	}
}

func HugeTripCountLeaks(cleanup func()) {
	n := 0
	for {
		defer cleanup() // want ` + "`" + `defer at .* is inside an unbounded loop` + "`" + `
		n++
		if n == 10000000 {
			break
		}
	}
}

func ResetBoolFlagLeaks(rows *sql.Rows, cleanup func()) {
	first := true
	for rows.Next() {
		if !first {
			first = true
			continue
		}
		first = false
		defer cleanup() // want ` + "`" + `defer at .* is inside an unbounded loop` + "`" + `
	}
}

func RetryOnceEarlyContinueResetLeaks(rows *sql.Rows, skip func() bool, cleanup func()) {
	tried := false
	for rows.Next() {
		if skip() {
			tried = false
			continue
		}
		defer cleanup() // want ` + "`" + `defer at .* is inside an unbounded loop` + "`" + `
		if tried {
			return
		}
		tried = true
	}
}

var maxRetriesGlobal = 3

func SafeRetryGlobalLimit(cleanup func(), try func() error) error {
	n := 0
	for {
		defer cleanup()
		if err := try(); err == nil {
			return nil
		}
		n++
		if n >= maxRetriesGlobal {
			return context.Canceled
		}
	}
}

func SafeRetryClosureCapturedLimit(max int, cleanup func(), try func() error) func() error {
	return func() error {
		n := 0
		for {
			defer cleanup()
			if err := try(); err == nil {
				return nil
			}
			n++
			if n >= max {
				return context.Canceled
			}
		}
	}
}

func SafeRetryLenHostsLimit(hosts []string, cleanup func(), try func(string) error) error {
	i := 0
	for {
		if i >= len(hosts) {
			return context.Canceled
		}
		defer cleanup()
		if err := try(hosts[i]); err == nil {
			return nil
		}
		i++
	}
}

func SafeRetryBinOpAndStepAhead(max int, cleanup func(), try func() error) error {
	n := 0
	for {
		defer cleanup()
		if err := try(); err == nil {
			return nil
		}
		if n+1 >= max-1 {
			return context.Canceled
		}
		n++
	}
}

type nestedRetryCfg struct{ in retryCfg }

func SafeRetryNestedStructLimit(c *nestedRetryCfg, cleanup func(), try func() error) error {
	n := 0
	for {
		defer cleanup()
		if err := try(); err == nil {
			return nil
		}
		n++
		if n >= c.in.max {
			return context.Canceled
		}
	}
}

func EqualityExitSkippedByContinueLeaks(skip func() bool, cleanup func()) {
	n := 0
	for {
		if skip() {
			n++
			continue
		}
		defer cleanup() // want ` + "`" + `defer at .* is inside an unbounded loop` + "`" + `
		n++
		if n == 3 {
			return
		}
	}
}

func SafeBoundedSliceLoop(items []io.Closer) {
	for _, c := range items {
		defer c.Close()
	}
}

func SafeDeferInClosurePerIteration(ch <-chan io.Closer) {
	for c := range ch {
		func() {
			defer c.Close()
		}()
	}
}

func SafeDeferBeforeImmediateReturn(open func() (io.Closer, error)) error {
	for {
		c, err := open()
		if err != nil {
			continue
		}
		defer c.Close()
		return nil
	}
}

func SafeConditionalStateMachineDefer(ch <-chan int, cleanup func()) {
	init := false
	for range ch {
		if !init {
			init = true
			defer cleanup()
		}
	}
}

func SafeInnerForBreaksInOuterLoop(cleanup func(), items []int) {
	for i := 0; i < 3; i++ {
		for {
			defer cleanup()
			break
		}
	}
	for range items {
		for {
			defer cleanup()
			break
		}
	}
	for range 3 {
		for {
			defer cleanup()
			break
		}
	}
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{
		Rules: map[string]bool{report.RuleDeferInLoop: true},
	})
	analyzertest.Run(t, dir, diagOnly(a), "p")
}

func TestDeferInLoopConstTrueAndJSON(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p

import (
	"encoding/json"
	"io"
)

func LeakForTrue(open func() (io.Closer, error)) error {
	for true {
		c, err := open()
		if err != nil {
			return err
		}
		defer c.Close() // want "defer at .* is inside an unbounded loop"
	}
	return nil
}

func LeakForConstTrue(open func() (io.Closer, error)) error {
	const always = true
	for always {
		c, err := open()
		if err != nil {
			return err
		}
		defer c.Close() // want "defer at .* is inside an unbounded loop"
	}
	return nil
}

func LeakJSONDecoderMore(dec *json.Decoder, open func() (io.Closer, error)) error {
	for dec.More() {
		var v any
		if err := dec.Decode(&v); err != nil {
			return err
		}
		c, err := open()
		if err != nil {
			return err
		}
		defer c.Close() // want "defer at .* is inside an unbounded loop"
	}
	return nil
}

func SafeForTrueImmediateReturn(open func() (io.Closer, error)) error {
	for true {
		c, err := open()
		if err != nil {
			continue
		}
		defer c.Close()
		return nil
	}
	return nil
}

func SafeShadowedTrueVar(cond bool, open func() (io.Closer, error)) error {
	true := cond
	for true {
		c, err := open()
		if err != nil {
			return err
		}
		defer c.Close()
		true = false
	}
	return nil
}

func SafeJSONDecoderMoreSingleBreak(dec *json.Decoder, open func() (io.Closer, error)) error {
	for dec.More() {
		c, err := open()
		if err != nil {
			return err
		}
		defer c.Close()
		break
	}
	return nil
}

func SafeForTrueConstBreak(open func() (io.Closer, error)) error {
	for true {
		c, err := open()
		if err != nil {
			return err
		}
		defer c.Close()
		if true {
			break
		}
	}
	return nil
}

func SafeJSONDecoderMoreConstBreak(dec *json.Decoder, open func() (io.Closer, error)) error {
	for dec.More() {
		c, err := open()
		if err != nil {
			return err
		}
		defer c.Close()
		if true {
			break
		}
	}
	return nil
}

func LeakJSONDecoderInit(r io.Reader, open func() (io.Closer, error)) error {
	for dec := json.NewDecoder(r); dec.More(); {
		var v any
		if err := dec.Decode(&v); err != nil {
			return err
		}
		c, err := open()
		if err != nil {
			return err
		}
		defer c.Close() // want "defer at .* is inside an unbounded loop"
	}
	return nil
}

func SafeBoundedOuterForTrueInnerBreak(cleanup func()) {
	for i := 0; i < 3; i++ {
		for true {
			defer cleanup()
			break
		}
	}
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{
		Rules: map[string]bool{report.RuleDeferInLoop: true},
	})
	analyzertest.Run(t, dir, diagOnly(a), "p")
}

func TestMultiSenderAndBufferedGoroutineLeak(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p

import (
	"context"
	"errors"
)

func workA() error { return errors.New("a") }
func workB() error { return nil }

func TwoSendersUnbufferedEarlyReturn() error {
	ch := make(chan error)
	go func() { ch <- workA() }()
	go func() { ch <- workB() }() // want "blocks forever sending on unbuffered channel"
	if err := <-ch; err != nil {
		return err
	}
	return <-ch
}

func TwoSendersCap1Timeout(ctx context.Context) error {
	ch := make(chan error, 1)
	go func() { ch <- workA() }()
	go func() { ch <- workB() }() // want "blocks forever sending on channel \\(cap 1\\)"
	select {
	case err := <-ch:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func SafeTwoSendersCap1OneReceive() error {
	ch := make(chan error, 1)
	go func() { ch <- workA() }()
	go func() { ch <- workB() }()
	if err := <-ch; err != nil {
		return err
	}
	return <-ch
}

func SafeTwoSendersCap2Timeout(ctx context.Context) error {
	ch := make(chan error, 2)
	go func() { ch <- workA() }()
	go func() { ch <- workB() }()
	select {
	case err := <-ch:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func SingleSenderTwoSendsCap1(ctx context.Context) error {
	ch := make(chan error, 1)
	go func() {
		ch <- workA()
		ch <- workB() // want "blocks forever sending on channel \\(cap 1\\)"
	}()
	select {
	case err := <-ch:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func SafeSingleSenderTwoSendsCap1OneRecv() error {
	ch := make(chan error, 1)
	go func() {
		ch <- workA()
		ch <- workB()
	}()
	if err := <-ch; err != nil {
		return err
	}
	return <-ch
}

func SafeConditionalSecondSenderCap1(both bool, ctx context.Context) error {
	ch := make(chan error, 1)
	go func() { ch <- workA() }()
	if both {
		go func() { ch <- workB() }()
	}
	select {
	case err := <-ch:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func StuckSingleCaseSelectReceiver(bad bool) error {
	ch := make(chan struct{})
	go func() {
		select {
		case <-ch: // want "waits forever for the channel"
		}
	}()
	if bad {
		return errors.New("fail")
	}
	close(ch)
	return nil
}

func SafeSingleCaseSelectReceiverDeferredClose(bad bool) error {
	ch := make(chan struct{})
	defer close(ch)
	go func() {
		select {
		case <-ch:
		}
	}()
	if bad {
		return errors.New("fail")
	}
	return nil
}

// S1: conditional go with two sends on unbuffered channel still reported on first send (S4).
func ConditionalGoTwoSendsUnbuffered(cond bool) {
	ch := make(chan error)
	if cond {
		go func() {
			ch <- workA() // want "blocks forever sending on unbuffered channel"
			ch <- workB()
		}()
	}
}

// S2: correlated receives in complementary branches must stay silent.
func SafeCorrelatedReceivesComplementary(cancel func()) error {
	ch := make(chan error)
	go func() { ch <- workA() }()
	go func() { ch <- workB() }()
	err := <-ch
	if err != nil {
		cancel()
		<-ch
	}
	if err == nil {
		err = <-ch
	}
	return err
}

func SafeCorrelatedReceivesPhiFlag(ctx context.Context) {
	ch := make(chan error)
	go func() { ch <- workA() }()
	go func() { ch <- workB() }()
	got := false
	select {
	case <-ch:
		got = true
	case <-ctx.Done():
	}
	if !got {
		<-ch
	}
	<-ch
}

// S3: completion channel closed after sends proves both sends completed.
func SafeCompletionChannelAfterSends() error {
	ch := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		ch <- workA()
		ch <- workB()
		close(done)
	}()
	select {
	case err := <-ch:
		return err
	case <-done:
		return nil
	}
}

// Parameter worker spawned twice on cap 1 with nonblocking select default.
func paramWorker(ch chan error) {
	ch <- workA() // want "blocks forever sending on channel \\(cap 1\\)"
}

func TwoParamWorkersNonblockingSelect() error {
	ch := make(chan error, 1)
	go paramWorker(ch)
	go paramWorker(ch)
	select {
	case err := <-ch:
		return err
	default:
		return nil
	}
}

// Non-constant capacity must stay silent.
func SafeNonConstantCap(n int) {
	ch := make(chan error, n)
	go func() { ch <- workA() }()
	go func() { ch <- workB() }()
}
`,
		"mainpkg/main.go": `package main

import (
	"errors"
	"fmt"
)

func workA() error { return errors.New("a") }
func workB() error { return nil }

// B1: main.main exits the process, so wait-for-first-error does not leak.
func main() {
	errc := make(chan error)
	go func() { errc <- workA() }()
	go func() { errc <- workB() }()
	fmt.Println("exit", <-errc)
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{
		Rules: map[string]bool{report.RuleGoroutineLeak: true},
	})
	analyzertest.Run(t, dir, diagOnly(a), "p", "mainpkg")
}

func TestRoundTripperHTTPBodyLeak(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p

import (
	"io"
	"net"
	"net/http"
)

func LeakRoundTripper(rt http.RoundTripper, req *http.Request) (int, error) {
	resp, err := rt.RoundTrip(req) // want "HTTP response body from .* is not closed"
	if err != nil {
		return 0, err
	}
	return resp.StatusCode, nil
}

func LeakDefaultTransport(req *http.Request) ([]byte, error) {
	resp, err := http.DefaultTransport.RoundTrip(req) // want "HTTP response body from .* is not closed"
	if err != nil {
		return nil, err
	}
	return io.ReadAll(resp.Body)
}

func SafeRoundTripperClosed(rt http.RoundTripper, req *http.Request) (int, error) {
	resp, err := rt.RoundTrip(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}

func SafeRoundTripperMiddleware(rt http.RoundTripper, req *http.Request) (*http.Response, error) {
	resp, err := rt.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	return resp, nil
}

func SafeRoundTripperHead(rt http.RoundTripper, url string) (int, error) {
	req, err := http.NewRequest(http.MethodHead, url, nil)
	if err != nil {
		return 0, err
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		return 0, err
	}
	return resp.StatusCode, nil
}

type fakeConn struct{ net.Conn }
type fakeRT struct{}

func (fakeRT) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
}

func newFakeRT() http.RoundTripper { return &fakeRT{} }

func SafeRoundTripperOwnFakeValue(req *http.Request) (int, error) {
	var rt http.RoundTripper = fakeRT{}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		return 0, err
	}
	return resp.StatusCode, nil
}

func SafeRoundTripperOwnFakePtr(req *http.Request) (int, error) {
	var rt http.RoundTripper = &fakeRT{}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		return 0, err
	}
	return resp.StatusCode, nil
}

func SafeRoundTripperOwnConstructor(req *http.Request) (int, error) {
	resp, err := newFakeRT().RoundTrip(req)
	if err != nil {
		return 0, err
	}
	return resp.StatusCode, nil
}

func SafeRoundTripperOwnDialTransport(req *http.Request) (int, error) {
	var rt http.RoundTripper = &http.Transport{
		Dial: func(network, addr string) (net.Conn, error) {
			return &fakeConn{}, nil
		},
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		return 0, err
	}
	return resp.StatusCode, nil
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{
		Rules: map[string]bool{report.RuleHTTPBodyLeak: true},
	})
	analyzertest.Run(t, dir, diagOnly(a), "p")
}

func TestGoroutineLeakDeferredSend(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p

import (
	"context"
	"os"
)

func doWork() {}

func sendDone(ch chan struct{}) {
	ch <- struct{}{} // want "goroutine started at .* blocks forever"
}

// --- Positives ---

func LeakDeferClosureSend(ctx context.Context) error {
	ch := make(chan struct{})
	go func() {
		defer func() {
			ch <- struct{}{} // want "goroutine started at .* blocks forever"
		}()
		doWork()
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-ch:
		return nil
	}
}

func LeakDeferHelperSend(ctx context.Context) error {
	ch := make(chan struct{})
	go func() {
		defer sendDone(ch)
		doWork()
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-ch:
		return nil
	}
}

func LeakDeferCloseWithSend(ctx context.Context) error {
	ch := make(chan int)
	go func() {
		defer close(ch)
		ch <- 1 // want "goroutine started at .* blocks forever"
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-ch:
		return nil
	}
}

func LeakDirectPlusDeferSendBufferedOne(ctx context.Context) error {
	ch := make(chan int, 1)
	go func() {
		defer func() {
			ch <- 2 // want "goroutine started at .* blocks forever"
		}()
		ch <- 1
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-ch:
		<-ch
		return nil
	}
}

func LeakBufferedDeferCloseSameChan(ctx context.Context) error {
	ch := make(chan int, 1)
	go func() {
		defer close(ch)
		ch <- 1
		ch <- 2 // want "goroutine started at .* blocks forever"
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-ch:
		return nil
	}
}

func LeakDeferSendBeforeDeferCloseDone(ctx context.Context) error {
	ch := make(chan int, 1)
	done := make(chan struct{})
	go func() {
		defer func() {
			ch <- 2 // want "goroutine started at .* blocks forever"
		}()
		defer close(done)
		ch <- 1
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-done:
		return nil
	case <-ch:
		return nil
	}
}

// Under LIFO order, the second-registered defer executes first (blocking on unbuffered ch).
func LeakTwoDeferredSendsUnbufferedLIFO(ctx context.Context) error {
	ch := make(chan int)
	go func() {
		defer func() {
			ch <- 1
		}()
		defer func() {
			ch <- 2 // want "goroutine started at .* blocks forever"
		}()
		doWork()
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-ch:
		return nil
	}
}

// Under LIFO order with cap 1, ch <- 2 fills the buffer and ch <- 1 blocks.
func LeakTwoDeferredSendsBufferedOneLIFO(ctx context.Context) error {
	ch := make(chan int, 1)
	go func() {
		defer func() {
			ch <- 1 // want "goroutine started at .* blocks forever"
		}()
		defer func() {
			ch <- 2
		}()
		doWork()
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-ch:
		return nil
	}
}

// --- Negatives ---

func SafeDeferCloseDoneBeforeDeferSend() {
	ch := make(chan int)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			ch <- 1
		}()
		doWork()
	}()
	select {
	case <-ch:
	case <-done:
	}
}

func SafeDeferClosureCompletionSend() {
	ch := make(chan int, 1)
	done := make(chan int, 1)
	go func() {
		defer func() {
			ch <- 2
			done <- 1
		}()
		ch <- 1
	}()
	select {
	case <-ch:
	case <-done:
	}
}

func SafeDeferSendBeforeDeferCloseSameChan(ctx context.Context) error {
	ch := make(chan int)
	go func() {
		defer func() {
			ch <- 1
		}()
		defer close(ch)
		doWork()
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-ch:
		return nil
	}
}

func SafeDeferSendBeforeDeferOSExit(ctx context.Context) error {
	ch := make(chan int)
	go func() {
		defer func() {
			ch <- 1
		}()
		defer os.Exit(1)
		doWork()
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-ch:
		return nil
	}
}

func SafeDeferClosureSendBuffered(ctx context.Context) error {
	ch := make(chan struct{}, 1)
	go func() {
		defer func() {
			ch <- struct{}{}
		}()
		doWork()
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-ch:
		return nil
	}
}

func SafeDeferClosureConditionalSend(ctx context.Context, ok bool) error {
	ch := make(chan struct{})
	go func() {
		defer func() {
			if ok {
				ch <- struct{}{}
			}
		}()
		doWork()
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-ch:
		return nil
	}
}

func SafeDeferClosureSendAlwaysReceived() {
	ch := make(chan struct{})
	go func() {
		defer func() {
			ch <- struct{}{}
		}()
		doWork()
	}()
	<-ch
}

func SafeDeferClosureSelectSend(ctx context.Context) error {
	ch := make(chan struct{})
	go func() {
		defer func() {
			select {
			case ch <- struct{}{}:
			case <-ctx.Done():
			}
		}()
		doWork()
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-ch:
		return nil
	}
}

// Safe: deferred close closure registered before ch = make(chan int) dominates
// the goroutine launch, so it runs on every early return (modeled after
// prometheus/tsdb/head_wal.go).
func SafeDeferCloseBeforeMakeChan(fail bool) error {
	var ch chan int
	defer func() {
		if ch != nil {
			close(ch)
		}
	}()
	ch = make(chan int, 1)
	go func(in <-chan int) {
		for range in {
		}
	}(ch)
	if fail {
		return context.Canceled
	}
	close(ch)
	return nil
}

// Bad: conditional defer before make(chan) does not dominate the goroutine
// launch, so when cond is false and fail is true the worker leaks.
func LeakConditionalDeferCloseBeforeMakeChan(cond, fail bool) error {
	var ch chan int
	if cond {
		defer func() {
			if ch != nil {
				close(ch)
			}
		}()
	}
	ch = make(chan int, 1)
	go func(in <-chan int) {
		for range in { // want "goroutine started at .* waits forever for a close"
		}
	}(ch)
	if fail {
		return context.Canceled
	}
	close(ch)
	return nil
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{
		Rules: map[string]bool{report.RuleGoroutineLeak: true},
	})
	analyzertest.Run(t, dir, diagOnly(a), "p")
}
