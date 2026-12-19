package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/analysistest"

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
	analysistest.Run(t, dir, diagOnly(a), "p")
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
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{
		Rules: map[string]bool{report.RuleHTTPBodyLeak: true},
	})
	analysistest.Run(t, dir, diagOnly(a), "p")
}

func TestDeferInLoop(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p

import (
	"context"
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

// --- Negatives (safe patterns) ---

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
	analysistest.Run(t, dir, diagOnly(a), "p")
}
