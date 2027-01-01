package prooftest

import "github.com/ryanfowler/gotcha/internal/report"

// failureCases are about the calls that can fail: read does not close its file if the error of the last statement of test is not nil. A
// case with occurs shows this failure. In the other cases, the call never fails, or never gives this error.
var failureCases = []pathCase{
	// A package variable works with something outside of the program only if the code shows this.
	failureCase("failsgstruct", "", `
type holder struct{ w io.Writer }

func (h holder) put() error { _, err := h.w.Write([]byte("hi")); return err }

var g = holder{w: &bytes.Buffer{}}
`, `
if err := g.put(); err != nil {
	return err
}
`),
	failureCase("failsgpointer", "", `
type holder struct{ w io.Writer }

func (h *holder) put() error { _, err := h.w.Write([]byte("hi")); return err }

var g = &holder{w: &bytes.Buffer{}}
`, `
if err := g.put(); err != nil {
	return err
}
`),
	failureCase("failsgslice", "", `
type holder struct{ w io.Writer }

func (h holder) put() error { _, err := h.w.Write([]byte("hi")); return err }

var g = []holder{{&bytes.Buffer{}}}
`, `
if err := g[0].put(); err != nil {
	return err
}
`),
	failureCase("failsgarray", "", `
type holder struct{ w io.Writer }

func (h holder) put() error { _, err := h.w.Write([]byte("hi")); return err }

var g = [1]holder{{&bytes.Buffer{}}}
`, `
if err := g[0].put(); err != nil {
	return err
}
`),
	failureCase("failsgnested", "", `
type holder struct{ w io.Writer }

func (h holder) put() error { _, err := h.w.Write([]byte("hi")); return err }

type outer struct{ h holder }

var g = outer{holder{&bytes.Buffer{}}}
`, `
if err := g.h.put(); err != nil {
	return err
}
`),
	failureCase("failsgreader", "", `
type src struct{ r io.Reader }

var g = src{strings.NewReader("x")}

func get(s src) error { _, err := io.ReadAll(s.r); return err }
`, `
if err := get(g); err != nil {
	return err
}
`),
	failureCase("failsgclientmem", "", `
type memory struct{}

func (memory) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
}

var g = &http.Client{Transport: memory{}}

func ask() error {
	resp, err := g.Get("http://localhost/")
	if err != nil {
		return err
	}
	return resp.Body.Close()
}
`, `
if err := ask(); err != nil {
	return err
}
`),
	failureCase("failsgclient", occurs, `
var g = &http.Client{}

func ask() error {
	resp, err := g.Get("http://127.0.0.1:1/")
	if err != nil {
		return err
	}
	return resp.Body.Close()
}
`, `
if err := ask(); err != nil {
	return err
}
`),
	failureCase("failsgfilestruct", occurs, `
type holder struct{ f *os.File }

func (h holder) put() error { _, err := h.f.Write([]byte("hi")); return err }

var g = holder{f: ro()}

func ro() *os.File { f, _ := os.Open("/dev/null"); return f }
`, `
if err := g.put(); err != nil {
	return err
}
`),
	failureCase("failsgwriterfile", occurs, `
type holder struct{ w io.Writer }

func (h holder) put() error { _, err := h.w.Write([]byte("hi")); return err }

var g = holder{w: ro()}

func ro() *os.File { f, _ := os.Open("/dev/null"); return f }
`, `
if err := g.put(); err != nil {
	return err
}
`),
	failureCase("failsv2later", "", `
type holder struct{ w io.Writer }

var g holder

func init()      { g.w = &bytes.Buffer{} }
func put() error { _, err := g.w.Write([]byte("x")); return err }
`, `
if err := put(); err != nil {
	return err
}
`),
	failureCase("failsv2laterptr", "", `
type holder struct{ w io.Writer }

var g = &holder{w: os.Stdout}

func init()      { h := g; h.w = &bytes.Buffer{} }
func put() error { _, err := g.w.Write([]byte("x")); return err }
`, `
if err := put(); err != nil {
	return err
}
`),
	failureCase("failsv2addr", "", `
var w io.Writer = os.Stdout

func init()            { set(&w) }
func set(p *io.Writer) { *p = &bytes.Buffer{} }
func put() error       { _, err := w.Write([]byte("x")); return err }
`, `
if err := put(); err != nil {
	return err
}
`),
	failureCase("failsv2funcok", occurs, `
var act = bad

func bad() error { _, err := os.Stat("missing"); return err }
func put() error { return act() }
`, `
if err := put(); err != nil {
	return err
}
`),
	// So does an object that the function makes, or gets from a different function.
	failureCase("failslnestedset", "", `
type holder struct{ w io.Writer }
type outer struct{ h holder }

func put(o *outer) error { _, err := o.h.w.Write([]byte("hi")); return err }
func mk() error          { o := &outer{}; o.h.w = &bytes.Buffer{}; return put(o) }
`, `
if err := mk(); err != nil {
	return err
}
`),
	failureCase("failslset", "", `
func set(w *io.Writer) { *w = &bytes.Buffer{} }
func put() error       { var w io.Writer = os.Stdout; set(&w); _, err := w.Write([]byte("x")); return err }
`, `
if err := put(); err != nil {
	return err
}
`),
	failureCase("failst2fieldset2", "", `
type h struct{ w io.Writer }

func quiet(x *h)     { hide(x) }
func hide(x *h)      { x.w = io.Discard }
func put(x *h) error { _, err := x.w.Write([]byte("a")); return err }
func mk() error      { x := &h{os.Stdout}; quiet(x); return put(x) }
`, `
if err := mk(); err != nil {
	return err
}
`),
	failureCase("failst2alias", "", `
type h struct{ w io.Writer }

func put(x *h) error { _, err := x.w.Write([]byte("a")); return err }
func mk() error {
	x := &h{os.Stdout}
	l := []*h{x}
	for _, y := range l {
		y.w = io.Discard
	}
	return put(x)
}
`, `
if err := mk(); err != nil {
	return err
}
`),
	// A deferred function, or other code that has the address of the result, can change it to nil.
	failureCase("failseclear", "", `
func clearErr(e *error) { *e = nil }
func run() (err error) {
	defer clearErr(&err)
	if _, e := os.Stat("missing"); e != nil {
		return e
	}
	return nil
}
`, `
if err := run(); err != nil {
	return err
}
`),
	failureCase("failsepointer", "", `
func run() (err error) {
	p := &err
	defer func() { *p = nil }()
	if _, e := os.Stat("missing"); e != nil {
		return e
	}
	return nil
}
`, `
if err := run(); err != nil {
	return err
}
`),
	failureCase("failsestruct", "", `
func run() (err error) {
	h := struct{ e *error }{&err}
	defer func() { *h.e = nil }()
	if _, e := os.Stat("missing"); e != nil {
		return e
	}
	return nil
}
`, `
if err := run(); err != nil {
	return err
}
`),
	failureCase("failseregister", "", `
type cleanup struct{ fs []func() }

func (c *cleanup) add(g func()) { c.fs = append(c.fs, g) }
func (c *cleanup) run() {
	for _, g := range c.fs {
		g()
	}
}
func run() (err error) {
	var c cleanup
	c.add(func() { err = nil })
	defer c.run()
	if _, e := os.Stat("missing"); e != nil {
		return e
	}
	return nil
}
`, `
if err := run(); err != nil {
	return err
}
`),
	failureCase("failskregister", "", `
func run() (err error) {
	var fs []func()
	add := func(g func()) { fs = append(fs, g) }
	add(func() { err = nil })
	defer func() {
		for _, g := range fs {
			g()
		}
	}()
	if _, err = os.Stat("missing"); err != nil {
		return err
	}
	return nil
}
`, `
if err := run(); err != nil {
	return err
}
`),
	failureCase("failskliteral", "", `
func run() (err error) {
	func() {
		defer func() { err = nil }()
		_, err = os.Stat("missing")
	}()
	return err
}
`, `
if err := run(); err != nil {
	return err
}
`),
	failureCase("failseread", occurs, `
func run() (err error) {
	defer func() { fmt.Fprintln(io.Discard, err) }()
	if _, e := os.Stat("missing"); e != nil {
		return e
	}
	return nil
}
`, `
if err := run(); err != nil {
	return err
}
`),
	failureCase("failseunlock", occurs, `
func run() (err error) {
	var mu sync.Mutex
	mu.Lock()
	defer mu.Unlock()
	if _, e := os.Stat("missing"); e != nil {
		return e
	}
	return nil
}
`, `
if err := run(); err != nil {
	return err
}
`),
	failureCase("failse2closure", "", `
func run() error { _, err := os.Stat("missing"); func() { err = nil }(); return err }
`, `
if err := run(); err != nil {
	return err
}
`),
	failureCase("failse2addr", "", `
func clearErr(e *error) { *e = nil }
func run() error        { _, err := os.Stat("missing"); clearErr(&err); return err }
`, `
if err := run(); err != nil {
	return err
}
`),
	// Only the verb %w of a constant format, and a method Unwrap, give the inner error. os.IsNotExist does not look into such an error.
	failureCase("failswv", "", `
func get() error {
	_, err := os.Stat("missing")
	if err != nil {
		return fmt.Errorf("x: %v", err)
	}
	return nil
}
`, `
if err := get(); errors.Is(err, os.ErrNotExist) {
	return err
}
`),
	failureCase("failswother", "", `
func get() error {
	_, err := os.Stat("missing")
	if err != nil {
		return fmt.Errorf("%w %v", io.EOF, err)
	}
	return nil
}
`, `
if err := get(); errors.Is(err, os.ErrNotExist) {
	return err
}
`),
	failureCase("failswpercent", "", `
func get() error {
	_, err := os.Stat("missing")
	if err != nil {
		return fmt.Errorf("%%w %v", err)
	}
	return nil
}
`, `
if err := get(); errors.Is(err, os.ErrNotExist) {
	return err
}
`),
	failureCase("failswindex", "", `
func get() error {
	_, err := os.Stat("missing")
	if err != nil {
		return fmt.Errorf("%[2]v %[1]w", io.EOF, err)
	}
	return nil
}
`, `
if err := get(); errors.Is(err, os.ErrNotExist) {
	return err
}
`),
	failureCase("failswformat", "", `
var format = "x: %v"

func get() error {
	_, err := os.Stat("missing")
	if err != nil {
		return fmt.Errorf(format, err)
	}
	return nil
}
`, `
if err := get(); errors.Is(err, os.ErrNotExist) {
	return err
}
`),
	failureCase("failswstruct", "", `
type myErr struct{ inner error }

func (e *myErr) Error() string { return "x" }
func get() error {
	_, err := os.Stat("missing")
	if err != nil {
		return &myErr{err}
	}
	return nil
}
`, `
if err := get(); errors.Is(err, os.ErrNotExist) {
	return err
}
`),
	failureCase("failswunwrapother", "", `
type myErr struct{ inner, cause error }

func (e *myErr) Error() string { return "x" }
func (e *myErr) Unwrap() error { return e.cause }
func get() error {
	_, err := os.Stat("missing")
	if err != nil {
		return &myErr{err, io.EOF}
	}
	return nil
}
`, `
if err := get(); errors.Is(err, os.ErrNotExist) {
	return err
}
`),
	failureCase("failswisnotexist", "", `
func get() error {
	_, err := os.Stat("missing")
	if err != nil {
		return fmt.Errorf("x: %w", err)
	}
	return nil
}
`, `
if err := get(); os.IsNotExist(err) {
	return err
}
`),
	unproven(failureCase("failsww", occurs, `
func get() error {
	_, err := os.Stat("missing")
	if err != nil {
		return fmt.Errorf("x: %w", err)
	}
	return nil
}
`, `
if err := get(); errors.Is(err, os.ErrNotExist) {
	return err
}
`)),
	unproven(failureCase("failswsecond", occurs, `
func get() error {
	_, err := os.Stat("missing")
	if err != nil {
		return fmt.Errorf("%s %w", "x", err)
	}
	return nil
}
`, `
if err := get(); errors.Is(err, os.ErrNotExist) {
	return err
}
`)),
	unproven(failureCase("failswunwrap", occurs, `
type myErr struct{ inner error }

func (e *myErr) Error() string { return "x" }
func (e *myErr) Unwrap() error { return e.inner }
func get() error {
	_, err := os.Stat("missing")
	if err != nil {
		return &myErr{err}
	}
	return nil
}
`, `
if err := get(); errors.Is(err, os.ErrNotExist) {
	return err
}
`)),
	unproven(failureCase("failswplain", occurs, `
func get() error {
	_, err := os.Stat("missing")
	if err != nil {
		return err
	}
	return nil
}
`, `
if err := get(); os.IsNotExist(err) {
	return err
}
`)),
	failureCase("failsg2filter", "", `
func keep(err error) error {
	if errors.Is(err, os.ErrNotExist) {
		return os.ErrClosed
	}
	return err
}
func get() error {
	_, err := os.Stat("missing")
	if err != nil {
		return keep(err)
	}
	return nil
}
`, `
if err := get(); errors.Is(err, os.ErrNotExist) {
	return err
}
`),
	failureCase("failsg2helper", "", `
func wrap(err error) error { return fmt.Errorf("x: %v", err) }
func get() error {
	_, err := os.Stat("missing")
	if err != nil {
		return wrap(err)
	}
	return nil
}
`, `
if err := get(); errors.Is(err, os.ErrNotExist) {
	return err
}
`),
	unproven(failureCase("failsg2helperw", occurs, `
func wrap(err error) error { return fmt.Errorf("x: %w", err) }
func get() error {
	_, err := os.Stat("missing")
	if err != nil {
		return wrap(err)
	}
	return nil
}
`, `
if err := get(); errors.Is(err, os.ErrNotExist) {
	return err
}
`)),
	failureCase("failsg2isown", "", `
type own struct{ error }

func get() error {
	_, err := os.Stat("missing")
	if err != nil {
		return &own{err}
	}
	return nil
}
`, `
if err := get(); errors.Is(err, os.ErrNotExist) {
	return err
}
`),
	// A test of an error needs a function that gives it.
	failureCase("failsreadstore", "", `
type store interface {
	Read(key string) (string, error)
}

func get(s store) error { _, err := s.Read("a"); return err }

type mem struct{}

func (mem) Read(string) (string, error) { _, err := os.Stat("missing"); return "", err }
`, `
if err := get(mem{}); err == io.EOF {
	return err
}
`),
	failureCase("failscallbackgiven", "", `
func swallow(g func() error) error { _ = g(); _, err := os.Stat("missing"); return err }
`, `
if err := swallow(func() error { return io.EOF }); err == io.EOF {
	return err
}
`),
	unproven(failureCase("failscallbackgives", occurs, `
func through(g func() error) error { return g() }
`, `
if err := through(func() error { _, err := os.Stat("missing"); return err }); os.IsNotExist(err) {
	return err
}
`)),
	failureCase("failse2typeassert", "", `
func run() error {
	_, err := os.Stat("missing")
	if e, ok := err.(*os.PathError); ok {
		_ = e
		return nil
	}
	return err
}
`, `
if err := run(); err != nil {
	return err
}
`),
	// A function that recovers from a panic can give nil. Only the deferred function itself can recover.
	failureCase("failsrstatic", "", `
func panics() { var m map[string]int; m["a"] = 1 }
func helper() { recover() }
func bad() error {
	defer helper()
	panics()
	return errors.New("x")
}
`, `
if err := bad(); err != nil {
	return err
}
`),
	failureCase("failsrvalue", "", `
func panics() { var m map[string]int; m["a"] = 1 }

var hook = func() { recover() }

func bad() error {
	defer hook()
	panics()
	return errors.New("x")
}
`, `
if err := bad(); err != nil {
	return err
}
`),
	failureCase("failsrinvoke", "", `
func panics() { var m map[string]int; m["a"] = 1 }

type rec struct{}

func (rec) Close() error { recover(); return nil }

var c io.Closer = rec{}

func bad() error {
	defer c.Close()
	panics()
	return errors.New("x")
}
`, `
if err := bad(); err != nil {
	return err
}
`),
	failureCase("failsrmethod", "", `
func panics() { var m map[string]int; m["a"] = 1 }

type rec struct{}

func (rec) stop() { recover() }
func bad() error {
	var r rec
	g := r.stop
	defer g()
	panics()
	return errors.New("x")
}
`, `
if err := bad(); err != nil {
	return err
}
`),
	failureCase("failsr2generic", "", `
func panics()        { var m map[string]int; m["a"] = 1 }
func helper[T any]() { recover() }
func bad() error {
	defer helper[int]()
	panics()
	return errors.New("x")
}
`, `
if err := bad(); err != nil {
	return err
}
`),
	failureCase("failsr2loopdefer", "", `
func panics() { var m map[string]int; m["a"] = 1 }

func bad() error {
	for _, f := range []func(){func() { recover() }} {
		defer f()
	}
	panics()
	return errors.New("x")
}
`, `
if err := bad(); err != nil {
	return err
}
`),
	failureCase("failsr2nested", occurs, `
func bad() error {
	defer func() { func() { recover() }() }()
	return errors.New("x")
}
`, `
if err := bad(); err != nil {
	return err
}
`),
	failureCase("failsrmutex", occurs, `
func bad() error {
	var mu sync.Mutex
	mu.Lock()
	defer mu.Unlock()
	return errors.New("x")
}
`, `
if err := bad(); err != nil {
	return err
}
`),
	// The error becomes nil before the return statement.
	failureCase("failssetnil", "", `
func run() error {
	_, err := os.Stat("missing")
	if err != nil {
		err = nil
	}
	if err != nil {
		return err
	}
	return nil
}
`, `
if err := run(); err != nil {
	return err
}
`),
	failureCase("failssetnilloop", "", `
func run() error {
	_, err := os.Stat("missing")
	for i := 0; i < 2; i++ {
		err = nil
	}
	if err != nil {
		return err
	}
	return nil
}
`, `
if err := run(); err != nil {
	return err
}
`),
	failureCase("failssetcond", "", `
var quiet = true

func run() error {
	_, err := os.Stat("missing")
	if quiet {
		err = nil
	}
	if err != nil {
		return err
	}
	return nil
}
`, `
if err := run(); err != nil {
	return err
}
`),
	failureCase("failssetkeep", occurs, `
func run() error {
	_, err := os.Stat("missing")
	if err != nil {
		err = fmt.Errorf("x: %w", err)
	}
	if err != nil {
		return err
	}
	return nil
}
`, `
if err := run(); err != nil {
	return err
}
`),
	// An argument can have the result that a loop or a condition needs, or not.
	withoutFinding(failureCase("failsnilarg", "", `
func none() io.Writer { return nil }
func run(w io.Writer) error {
	if w != nil {
		_, err := os.Stat("missing")
		return err
	}
	return nil
}
`, `
if err := run(none()); err != nil {
	return err
}
`)),
	failureCase("failsnotnilarg", occurs, `
func run(w io.Writer) error {
	if w != nil {
		_, err := os.Stat("missing")
		return err
	}
	return nil
}
`, `
if err := run(os.Stdout); err != nil {
	return err
}
`),
	failureCase("failsrunsarg", "", `
func maybe(on bool, g func()) {
	if on {
		g()
	}
}
func run() error {
	var err error
	maybe(false, func() { _, err = os.Stat("missing") })
	if err != nil {
		return err
	}
	return nil
}
`, `
if err := run(); err != nil {
	return err
}
`),
	failureCase("failsrunsargyes", occurs, `
func locked(g func()) { g() }
func run() error {
	var err error
	locked(func() { _, err = os.Stat("missing") })
	if err != nil {
		return err
	}
	return nil
}
`, `
if err := run(); err != nil {
	return err
}
`),
	failureCase("failscondalways", "", `
func isBad(n int) bool { return false }
func check(n int) error {
	if isBad(n) {
		_, err := os.Stat("missing")
		return err
	}
	return nil
}
`, `
if err := check(len(name)); err != nil {
	return err
}
`),
	failureCase("failse2len", "", `
func run(l []string) error {
	for range l {
		if _, err := os.Stat("missing"); err != nil {
			return err
		}
	}
	return nil
}
`, `
if err := run([]string{}); err != nil {
	return err
}
`),
	failureCase("failse2lenvar", "", `
var l []string

func run() error {
	for range l {
		if _, err := os.Stat("missing"); err != nil {
			return err
		}
	}
	return nil
}
`, `
if err := run(); err != nil {
	return err
}
`),
	failureCase("failse2count", "", `
func run(n int) error {
	for i := 0; i < n; i++ {
		if _, err := os.Stat("missing"); err != nil {
			return err
		}
	}
	return nil
}
`, `
if err := run(0); err != nil {
	return err
}
`),
	failureCase("failse2map", "", `
func run(m map[string]bool) error {
	for range m {
		if _, err := os.Stat("missing"); err != nil {
			return err
		}
	}
	return nil
}
`, `
if err := run(nil); err != nil {
	return err
}
`),
	failureCase("failse3countyes", occurs, `
func run(n int) error {
	for i := 0; i < n; i++ {
		if _, err := os.Stat("missing"); err != nil {
			return err
		}
	}
	return nil
}
`, `
if err := run(3); err != nil {
	return err
}
`),
	failureCase("failse3rangeyes", occurs, `
func run(l []string) error {
	for _, p := range l {
		if _, err := os.Stat(p); err != nil {
			return err
		}
	}
	return nil
}
`, `
if err := run([]string{"missing"}); err != nil {
	return err
}
`),
	failureCase("failse3listvar", occurs, `
var l = []string{"missing"}

func run() error {
	for _, p := range l {
		if _, err := os.Stat(p); err != nil {
			return err
		}
	}
	return nil
}
`, `
if err := run(); err != nil {
	return err
}
`),
	// A field can change between the failure and the return statement.
	failureCase("failsfieldalias", "", `
type box struct{ err error }

func run(b *box) error {
	c := b
	undo := func() { c.err = nil }
	_, b.err = os.Stat("missing")
	undo()
	return b.err
}
`, `
if err := run(&box{}); err != nil {
	return err
}
`),
	failureCase("failsfieldhidden", "", `
type box struct{ err error }

var last *box

func undo()            { last.err = nil }
func run(b *box) error { last = b; _, b.err = os.Stat("missing"); undo(); return b.err }
`, `
if err := run(&box{}); err != nil {
	return err
}
`),
	failureCase("failsfieldinvoke", "", `
type box struct{ err error }

func (b *box) undo() { b.err = nil }

type undoer interface{ undo() }

func run(b *box) error { var u undoer = b; _, b.err = os.Stat("missing"); u.undo(); return b.err }
`, `
if err := run(&box{}); err != nil {
	return err
}
`),
	failureCase("failse3fieldalias", "", `
type box struct{ err error }

func run(b, c *box) error { _, b.err = os.Stat("missing"); c.err = nil; return b.err }
func mk() error           { b := &box{}; return run(b, b) }
`, `
if err := mk(); err != nil {
	return err
}
`),
	failureCase("failsc2field", "", `
type srv struct{ ctx context.Context }

func (s *srv) reset()        { s.ctx = context.Background() }
func (s *srv) run() error    { <-s.ctx.Done(); s.reset(); return s.ctx.Err() }
func ended() context.Context { c, stop := context.WithCancel(context.Background()); stop(); return c }
`, `
if err := (&srv{ended()}).run(); err != nil {
	return err
}
`),
	failureCase("failsc3loop", occurs, `
type srv struct {
	ctx context.Context
	in  chan int
}

func (s *srv) handle(int) {}
func (s *srv) run() error {
	for {
		select {
		case <-s.ctx.Done():
			return s.ctx.Err()
		case x := <-s.in:
			s.handle(x)
		}
	}
}
func ended() context.Context {
	c, stop := context.WithTimeout(context.Background(), 1)
	_ = stop
	return c
}
`, `
if err := (&srv{ended(), nil}).run(); err != nil {
	return err
}
`),
	// The conditions on the way to the failure exclude each other.
	withoutFinding(failureCase("failsmopposite", "", `
func stat() error { _, err := os.Stat("missing"); return err }

var count int

func run(x *int) error {
	if x == nil {
		count++
	}
	if x != nil && x == nil {
		return stat()
	}
	return nil
}
`, `
if err := run(nil); err != nil {
	return err
}
`)),
	failureCase("failsmsame", occurs, `
func stat() error { _, err := os.Stat("missing"); return err }

var count int

func run(x *int) error {
	if x != nil {
		count++
	}
	if x == nil {
		return stat()
	}
	return nil
}
`, `
if err := run(nil); err != nil {
	return err
}
`),
	failureCase("failsmflag", "", `
func stat() error { _, err := os.Stat("missing"); return err }

var count int

type o struct{ on bool }

func run(p o) error {
	if p.on {
		count++
	}
	if p.on {
		return nil
	}
	if p.on {
		return stat()
	}
	return nil
}
`, `
if err := run(o{count > 0}); err != nil {
	return err
}
`),
	failureCase("failsmflagcall", "", `
func stat() error { _, err := os.Stat("missing"); return err }
func run() error {
	info, err := os.Stat(".")
	if err != nil {
		return nil
	}
	dir := info.IsDir()
	if dir {
		return nil
	}
	if dir {
		return stat()
	}
	return nil
}
`, `
if err := run(); err != nil {
	return err
}
`),
	failureCase("failsmnumber", "", `
func stat() error { _, err := os.Stat("missing"); return err }
func run() error {
	info, err := os.Stat(".")
	if err != nil {
		return nil
	}
	n := info.Size()
	if n < 5 {
		return nil
	}
	if n == 3 {
		return stat()
	}
	return nil
}
`, `
if err := run(); err != nil {
	return err
}
`),
	failureCase("failsmsize", occurs, `
func stat() error { _, err := os.Stat("missing"); return err }
func run() error {
	info, err := os.Stat(".")
	if err != nil {
		return nil
	}
	n := info.Size()
	if n < 1 {
		return nil
	}
	if n > 3 {
		return stat()
	}
	return nil
}
`, `
if err := run(); err != nil {
	return err
}
`),
	failureCase("failsmerrtwice", "", `
func stat() error { _, err := os.Stat("missing"); return err }
func run() error {
	_, err := os.Stat("missing")
	if err != nil {
		return nil
	}
	if err != nil {
		return err
	}
	return nil
}
`, `
if err := run(); err != nil {
	return err
}
`),
	failureCase("failsmerrother", occurs, `
func stat() error { _, err := os.Stat("missing"); return err }

var count int

func run() error {
	_, err := os.Stat("missing")
	if err == nil {
		count++
	}
	if err != nil {
		return err
	}
	return nil
}
`, `
if err := run(); err != nil {
	return err
}
`),
	failureCase("failsmerrreset", "", `
func stat() error { _, err := os.Stat("missing"); return err }
func run() error {
	_, err := os.Stat("missing")
	failed := err != nil
	if failed {
		return nil
	}
	if failed {
		return err
	}
	return nil
}
`, `
if err := run(); err != nil {
	return err
}
`),
	failureCase("failsmasync", "", `
func stat() error { _, err := os.Stat("missing"); return err }
func run() error {
	var err error
	func() { _, err = os.Stat("missing") }()
	if err != nil {
		err = nil
	}
	if err != nil {
		return err
	}
	return nil
}
`, `
if err := run(); err != nil {
	return err
}
`),
	failureCase("failsmstatus", "", `
func stat() error { _, err := os.Stat("missing"); return err }
func run() error {
	resp, err := http.Get("http://127.0.0.1:1/")
	if err != nil {
		return nil
	}
	resp.Body.Close()
	if resp.StatusCode == 200 {
		return nil
	}
	if resp.StatusCode == 200 {
		return stat()
	}
	return nil
}
`, `
if err := run(); err != nil {
	return err
}
`),
	failureCase("failsmstatus1xx", "", `
func stat() error { _, err := os.Stat("missing"); return err }
func run() error {
	resp, err := http.Get("http://127.0.0.1:1/")
	if err != nil {
		return nil
	}
	resp.Body.Close()
	if resp.StatusCode < 200 {
		return stat()
	}
	return nil
}
`, `
if err := run(); err != nil {
	return err
}
`),
	failureCase("failsmliteral", "", `
func stat() error               { _, err := os.Stat("missing"); return err }
func each(f func() error) error { return f() }
func run(on bool) error {
	return each(func() error {
		if on {
			return nil
		}
		if on {
			return stat()
		}
		return nil
	})
}
`, `
if err := run(true); err != nil {
	return err
}
`),
	failureCase("failsmcaller", "", `
func stat() error { _, err := os.Stat("missing"); return err }
func in(x *int) error {
	if x != nil && x == nil {
		return stat()
	}
	return nil
}
var number = new(int)
func run() error {
	if err := in(number); err != nil {
		return err
	}
	return nil
}
`, `
if err := run(); err != nil {
	return err
}
`),
	// An earlier condition examined the same error.
	failureCase("failsmcallersecond", "", `
func stat() error { _, err := os.Stat("missing"); return err }
func run() error {
	err := stat()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if os.IsNotExist(err) {
		return err
	}
	return nil
}
`, `
if err := run(); err != nil {
	return err
}
`),
	failureCase("failsmistwice", "", `
func stat() error { _, err := os.Stat("missing"); return err }
func wrap() error {
	if err := stat(); err != nil {
		return fmt.Errorf("a: %w", err)
	}
	return nil
}
func run() error {
	err := wrap()
	if err == nil {
		return nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return stat()
	}
	return nil
}
`, `
if err := run(); err != nil {
	return err
}
`),
	unproven(failureCase("failsmisafter", occurs, `
func stat() error { _, err := os.Stat("missing"); return err }
func wrap() error {
	if err := stat(); err != nil {
		return fmt.Errorf("a: %w", err)
	}
	return nil
}
func run() error {
	err := wrap()
	if err == nil {
		return nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
`, `
if err := run(); err != nil {
	return err
}
`)),
	unproven(failureCase("failsmisother", occurs, `
func stat() error { _, err := os.Stat("missing"); return err }
func wrap() error {
	if err := stat(); err != nil {
		return fmt.Errorf("a: %w", err)
	}
	return nil
}
func run() error {
	err := wrap()
	if errors.Is(err, os.ErrPermission) {
		return nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
`, `
if err := run(); err != nil {
	return err
}
`)),
	failureCase("failsmnever", "", `
func stat() error { _, err := os.Stat("missing"); return err }
func wrap() error {
	if err := stat(); err != nil {
		return fmt.Errorf("a: %w", err)
	}
	return nil
}
func run() error {
	err := wrap()
	if err == nil {
		return nil
	}
	if errors.Is(err, io.EOF) {
		return err
	}
	return nil
}
`, `
if err := run(); err != nil {
	return err
}
`),
	failureCase("failsmneverother", "", `
func stat() error { _, err := os.Stat("missing"); return err }
func wrap() error {
	if err := stat(); err != nil {
		return fmt.Errorf("a: %w", err)
	}
	return nil
}
func run() error {
	err := wrap()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if errors.Is(err, io.EOF) {
		return err
	}
	return nil
}
`, `
if err := run(); err != nil {
	return err
}
`),
	// The loop possibly has no iteration.
	failureCase("failsmloopempty", "", `
func run(l []string) error {
	for _, p := range l {
		if _, err := os.Stat(p); err != nil {
			return err
		}
	}
	return nil
}
`, `
if err := run(nil); err != nil {
	return err
}
`),
	failureCase("failsmlooptested", "", `
func stat() error { _, err := os.Stat("missing"); return err }
func run(l []string) error {
	if len(l) > 0 {
		return nil
	}
	for range l {
		return stat()
	}
	return nil
}
`, `
if err := run([]string{"a"}); err != nil {
	return err
}
`),
	failureCase("failsmloopafter", occurs, `
func stat() error { _, err := os.Stat("missing"); return err }

var count int

func run(l []string) error {
	for range l {
		count++
	}
	return stat()
}
`, `
if err := run(nil); err != nil {
	return err
}
`),
	failureCase("failsmloopboth", occurs, `
func stat() error { _, err := os.Stat("missing"); return err }
func run(l []string) error {
	for range l {
		if err := stat(); err != nil {
			return err
		}
	}
	return stat()
}
`, `
if err := run(nil); err != nil {
	return err
}
`),
}

const occurs = "file"

// failureCase returns the case in which read runs the statement test while it has an open file.
func failureCase(name, shows, code, test string) pathCase {
	return pathCase{name: name, rule: report.RuleResourceLeak, shows: shows, code: code + `
func demo() { read(".") }

func read(name string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}` + test + `return f.Close()
}
`}
}

// successCases are about the calls that can succeed, or that can fail with a different error. read gets a return without a call of Close only
// if such a call does this.
var successCases = []pathCase{
	// A test for a given error does not hold only if the function can also give a different one.
	differentCase("dwrapped", "", `
func run() error {
	return fmt.Errorf("wrap: %w", errOne)
}
`, "run()", "errors.Is(err, errOne)"),
	differentCase("dcustomwrap", "", `
type multiWrap struct {
	inner error
}

func (m *multiWrap) Error() string {
	return "m"
}

func (m *multiWrap) Unwrap() error {
	return m.inner
}

func run() error {
	return &multiWrap{inner: errOne}
}
`, "run()", "errors.Is(err, errOne)"),
	differentCase("dindexed", "", `
func run() error {
	return fmt.Errorf("%s %[1]w", errOne)
}
`, "run()", "errors.Is(err, errOne)"),
	differentCase("dexact", "", `
func run() error {
	return errOne
}
`, "run()", "err == errOne"),
	differentCase("djoin", "", `
func run() error {
	return errors.Join(errOne, errors.New("other"))
}
`, "run()", "errors.Is(err, errOne)"),
	differentCase("doswrapped", occurs, `
func run() error {
	if _, err := os.Stat("missing"); err != nil {
		return fmt.Errorf("missing: %w", os.ErrNotExist)
	}
	return nil
}
`, "run()", "os.IsNotExist(err)"),
	differentCase("doswrappedis", "", `
func run() error {
	if _, err := os.Stat("missing"); err != nil {
		return fmt.Errorf("missing: %w", os.ErrNotExist)
	}
	return nil
}
`, "run()", "errors.Is(err, os.ErrNotExist)"),
	differentCase("doswrappedalways", "", `
func run() error {
	return fmt.Errorf("missing: %w", os.ErrNotExist)
}
`, "run()", "errors.Is(err, os.ErrNotExist)"),
	// A call succeeds only if a run of the function gives nil for these arguments.
	nilCase("salwaysvar", "", `
func run() error {
	return os.ErrInvalid
}
`, "run()"),
	nilCase("salwaysdefer", "", `
func run() (err error) {
	defer func() {
		err = errors.New("override")
	}()
	return nil
}
`, "run()"),
	nilCase("sconstant", "", `
func run(fail bool) error {
	if fail {
		return errOne
	}
	return nil
}
`, "run(true)"),
	nilCase("sconstantnew", "", `
func run(fail bool) error {
	if fail {
		return errors.New("bad")
	}
	return nil
}
`, "run(true)"),
	nilCase("sconstantother", occurs, `
func run(fail bool) error {
	if fail {
		return errOne
	}
	return nil
}
`, "run(false)"),
	// The results of one call come from one run of the function.
	successCase("rstatus", "", `
func fetch(s string) (*http.Response, error) {
	if s == "" {
		return &http.Response{StatusCode: 500, Body: http.NoBody}, errors.New("bad")
	}
	return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
}
`, `
resp, err := fetch(name)
if resp.StatusCode == 200 {
	if err != nil {
		return err
	}
	return f.Close()
}
if err == nil {
	return nil
}
return f.Close()
`),
	successCase("rstatusempty", "", `
func fetch(s string) (*http.Response, error) {
	if s == "" {
		return &http.Response{StatusCode: 500, Body: http.NoBody}, errors.New("bad")
	}
	return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
}
`, `
resp, err := fetch("")
if resp.StatusCode == 200 {
	if err != nil {
		return err
	}
	return f.Close()
}
if err == nil {
	return nil
}
return f.Close()
`),
	// A test for a given error does not hold only if the function can also give a different one.
	differentCase("dtwinos", occurs, `
func run() error {
	if err := stat(); err != nil {
		return err
	}
	return errOne
}
`, "run()", "errors.Is(err, errOne)"),
	differentCase("dtwinwrap", occurs, `
func run() error {
	if err := stat(); err != nil {
		return fmt.Errorf("a: %w", err)
	}
	return nil
}
`, "run()", "errors.Is(err, errOne)"),
	differentCase("dtwinnew", occurs, `
func run() error {
	if err := stat(); err != nil {
		return errors.New("a")
	}
	return nil
}
`, "run()", "errors.Is(err, errOne)"),
	differentCase("dtwintwo", occurs, `
func run() error {
	if err := stat(); err != nil {
		return errTwo
	}
	return nil
}
`, "run()", "errors.Is(err, errOne)"),
	differentCase("dtwinwraptwo", occurs, `
func run() error {
	if err := stat(); err != nil {
		return fmt.Errorf("a: %w", errTwo)
	}
	return nil
}
`, "run()", "errors.Is(err, errOne)"),
	differentCase("dtwinjoin", occurs, `
func run() error {
	if err := stat(); err != nil {
		return errors.Join(errTwo, err)
	}
	return nil
}
`, "run()", "errors.Is(err, errOne)"),
	differentCase("dtwincustom", occurs, `
type multiWrap struct {
	inner error
}

func (m *multiWrap) Error() string {
	return "m"
}

func (m *multiWrap) Unwrap() error {
	return m.inner
}

func run() error {
	if err := stat(); err != nil {
		return &multiWrap{inner: err}
	}
	return nil
}
`, "run()", "errors.Is(err, errOne)"),
	differentCase("dtwinexact", occurs, `
func run() error {
	if err := stat(); err != nil {
		return fmt.Errorf("a: %w", errOne)
	}
	return nil
}
`, "run()", "err == errOne"),
	differentCase("dtwindirect", occurs, "", `os.Remove("missing/x")`, "errors.Is(err, errOne)"),
	differentCase("dtwinread", occurs, "", `os.Chdir("missing/x")`, "errors.Is(err, io.EOF)"),
	differentCase("donlytarget", "", `
func run() error {
	if err := stat(); err != nil {
		return errOne
	}
	return nil
}
`, "run()", "errors.Is(err, errOne)"),
	differentCase("donlytargeteq", "", `
func run() error {
	if err := stat(); err != nil {
		return errOne
	}
	return nil
}
`, "run()", "err == errOne"),
	differentCase("donlytargetwrap", "", `
func run() error {
	if err := stat(); err != nil {
		return fmt.Errorf("a: %w: %w", errOne, err)
	}
	return nil
}
`, "run()", "errors.Is(err, errOne)"),
	differentCase("donlytargetjoin", "", `
func run() error {
	if err := stat(); err != nil {
		return errors.Join(err, errOne)
	}
	return nil
}
`, "run()", "errors.Is(err, errOne)"),
	differentCase("donlytargetnamed", "", `
func run() (err error) {
	if err = stat(); err != nil {
		err = errOne
	}
	return
}
`, "run()", "errors.Is(err, errOne)"),
	differentCase("donlytargetdefer", "", `
func run() (err error) {
	defer func() {
		if err != nil {
			err = errOne
		}
	}()
	return stat()
}
`, "run()", "errors.Is(err, errOne)"),
	differentCase("donlytargethelper", "", `
func wrap(err error) error {
	return fmt.Errorf("a: %w", err)
}

func run() error {
	if err := stat(); err != nil {
		return wrap(errOne)
	}
	return nil
}
`, "run()", "errors.Is(err, errOne)"),
	differentCase("dtwinhelper", occurs, `
func wrap(err error) error {
	return fmt.Errorf("a: %w", err)
}

func run() error {
	if err := stat(); err != nil {
		return wrap(err)
	}
	return nil
}
`, "run()", "errors.Is(err, errOne)"),
	differentCase("donlytargetismethod", "", `
type isErr struct {
	a int
}

func (e *isErr) Error() string {
	return "m"
}

func (e *isErr) Is(t error) bool {
	return t == errOne
}

func run() error {
	if err := stat(); err != nil {
		return &isErr{}
	}
	return nil
}
`, "run()", "errors.Is(err, errOne)"),
	differentCase("dtwintype", occurs, `
type isErr struct {
	a int
}

func (e *isErr) Error() string {
	return "m"
}

func run() error {
	if err := stat(); err != nil {
		return &isErr{}
	}
	return nil
}
`, "run()", "errors.Is(err, errOne)"),
	differentCase("dvalueerr", "", `
type vErr struct{}

func (e vErr) Error() string {
	return "m"
}

var errV error = vErr{}

func run() error {
	if err := stat(); err != nil {
		return vErr{}
	}
	return nil
}
`, "run()", "errors.Is(err, errV)"),
	differentCase("dvarwraps", "", `
var errBoth = fmt.Errorf("both: %w", errOne)

func run() error {
	if err := stat(); err != nil {
		return errBoth
	}
	return nil
}
`, "run()", "errors.Is(err, errOne)"),
	differentCase("dalias", "", `
var errAlias = errOne

func run() error {
	if err := stat(); err != nil {
		return errAlias
	}
	return nil
}
`, "run()", "errors.Is(err, errOne)"),
	differentCase("dconstarg", "", `
func run(one bool) error {
	if err := stat(); err != nil {
		if one {
			return errOne
		}
		return err
	}
	return nil
}
`, "run(true)", "errors.Is(err, errOne)"),
	differentCase("dtwinconstarg", occurs, `
func run(one bool) error {
	if err := stat(); err != nil {
		if one {
			return errOne
		}
		return err
	}
	return nil
}
`, "run(false)", "errors.Is(err, errOne)"),
	differentCase("derrarg", "", `
func run(e error) error {
	if err := stat(); err != nil {
		return e
	}
	return nil
}
`, "run(errOne)", "errors.Is(err, errOne)"),
	differentCase("dtwinerrarg", occurs, `
func run(e error) error {
	if err := stat(); err != nil {
		return e
	}
	return nil
}
`, "run(errTwo)", "errors.Is(err, errOne)"),
	differentCase("dtwotargets", "", `
func run() error {
	if err := stat(); err != nil {
		return errTwo
	}
	return nil
}
`, "run()", "errors.Is(err, errOne) || errors.Is(err, errTwo)"),
	differentCase("dtwotargetsos", occurs, `
func run() error {
	if err := stat(); err != nil {
		return err
	}
	return nil
}
`, "run()", "errors.Is(err, errOne) || errors.Is(err, errTwo)"),
	successCase("dvarbase", "", `
var errBoth = fmt.Errorf("both: %w", errOne)

func run() error {
	if err := stat(); err != nil {
		return errBoth
	}
	return nil
}
`, `
if err := run(); err != nil {
	if errors.Is(err, errOne) {
		return f.Close()
	}
	if errors.Is(err, errBoth) {
		return nil
	}
}
return f.Close()
`),
	successCase("dnilok", occurs, `
func run() error {
	if _, err := os.Stat("."); err != nil {
		return errOne
	}
	return nil
}
`, `
if err := run(); !errors.Is(err, errOne) {
	return nil
}
return f.Close()
`),
	successCase("dnilnever", "", `
func run() error {
	if err := stat(); err != nil {
		return errOne
	}
	return fmt.Errorf("b: %w", errOne)
}
`, `
if err := run(); !errors.Is(err, errOne) {
	return nil
}
return f.Close()
`),
	// A call succeeds only if a run of the function gives nil for these arguments.
	nilCase("siface", "", `
type doer interface {
	do() error
}

type bad struct {
	n int
}

func (b *bad) do() error {
	return errOne
}
`, "doer(&bad{}).do()"),
	successCase("sifacevar", "", `
type doer interface {
	do() error
}

type bad struct {
	n int
}

func (b *bad) do() error {
	return errOne
}
`, `
var d doer = &bad{}
if err := d.do(); err == nil {
	return nil
}
return f.Close()
`),
	nilCase("sifacefn", "", `
type doer interface {
	do() error
}

type bad struct {
	n int
}

func (b *bad) do() error {
	return errOne
}

func run(d doer) error {
	return d.do()
}
`, "run(&bad{})"),
	nilCase("sifacefngood", occurs, `
type doer interface {
	do() error
}

type bad struct {
	n int
}

func (b *bad) do() error {
	return errOne
}

type good struct {
	n int
}

func (b *good) do() error {
	return nil
}

func run(d doer) error {
	return d.do()
}
`, "run(&good{})"),
	successCase("smethodvalue", "", `
type doer interface {
	do() error
}

type bad struct {
	n int
}

func (b *bad) do() error {
	return errOne
}
`, `
do := (&bad{}).do
if err := do(); err == nil {
	return nil
}
return f.Close()
`),
	successCase("smethodexpr", "", `
type doer interface {
	do() error
}

type bad struct {
	n int
}

func (b *bad) do() error {
	return errOne
}
`, `
do := (*bad).do
if err := do(&bad{}); err == nil {
	return nil
}
return f.Close()
`),
	nilCase("sfuncarg", "", `
func bad() error {
	return errOne
}

func run(do func() error) error {
	return do()
}
`, "run(bad)"),
	nilCase("sfuncarggood", occurs, `
func good() error {
	return nil
}

func run(do func() error) error {
	return do()
}
`, "run(good)"),
	successCase("sliteral", "", `
func run(do func() error) error {
	if err := do(); err != nil {
		return err
	}
	return nil
}
`, `
if err := run(func() error {
	return errOne
}); err == nil {
	return nil
}
return f.Close()
`),
	nilCase("sfuncvar", "", `
var do = func() error {
	return errOne
}
`, "do()"),
	nilCase("sgenericmethod", "", `
type worker interface{ work() error }

type failing struct{}

func (failing) work() error { return errors.New("fail") }

func run[T worker](t T) error { return t.work() }
`, "run(failing{})"),
	nilCase("sgenericpointer", "", `
type worker interface{ work() error }

type failing struct{ n int }

func (f *failing) work() error { return fmt.Errorf("fail %d", f.n) }

func run[T worker](t T) error { return t.work() }

func again[T worker](t T) error { return run(t) }
`, "again(&failing{})"),
	nilCase("sgenericmethodgood", occurs, `
type worker interface{ work() error }

type good struct{}

func (good) work() error { return nil }

func run[T worker](t T) error { return t.work() }
`, "run(good{})"),
	nilCase("sgenericfunction", "", methodValues, "run(act(func() error { return nil }))"),
	nilCase("sgenericfunctiongood", occurs, methodValues, "run(calls(func() error { return nil }))"),
	nilCase("sgenericbound", "", methodValues, "bound(failing{})"),
	nilCase("sgenericboundgood", occurs, methodValues, "bound(good{})"),
	nilCase("sgenericboundinterface", "", methodValues, "boundInterface(failing{})"),
	nilCase("sgenericboundinterfacegood", occurs, methodValues, "boundInterface(good{})"),
	nilCase("sgenericboundvalue", "", methodValues, "do(failing{}.work)"),
	nilCase("sgenericboundvaluegood", occurs, methodValues, "do(good{}.work)"),
	successCase("sgenericother", "", methodValues, `
if err := run(failing{}); !errors.Is(err, errOne) {
	return nil
}
return f.Close()
`),
	successCase("sgenericotherbound", "", methodValues, `
if err := bound(failing{}); !errors.Is(err, errOne) {
	return nil
}
return f.Close()
`),
	successCase("sgenericotherinterface", "", methodValues, `
if err := boundInterface(failing{}); !errors.Is(err, errOne) {
	return nil
}
return f.Close()
`),
	successCase("sgenericothervalue", "", methodValues, `
if err := do(failing{}.work); !errors.Is(err, errOne) {
	return nil
}
return f.Close()
`),
	nilCase("sgeneric", "", `
func run[T any](v T) error {
	return errOne
}
`, "run(3)"),
	nilCase("sgenericconst", "", `
func run[T any](v T, fail bool) error {
	if fail {
		return errOne
	}
	return nil
}
`, "run(3, true)"),
	nilCase("sgenericgood", occurs, `
func run[T any](v T, fail bool) error {
	if fail {
		return errOne
	}
	return nil
}
`, "run(3, false)"),
	nilCase("srecursion", "", `
func run(n int) error {
	if n > 0 {
		return run(n - 1)
	}
	return errOne
}
`, "run(len(name))"),
	nilCase("srecursiongood", occurs, `
func run(n int) error {
	if n > 0 {
		return run(n - 1)
	}
	return nil
}
`, "run(len(name))"),
	nilCase("smutual", "", `
func a(n int) error {
	if n > 0 {
		return b(n - 1)
	}
	return errOne
}

func b(n int) error {
	if n > 0 {
		return a(n - 1)
	}
	return errTwo
}
`, "a(len(name))"),
	nilCase("snamed", "", `
func run() (err error) {
	err = errOne
	return
}
`, "run()"),
	nilCase("snamedgood", occurs, `
func run() (err error) {
	return
}
`, "run()"),
	nilCase("sdeferwrap", occurs, `
func run() (err error) {
	defer func() {
		if err != nil {
			err = errOne
		}
	}()
	return nil
}
`, "run()"),
	nilCase("sdeferclose", occurs, `
func run() (err error) {
	g, err := os.Open(".")
	if err != nil {
		return err
	}
	defer func() {
		if cerr := g.Close(); err == nil {
			err = cerr
		}
	}()
	return nil
}
`, "run()"),
	nilCase("sdeferalwaysnil", "", `
func run() (err error) {
	defer func() {
		if err == nil {
			err = errOne
		}
	}()
	return nil
}
`, "run()"),
	nilCase("sdeferfunc", "", `
func set(err *error) {
	*err = errOne
}

func run() (err error) {
	defer set(&err)
	return nil
}
`, "run()"),
	nilCase("sdeferrecover", occurs, `
func run() (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = errOne
		}
	}()
	return nil
}
`, "run()"),
	nilCase("scontradict", "", `
func run(x *int) error {
	if x == nil {
		return errOne
	}
	if x != nil {
		return errTwo
	}
	return nil
}
`, "run(nil)"),
	nilCase("sglobal", "", `
const enabled = false

var ready bool

func run() error {
	if !ready {
		return errOne
	}
	return nil
}
`, "run()"),
	nilCase("sglobalset", occurs, `
func run() error {
	if !on {
		return errOne
	}
	return nil
}
`, "run()"),
	nilCase("sfield", "", `
type opts struct {
	strict bool
}

func run(o *opts) error {
	if o.strict {
		return errOne
	}
	return nil
}
`, "run(&opts{strict: true})"),
	nilCase("sfieldgood", occurs, `
type opts struct {
	strict bool
}

func run(o *opts) error {
	if o.strict {
		return errOne
	}
	return nil
}
`, "run(&opts{strict: false})"),
	nilCase("sfieldunset", "", `
type opts struct {
	name string
}

func run(o opts) error {
	if o.name == "" {
		return errOne
	}
	return nil
}
`, "run(opts{})"),
	nilCase("sempty", "", `
func run(s string) error {
	if s == "" {
		return errOne
	}
	return nil
}
`, `run("")`),
	nilCase("snotempty", occurs, `
func run(s string) error {
	if s == "" {
		return errOne
	}
	return nil
}
`, `run("a")`),
	nilCase("sunknown", occurs, `
func run(s string) error {
	if s == "" {
		return errOne
	}
	return nil
}
`, "run(name)"),
	nilCase("sprefix", "", `
func run(s string) error {
	if !strings.HasPrefix(s, "/") {
		return errOne
	}
	return nil
}
`, `run("a")`),
	nilCase("snil", "", `
func run(p *int) error {
	if p == nil {
		return errOne
	}
	return nil
}
`, "run(nil)"),
	nilCase("snotnil", occurs, `
func run(p *int) error {
	if p == nil {
		return errOne
	}
	return nil
}
`, "run(new(int))"),
	nilCase("sdeep", "", `
func in(fail bool) error {
	if fail {
		return errOne
	}
	return nil
}

func run() error {
	return in(true)
}
`, "run()"),
	nilCase("sdeeper", "", `
func in(fail bool) error {
	if fail {
		return errOne
	}
	return nil
}

func mid(fail bool) error {
	if err := in(fail); err != nil {
		return fmt.Errorf("a: %w", err)
	}
	return nil
}

func run() error {
	return mid(true)
}
`, "run()"),
	nilCase("sdeepgood", occurs, `
func in(fail bool) error {
	if fail {
		return errOne
	}
	return nil
}

func mid(fail bool) error {
	if err := in(fail); err != nil {
		return fmt.Errorf("a: %w", err)
	}
	return nil
}

func run() error {
	return mid(false)
}
`, "run()"),
	successCase("sexamined", "", `
func run(s string) error {
	if s != "a" {
		return errOne
	}
	return nil
}
`, `
if name == "a" {
	return f.Close()
}
if err := run(name); err == nil {
	return nil
}
return f.Close()
`),
	successCase("sexaminedlen", "", `
func run(s string) error {
	if len(s)%2 == 0 {
		return errOne
	}
	return nil
}
`, `
if len(name)%2 != 0 {
	return f.Close()
}
if err := run(name); err == nil {
	return nil
}
return f.Close()
`),
	withoutFinding(nilCase("swraponly", "", `
func wrap(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("a: %w", err)
}
`, "wrap(errOne)")),
	nilCase("swraponlynil", occurs, `
func wrap(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("a: %w", err)
}

func exists() error {
	_, err := os.Stat(".")
	return err
}
`, "wrap(exists())"),
	nilCase("swrapfornil", occurs, `
func wrap(err error) error {
	if err == nil {
		return errTwo
	}
	return nil
}
`, "wrap(errOne)"),
	nilCase("sloop", occurs, `
func run(l []string) error {
	for _, x := range l {
		if x == "" {
			return errOne
		}
	}
	return nil
}
`, "run(strings.Fields(name))"),
	nilCase("spanic", "", `
func run() error {
	panic("no")
}

func safe() (err error) {
	defer func() {
		if recover() != nil {
			err = errOne
		}
	}()
	return run()
}
`, "safe()"),
	nilCase("sstat", occurs, `
func run() error {
	if _, err := os.Stat("."); err != nil {
		return err
	}
	return nil
}
`, "run()"),
	nilCase("sthenalways", "", `
func run() error {
	if err := stat(); err != nil {
		return err
	}
	return os.ErrInvalid
}
`, "run()"),
	nilCase("sjoin", "", `
func run() error {
	return errors.Join(nil, errOne)
}
`, "run()"),
	nilCase("sswitch", "", `
func run(k string) error {
	switch k {
	case "a":
		return nil
	case "b":
		return nil
	}
	return errOne
}
`, `run("c")`),
	nilCase("sswitchgood", occurs, `
func run(k string) error {
	switch k {
	case "a":
		return nil
	case "b":
		return nil
	}
	return errOne
}
`, `run("b")`),
	// The results of one call come from one run of the function.
	successCase("rnumber", "", `
func run(s string) (int, error) {
	if s == "" {
		return 0, errOne
	}
	return 5, nil
}
`, `
n, err := run(name)
if n > 0 {
	if err != nil {
		return err
	}
	return f.Close()
}
if err == nil {
	return nil
}
return f.Close()
`),
	successCase("rlen", "", `
func run(s string) ([]byte, error) {
	if s == "" {
		return nil, errOne
	}
	return []byte("a"), nil
}
`, `
b, err := run(name)
if len(b) > 0 {
	if err != nil {
		return err
	}
	return f.Close()
}
if err == nil {
	return nil
}
return f.Close()
`),
	successCase("rnumberos", "", `
func run(s string) (int, error) {
	if _, err := os.Stat(s); err != nil {
		return 0, err
	}
	return 5, nil
}
`, `
n, err := run(name)
if n > 0 {
	if err != nil {
		return err
	}
	return f.Close()
}
if err == nil {
	return nil
}
return f.Close()
`),
	successCase("rbool", "", `
func run(s string) (bool, error) {
	if _, err := os.Stat(s); err != nil {
		return false, err
	}
	return true, nil
}
`, `
ok, err := run(name)
if ok {
	if err != nil {
		return err
	}
	return f.Close()
}
if err == nil {
	return nil
}
return f.Close()
`),
	successCase("rtext", "", `
func run(s string) (string, error) {
	if _, err := os.Stat(s); err != nil {
		return "", err
	}
	return "a", nil
}
`, `
t, err := run(name)
if t == "a" {
	if err != nil {
		return err
	}
	return f.Close()
}
if err == nil {
	return nil
}
return f.Close()
`),
	successCase("rpointer", "", `
func run(s string) (*int, error) {
	if _, err := os.Stat(s); err != nil {
		return nil, err
	}
	return new(int), nil
}
`, `
p, err := run(name)
if p != nil {
	if err != nil {
		return err
	}
	return f.Close()
}
if err == nil {
	return nil
}
return f.Close()
`),
	successCase("rstruct", "", `
type res struct {
	n int
}

func run(s string) (res, error) {
	if _, err := os.Stat(s); err != nil {
		return res{}, err
	}
	return res{1}, nil
}
`, `
p, err := run(name)
if p.n == 1 {
	if err != nil {
		return err
	}
	return f.Close()
}
if err == nil {
	return nil
}
return f.Close()
`),
	successCase("rtwoerrors", "", `
func run(s string) (error, error) {
	if _, err := os.Stat(s); err != nil {
		return err, err
	}
	return nil, nil
}
`, `
a, err := run("missing")
if a == nil {
	if err != nil {
		return err
	}
	return f.Close()
}
if err == nil {
	return nil
}
return f.Close()
`),
	successCase("rnumbertwin", occurs, "", `
n, err := f.Read(make([]byte, 4))
if n > 0 {
	println(n)
}
if err != nil {
	return err
}
return f.Close()
`),
	successCase("rstatustwin", occurs, `
func fetch(u string) (*http.Response, error) {
	return http.Get(u)
}
`, `
srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(404)
}))
defer srv.Close()
resp, err := fetch(srv.URL)
if err != nil {
	f.Close()
	return err
}
defer resp.Body.Close()
if resp.StatusCode != 200 {
	return nil
}
return f.Close()
`),
	successCase("rstatuschecked", "", `
func fetch(u string) (*http.Response, error) {
	resp, err := http.Get(u)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		resp.Body.Close()
		return nil, errOne
	}
	return resp, nil
}
`, `
resp, err := fetch("http://127.0.0.1:1/")
if err != nil {
	f.Close()
	return err
}
defer resp.Body.Close()
if resp.StatusCode != 200 {
	return nil
}
return f.Close()
`),
	withoutFinding(successCase("rstatusfake", "", `
func fetch(u string) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
}
`, `
resp, err := fetch("x")
if err != nil {
	f.Close()
	return err
}
defer resp.Body.Close()
if resp.StatusCode != 200 {
	return nil
}
return f.Close()
`)),
	// The code does not change io.Discard, thus it has the type of its first value. Its method ReadFrom gives the errors of the source.
	successCase("discard", occurs, "", `
if _, err := io.Copy(io.Discard, f); err != nil {
	return err
}
return f.Close()
`),
	successCase("discardn", occurs, "", `
if _, err := io.CopyN(io.Discard, f, 3); err != nil {
	return err
}
return f.Close()
`),
	successCase("discardwrite", "", "", `
if _, err := io.WriteString(io.Discard, "a"); err != nil {
	return err
}
return f.Close()
`),
	successCase("discardcopy", "", "", `
if _, err := io.Copy(io.Discard, strings.NewReader("a")); err != nil {
	return err
}
return f.Close()
`),
	successCase("discardown", occurs, `
type sink struct{}

func (sink) Write(b []byte) (int, error) {
	return len(b), nil
}

var null io.Writer = sink{}
`, `
if _, err := io.Copy(null, f); err != nil {
	return err
}
return f.Close()
`),
	// A method value that always fails gives no success to the function that calls it.
	nilCase("sboundfails", "", `
type job struct{ path string }

func (j *job) save() error { return start(j.load) }

func (j *job) load() error {
	if _, err := os.Stat(j.path); err != nil {
		return err
	}
	return errOne
}

func start(f func() error) error { return f() }

func finish(j *job) error { return j.save() }
`, "finish(&job{path: name})"),
	nilCase("sboundsucceeds", occurs, `
type job struct{ path string }

func (j *job) save() error { return start(j.load) }

func (j *job) load() error {
	if _, err := os.Stat(j.path); err != nil {
		return err
	}
	return nil
}

func start(f func() error) error { return f() }

func finish(j *job) error { return j.save() }
`, "finish(&job{path: name})"),
	// A method gives itself to the function that calls it.
	nilCase("sboundself", "", `
type job struct{ left int }

func (j *job) save() error {
	if j.left == 0 {
		return errOne
	}
	j.left--
	if err := start(j.save); err != nil {
		return err
	}
	return nil
}

func start(f func() error) error { return f() }

func finish(j *job) error { return j.save() }
`, "finish(&job{left: len(name)})"),
	nilCase("sboundother", "", `
type job struct{ left int }

func (j *job) save() error {
	if j.left == 0 {
		return errOne
	}
	j.left--
	return start(j.load)
}

func (j *job) load() error { return start(j.save) }

func start(f func() error) error { return f() }

func finish(j *job) error { return j.save() }
`, "finish(&job{left: len(name)})"),
	// The program sets the field only after a check of the same field.
	nilCase("sfieldcheck", occurs, `
type conn struct{ port string }

func (c *conn) check() error {
	if c.port == "" {
		return nil
	}
	_, err := strconv.Atoi(c.port)
	return err
}

func (c *conn) load(port string) error {
	if err := c.check(); err != nil {
		c.port = port
		return err
	}
	return nil
}

func start(c *conn, name string) error {
	if err := c.load(name); err != nil {
		return err
	}
	return c.check()
}
`, "start(&conn{}, name)"),
	// A call succeeds only if a run of the function gives nil for these arguments.
	nilCase("smutualkept", occurs, `
var depth int

func next(s string) error {
	if s == "" {
		return nil
	}
	return run(s[1:])
}

func run(s string) (err error) {
	if s == "x" {
		return errTwo
	}
	depth++
	defer func() {
		depth--
	}()
	if len(s) > 100 {
		return errOne
	}
	if err = next(s); err != nil {
		return err
	}
	if len(s) > 200 {
		return errTwo
	}
	return nil
}
`, "run(name)"),
	nilCase("smutualnever", "", `
var depth int

func next(s string) error {
	if s == "" {
		return nil
	}
	return run(s[1:])
}

func run(s string) (err error) {
	if s == "x" {
		return errTwo
	}
	depth++
	defer func() {
		depth--
	}()
	if len(s) > 100 {
		return errOne
	}
	if err = next(s); err != nil {
		return err
	}
	if len(s) > 200 {
		return errTwo
	}
	return errOne
}
`, "run(name)"),
	// A test for a given error does not hold only if the function can also give a different one.
	successCase("dmutualonly", "", `
var depth int

func next(s string) error {
	if s == "" {
		return errOne
	}
	return run(s[1:])
}

func run(s string) (err error) {
	if s == "x" {
		return errOne
	}
	depth++
	defer func() {
		depth--
	}()
	if len(s) > 100 {
		return errOne
	}
	if err = next(s); err != nil && !errors.Is(err, errOne) {
		return err
	}
	if len(s) > 200 {
		return errOne
	}
	return nil
}
`, `
if err := run(name); err != nil && !errors.Is(err, errOne) {
	return err
}
return f.Close()
`),
	// A call succeeds only if a run of the function gives nil for these arguments.
	nilCase("spassed", occurs, `
func check(prev error, s string) error {
	if prev != nil {
		return prev
	}
	if s == "x" {
		return errOne
	}
	return nil
}

func open(prev error, s string) (err error) {
	if err = check(prev, s); err != nil {
		return err
	}
	if s == "x" {
		return errTwo
	}
	return nil
}

func again(s string, prev error) error {
	if err := open(prev, s); err != nil {
		return err
	}
	if err := check(prev, s); err != nil {
		return err
	}
	return nil
}
`, "again(name, nil)"),
	nilCase("sconstmethod", "", `
type namer interface {
	name() error
}

func run() (err error) {
	defer func() {
		if recover() != nil {
			err = errOne
		}
	}()
	return namer(nil).name()
}
`, "run()"),
	unproven(nilCase("sparserend", occurs, `
type parser struct {
	left []string
}

var errDone = errors.New("done")

func (p *parser) next() (string, error) {
	if len(p.left) == 0 {
		return "", errDone
	}
	word := p.left[0]
	p.left = p.left[1:]
	if word == "" {
		return "", errOne
	}
	return word, nil
}

func run() error {
	p := &parser{left: os.Args}
	for {
		_, err := p.next()
		if err == errDone {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
`, "run()")),
	nilCase("sparsernoend", "", `
type parser struct {
	left []string
}

var errDone = errors.New("done")

func (p *parser) next() (string, error) {
	if len(p.left) == 0 {
		return "", errTwo
	}
	word := p.left[0]
	p.left = p.left[1:]
	if word == "" {
		return "", errOne
	}
	return word, nil
}

func run() error {
	p := &parser{left: os.Args}
	for {
		_, err := p.next()
		if err == errDone {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
`, "run()"),
	unproven(nilCase("sreadend", occurs, `
func run(r io.Reader) error {
	buf := make([]byte, 8)
	for {
		_, err := r.Read(buf)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
`, "run(strings.NewReader(name))")),
	nilCase("sreadendfails", "", `
func run(r io.Reader) error {
	buf := make([]byte, 8)
	for {
		_, err := r.Read(buf)
		if err == io.EOF {
			return errOne
		}
		if err != nil {
			return err
		}
	}
}
`, "run(strings.NewReader(name))"),
	nilCase("smissing", occurs, `
func run() error {
	var missing []string
	if os.Getenv("DEMO_ONE") != "" {
		missing = append(missing, "one")
	}
	if os.Getenv("DEMO_TWO") != "" {
		missing = append(missing, "two")
	}
	if len(missing) > 0 {
		return errOne
	}
	return nil
}
`, "run()"),
	nilCase("smissingalways", "", `
func run() error {
	var missing []string
	if os.Getenv("DEMO_ONE") != "" {
		missing = append(missing, "one")
	}
	if os.Getenv("DEMO_TWO") != "" {
		missing = append(missing, "two")
	}
	if len(missing) >= 0 {
		return errOne
	}
	return nil
}
`, "run()"),
	nilCase("sflag", occurs, `
func run() error {
	found := false
	for _, arg := range os.Args {
		if arg != "" {
			found = true
		}
	}
	if !found {
		return errOne
	}
	return nil
}
`, "run()"),
	nilCase("sflagnever", "", `
func run() error {
	found := false
	for _, arg := range os.Args {
		if arg != "" {
			found = false
		}
	}
	if !found {
		return errOne
	}
	return nil
}
`, "run()"),
	nilCase("svariadic", occurs, `
func run(names ...string) error {
	for _, n := range names {
		if n != os.Args[0] {
			return nil
		}
	}
	return errOne
}
`, `run("a", "b")`),
	nilCase("svariadicempty", "", `
func run(names ...string) error {
	for _, n := range names {
		if n != os.Args[0] {
			return nil
		}
	}
	return errOne
}
`, "run()"),
	nilCase("swrapafter", occurs, `
func run() error {
	_, err := os.Stat(os.Args[0])
	if err != nil {
		err = fmt.Errorf("stat: %w", err)
	}
	return err
}
`, "run()"),
	nilCase("swrapalways", "", `
func run() error {
	_, err := os.Stat(os.Args[0])
	if err != nil {
		err = fmt.Errorf("stat: %w", err)
	} else {
		err = errOne
	}
	return err
}
`, "run()"),
	nilCase("sfilled", occurs, `
func run() error {
	var v struct {
		Code int
	}
	if err := json.Unmarshal([]byte("{}"), &v); err != nil {
		return err
	}
	if v.Code != 0 {
		return errOne
	}
	return nil
}
`, "run()"),
	nilCase("sfilledfails", "", `
func run() error {
	var v struct {
		Code int
	}
	if err := json.Unmarshal([]byte("{}"), &v); err != nil {
		return err
	}
	if v.Code != 0 {
		return errOne
	}
	return errTwo
}
`, "run()"),
	nilCase("sconstfunc", "", `
func run() (err error) {
	defer func() {
		if recover() != nil {
			err = errOne
		}
	}()
	var act func() error
	return act()
}
`, "run()"),
	nilCase("svariadicpass", occurs, `
func run(names ...string) error {
	for _, n := range names {
		if n != os.Args[0] {
			return nil
		}
	}
	return errOne
}

func pass(names ...string) error {
	return run(names...)
}
`, `pass("a", "b")`),
	nilCase("svariadicpassempty", "", `
func run(names ...string) error {
	for _, n := range names {
		if n != os.Args[0] {
			return nil
		}
	}
	return errOne
}

func pass(names ...string) error {
	return run(names...)
}
`, "pass()"),
	nilCase("scount", occurs, `
func run(n int) error {
	for i := 0; i < n; i++ {
		if _, err := os.Stat(os.Args[0]); err == nil {
			return nil
		}
	}
	return errOne
}
`, "run(3)"),
	nilCase("scountzero", "", `
func run(n int) error {
	for i := 0; i < n; i++ {
		if _, err := os.Stat(os.Args[0]); err == nil {
			return nil
		}
	}
	return errOne
}
`, "run(0)"),
	nilCase("sindex", occurs, `
func run() error {
	at := -1
	for i, arg := range os.Args {
		if arg != "" {
			at = i
		}
	}
	if at < 0 {
		return errOne
	}
	return nil
}
`, "run()"),
	nilCase("scountdata", occurs, `
func run() error {
	n := 0
	for i := 0; i < 3; i++ {
		if os.Getenv("DEMO") != "" {
			n++
		}
	}
	if n != 0 {
		return errOne
	}
	return nil
}
`, "run()"),
	nilCase("scountall", "", `
func run() error {
	n := 0
	for i := 0; i < 3; i++ {
		n++
	}
	if n != 0 {
		return errOne
	}
	return nil
}
`, "run()"),
	nilCase("sparamerror", occurs, `
func keep(err error) error {
	if err != nil {
		return err
	}
	return nil
}

func run(prev error) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	defer f.Close()
	if err := keep(prev); err != nil {
		return err
	}
	return nil
}
`, "run(nil)"),
	// The function knows the objects in the fields of its own objects.
	successCase("sfieldbound", "", fieldObjects, `
b := box{w: failing{}}
act := b.w.work
if err := act(); err == nil {
	return nil
}
return f.Close()
`),
	successCase("sfieldboundgood", occurs, fieldObjects, `
b := box{w: good{}}
act := b.w.work
if err := act(); err == nil {
	return nil
}
return f.Close()
`),
	successCase("sfielddirect", "", fieldObjects, `
b := box{w: failing{}}
if err := b.w.work(); err == nil {
	return nil
}
return f.Close()
`),
	successCase("sfielddirectgood", occurs, fieldObjects, `
b := box{w: good{}}
if err := b.w.work(); err == nil {
	return nil
}
return f.Close()
`),
	successCase("sfieldfunc", "", fieldObjects, `
h := holder{fn: failing{}.work}
if err := h.fn(); err == nil {
	return nil
}
return f.Close()
`),
	successCase("sfieldfuncgood", occurs, fieldObjects, `
h := holder{fn: good{}.work}
if err := h.fn(); err == nil {
	return nil
}
return f.Close()
`),
	successCase("sfieldliteral", "", fieldObjects, `
h := &holder{}
h.fn = failing{}.work
if err := do(h.fn); err == nil {
	return nil
}
return f.Close()
`),
	successCase("sfieldliteralgood", occurs, fieldObjects, `
h := &holder{}
h.fn = good{}.work
if err := do(h.fn); err == nil {
	return nil
}
return f.Close()
`),
	successCase("sfieldembedded", "", fieldObjects, `
o := outer{worker: failing{}}
if err := do(o.work); err == nil {
	return nil
}
return f.Close()
`),
	successCase("sfieldembeddedgood", occurs, fieldObjects, `
o := outer{worker: good{}}
if err := do(o.work); err == nil {
	return nil
}
return f.Close()
`),
	successCase("sfieldpassed", "", fieldObjects, `
o := outer{worker: failing{}}
b := box{w: o}
if err := b.w.work(); err == nil {
	return nil
}
return f.Close()
`),
	successCase("sfieldpassedgood", occurs, fieldObjects, `
o := outer{worker: good{}}
b := box{w: o}
if err := b.w.work(); err == nil {
	return nil
}
return f.Close()
`),
	successCase("sfieldnested", "", fieldObjects, `
type both struct {
	b box
}
x := both{b: box{w: failing{}}}
act := x.b.w.work
if err := act(); err == nil {
	return nil
}
return f.Close()
`),
	successCase("sfieldnestedgood", occurs, fieldObjects, `
type both struct {
	b box
}
x := both{b: box{w: good{}}}
act := x.b.w.work
if err := act(); err == nil {
	return nil
}
return f.Close()
`),
	successCase("sfieldcopy", "", fieldObjects, `
b := box{w: failing{}}
c := b
act := c.w.work
if err := act(); err == nil {
	return nil
}
return f.Close()
`),
	successCase("sfieldcopygood", occurs, fieldObjects, `
b := box{w: good{}}
c := b
act := c.w.work
if err := act(); err == nil {
	return nil
}
return f.Close()
`),
	successCase("sfieldinner", "", fieldObjects, `
type both struct {
	b box
}
var x both
x.b.w = failing{}
y := x
if err := y.b.w.work(); err == nil {
	return nil
}
return f.Close()
`),
	successCase("sfieldinnergood", occurs, fieldObjects, `
type both struct {
	b box
}
var x both
x.b.w = good{}
y := x
if err := y.b.w.work(); err == nil {
	return nil
}
return f.Close()
`),
	successCase("sfieldswap", "", fieldObjects, `
a, b := box{w: failing{}}, box{w: failing{}}
a, b = b, a
act := b.w.work
if err := act(); err == nil {
	return nil
}
return f.Close()
`),
	successCase("sfieldswapgood", occurs, fieldObjects, `
a, b := box{w: good{}}, box{w: good{}}
a, b = b, a
act := b.w.work
if err := act(); err == nil {
	return nil
}
return f.Close()
`),
	successCase("sfieldpointer", "", fieldObjects, `
b := &box{w: failing{}}
act := b.w.work
if err := act(); err == nil {
	return nil
}
return f.Close()
`),
	successCase("sfieldpointergood", occurs, fieldObjects, `
b := &box{w: good{}}
act := b.w.work
if err := act(); err == nil {
	return nil
}
return f.Close()
`),
	// A field can get its own value, or that of a different field.
	fieldCase("sfieldself", "", `
h := holder{fn: failing{}.work}
if on {
	h.fn = h.fn
}
`, "h.fn()"),
	fieldCase("sfieldcross", "", `
a, b := holder{fn: failing{}.work}, holder{fn: failing{}.work}
a.fn = b.fn
b.fn = a.fn
`, "a.fn()"),
	fieldCase("sfieldswaploop", "", `
a, b := holder{fn: failing{}.work}, holder{fn: failing{}.work}
for range 3 {
	a, b = b, a
}
`, "a.fn()"),
	fieldCase("sfieldphi", "", `
a, b := holder{fn: failing{}.work}, holder{fn: failing{}.work}
fn := a.fn
for range 3 {
	if on {
		fn = b.fn
	}
	a.fn = fn
	b.fn = a.fn
}
`, "b.fn()"),
	fieldCase("sfieldwrap", "", `
h := holder{fn: failing{}.work}
if on {
	h.fn = wrapped(h.fn).work
}
`, "h.fn()"),
	fieldCase("sfieldouter", "", `
b := box{w: failing{}}
if on {
	b.w = outer{b.w}
}
act := b.w.work
`, "act()"),
	fieldCase("sfieldselfgood", occurs, `
h := holder{fn: good{}.work}
if on {
	h.fn = h.fn
}
`, "h.fn()"),
	fieldCase("sfieldcrossgood", occurs, `
a, b := holder{fn: good{}.work}, holder{fn: good{}.work}
a.fn = b.fn
b.fn = a.fn
`, "a.fn()"),
	fieldCase("sfieldswaploopgood", occurs, `
a, b := holder{fn: good{}.work}, holder{fn: good{}.work}
for range 3 {
	a, b = b, a
}
`, "a.fn()"),
	fieldCase("sfieldphigood", occurs, `
a, b := holder{fn: good{}.work}, holder{fn: good{}.work}
fn := a.fn
for range 3 {
	if on {
		fn = b.fn
	}
	a.fn = fn
	b.fn = a.fn
}
`, "b.fn()"),
	fieldCase("sfieldwrapgood", occurs, `
h := holder{fn: good{}.work}
if on {
	h.fn = wrapped(h.fn).work
}
`, "h.fn()"),
	fieldCase("sfieldoutergood", occurs, `
b := box{w: good{}}
if on {
	b.w = outer{b.w}
}
act := b.w.work
`, "act()"),
	// A later assignment replaces the value.
	fieldCase("sfieldlater", "", `
h := holder{fn: good{}.work}
h.fn = failing{}.work
`, "h.fn()"),
	fieldCase("sfieldlatercopy", "", `
h := holder{fn: good{}.work}
c := h
h.fn = failing{}.work
c = h
`, "c.fn()"),
	fieldCase("sfieldlatergood", occurs, `
h := holder{fn: failing{}.work}
h.fn = good{}.work
`, "h.fn()"),
	fieldCase("sfieldlatercopygood", occurs, `
h := holder{fn: failing{}.work}
c := h
h.fn = good{}.work
c = h
`, "c.fn()"),
	fieldCase("sfieldsome", "", `
h := holder{fn: good{}.work}
if on {
	h.fn = failing{}.work
}
`, "h.fn()"),
	// Other code changes the object. The first value then tells nothing.
	fieldCase("sfieldset", occurs, `
h := holder{fn: failing{}.work}
set(&h)
`, "h.fn()"),
	fieldCase("sfieldsetliteral", occurs, `
h := holder{fn: failing{}.work}
func() { h.fn = good{}.work }()
`, "h.fn()"),
	fieldCase("sfieldsetresult", occurs, `
h := holder{fn: failing{}.work}
h = same(holder{fn: good{}.work})
`, "h.fn()"),
	fieldCase("sfieldsetparameter", occurs, `
h := holder{fn: failing{}.work}
func(other holder) { h = other }(holder{fn: good{}.work})
`, "h.fn()"),
	fieldCase("sfieldsetnested", occurs, `
h := holder{fn: failing{}.work}
n := struct{ p *holder }{&h}
set(n.p)
`, "h.fn()"),
	fieldCase("sfieldsetbound", occurs, `
b := box{w: failing{}}
setWorker(&b)
act := b.w.work
`, "act()"),
	// The change always occurs, and its function always fails.
	fieldCase("sfieldspoil", "", `
h := holder{fn: good{}.work}
spoil(&h)
`, "h.fn()"),
	fieldCase("sfieldspoiltwo", "", `
h := holder{fn: good{}.work}
spoilLater(&h)
`, "h.fn()"),
	fieldCase("sfieldspoilliteral", "", `
h := holder{fn: good{}.work}
func() { h.fn = failing{}.work }()
`, "h.fn()"),
	fieldCase("sfieldspoilresult", "", `
h := holder{fn: good{}.work}
h = same(holder{fn: failing{}.work})
`, "h.fn()"),
	fieldCase("sfieldspoilparameter", "", `
h := holder{fn: good{}.work}
func(other holder) { h = other }(holder{fn: failing{}.work})
`, "h.fn()"),
	fieldCase("sfieldspoilnested", "", `
h := holder{fn: good{}.work}
n := struct{ p *holder }{&h}
spoil(n.p)
`, "h.fn()"),
	fieldCase("sfieldspoilpointer", "", `
h := holder{fn: good{}.work}
n := struct{ p *holder }{&h}
n.p.fn = failing{}.work
`, "h.fn()"),
	fieldCase("sfieldspoilbound", "", `
b := box{w: good{}}
spoilWorker(&b)
act := b.w.work
`, "act()"),
	fieldCase("sfieldspoilvariable", "", `
act := good{}.work
func() { act = failing{}.work }()
`, "act()"),
	// The first function always fails, but not the one after the change.
	fieldCase("sfieldsetdirect", occurs, `
b := box{w: failing{}}
setWorker(&b)
`, "b.w.work()"),
	fieldCase("sfieldsetpointer", occurs, `
h := holder{fn: failing{}.work}
n := struct{ p *holder }{&h}
n.p.fn = good{}.work
`, "h.fn()"),
	fieldCase("sfieldsetvariable", occurs, `
act := failing{}.work
func() { act = good{}.work }()
`, "act()"),
	fieldCase("sfieldsetagain", occurs, `
h := holder{fn: good{}.work}
spoil(&h)
set(&h)
`, "h.fn()"),
	fieldCase("sfieldspoilother", occurs, `
h := holder{fn: good{}.work}
other := h
spoil(&other)
`, "h.fn()"),
	// Not each way through the helper changes the function.
	fieldCase("sfieldsetsometimes", "", `
h := holder{fn: failing{}.work}
setUnless(on, &h)
`, "h.fn()"),
	// A function makes the object.
	fieldCase("sfieldnew", "", `
b := newBox(failing{})
`, "b.w.work()"),
	fieldCase("sfieldnewgood", occurs, `
b := newBox(good{})
`, "b.w.work()"),
	fieldCase("sfieldnewerror", "", `
b, err := openBox(failing{})
if err != nil {
	return f.Close()
}
act := b.w.work
`, "act()"),
	fieldCase("sfieldnewerrorgood", occurs, `
b, err := openBox(good{})
if err != nil {
	return f.Close()
}
act := b.w.work
`, "act()"),
	fieldCase("sfieldnewtwice", "", `
b := defaultBox()
spoilWorker(b)
`, "b.w.work()"),
	fieldCase("sfieldnewtwicegood", occurs, `
b := newBox(failing{})
setWorker(b)
`, "b.w.work()"),
	fieldCase("sfieldnewdefault", occurs, `
b := defaultBox()
`, "b.w.work()"),
	fieldCase("sfieldnewother", occurs, `
a, b := newBox(good{}), newBox(good{})
spoilWorker(a)
`, "b.w.work()"),
	// A loop changes the function. It surely has an iteration.
	fieldCase("sfieldrange", occurs, `
h := holder{fn: failing{}.work}
for range 3 {
	set(&h)
}
`, "h.fn()"),
	fieldCase("sfieldrangebad", "", `
h := holder{fn: good{}.work}
for range 3 {
	spoil(&h)
}
`, "h.fn()"),
	fieldCase("sfieldcount", occurs, `
h := holder{fn: failing{}.work}
for i := 0; i < 3; i++ {
	h.fn = good{}.work
}
`, "h.fn()"),
	fieldCase("sfieldcountbad", "", `
h := holder{fn: good{}.work}
for i := 3; i > 0; i-- {
	h.fn = failing{}.work
}
`, "h.fn()"),
	// The loop ends before the change.
	fieldCase("sfieldbreak", "", `
h := holder{fn: failing{}.work}
for range 3 {
	if on {
		break
	}
	set(&h)
}
`, "h.fn()"),
	// The change is after the call.
	successCase("sfieldspoilafter", occurs, fieldObjects, `
h := holder{fn: good{}.work}
err = h.fn()
spoil(&h)
if err == nil {
	return nil
}
return f.Close()
`),
}

// nilCase returns the case in which read does not close the file if call gives nil.
func nilCase(name, shows, code, call string) pathCase {
	return successCase(name, shows, code, `
if err := `+call+`; err == nil {
	return nil
}
return f.Close()
`)
}

// fieldCase is nilCase for a call after the statements body, which work with the objects of fieldObjects.
func fieldCase(name, shows, body, call string) pathCase {
	return successCase(name, shows, fieldObjects, body+`
if err := `+call+`; err == nil {
	return nil
}
return f.Close()
`)
}

// differentCase returns the case in which read does not close the file if call gives an error for which test does not hold.
func differentCase(name, shows, code, call, test string) pathCase {
	return successCase(name, shows, code, `
if err := `+call+`; err != nil {
	if `+test+` {
		return f.Close()
	}
	return nil
}
return f.Close()
`)
}

// methodValues has objects whose method always fails, or never, and functions that call the method in different forms.
const methodValues = `
type worker interface{ work() error }

type failing struct{}

func (failing) work() error { return errOne }

type good struct{}

func (good) work() error { return nil }

type act func() error

func (act) work() error { return errOne }

type calls func() error

func (c calls) work() error { return c() }

func run[T worker](t T) error { return t.work() }

func bound[T worker](t T) error { do := t.work; return do() }

func boundInterface(w worker) error { do := w.work; return do() }

func do(f func() error) error { return f() }
`

// successCase returns the case in which read runs the statements body while it has an open file.
// withoutFinding is for a case about which gotcha knows that no run has the defect.
func withoutFinding(tc pathCase) pathCase {
	tc.rule = ""
	return tc
}

func successCase(name, shows, code, body string) pathCase {
	return pathCase{name: name, rule: report.RuleResourceLeak, shows: shows, code: `
var errOne = errors.New("one")
var errTwo = errors.New("two")
var on = len(os.Args) > 0

func stat() error {
	_, err := os.Stat("missing")
	return err
}
` + code + `
func demo() { read(".") }

func read(name string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}` + body + `}
`}
}

// fieldObjects has types with an object or a function in a field.
const fieldObjects = `
type worker interface {
	work() error
}

type failing struct{}

func (failing) work() error {
	return errOne
}

type good struct{}

func (good) work() error {
	return nil
}

type box struct {
	w worker
}

type holder struct {
	fn func() error
}

type outer struct {
	worker
}

func do(fn func() error) error {
	return fn()
}

type wrapped func() error

func (fn wrapped) work() error { return fn() }

func set(h *holder) { h.fn = good{}.work }

func setWorker(b *box) { b.w = good{} }

func setUnless(skip bool, h *holder) {
	if skip {
		return
	}
	set(h)
}

func spoil(h *holder) { h.fn = failing{}.work }

func spoilLater(h *holder) {
	set(h)
	spoil(h)
}

func spoilWorker(b *box) { b.w = failing{} }

func newBox(w worker) *box { return &box{w: w} }

func openBox(w worker) (*box, error) {
	if !on {
		return nil, errTwo
	}
	b := new(box)
	b.w = w
	return b, nil
}

func defaultBox() *box {
	b := newBox(failing{})
	setWorker(b)
	return b
}

func same(h holder) holder { return h }
`
