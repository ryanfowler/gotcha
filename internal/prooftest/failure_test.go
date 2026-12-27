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
	failureCase("failsww", occurs, `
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
`),
	failureCase("failswsecond", occurs, `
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
`),
	failureCase("failswunwrap", occurs, `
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
`),
	failureCase("failswplain", occurs, `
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
`),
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
	failureCase("failsg2helperw", occurs, `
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
`),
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
	failureCase("failscallbackgives", occurs, `
func through(g func() error) error { return g() }
`, `
if err := through(func() error { _, err := os.Stat("missing"); return err }); os.IsNotExist(err) {
	return err
}
`),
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
	failureCase("failsnilarg", "", `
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
	failureCase("failsmopposite", "", `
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
	failureCase("failsmswitch", "", `
func stat() error { _, err := os.Stat("missing"); return err }
func run(m string) error {
	if m != "a" {
		return nil
	}
	switch m {
	case "b":
		return stat()
	}
	return nil
}
`, `
if err := run("b"); err != nil {
	return err
}
`),
	failureCase("failsmseen", "", `
func stat() error { _, err := os.Stat("missing"); return err }
func run(l []string) error {
	seen := false
	for _, x := range l {
		if x == "" {
			continue
		}
		if seen {
			return stat()
		}
	}
	return nil
}
`, `
if err := run([]string{"a", "b"}); err != nil {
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
func run() error {
	if err := in(new(int)); err != nil {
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
	failureCase("failsmisafter", occurs, `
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
`),
	failureCase("failsmisother", occurs, `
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
`),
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
