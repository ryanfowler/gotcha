package protected

import "sync"

// Client has a setter and a getter for its logger. The getter takes the
// mutex only to read the logger: thus the mutex protects the logger.
type Client struct {
	mu     sync.Mutex
	logger string
	tag    string
	calls  int
	hook   func() string
	conn   *int
}

func (c *Client) SetLogger(s string) {
	c.mu.Lock()
	c.logger = s
	c.mu.Unlock()
}

func (c *Client) Logger() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.logger
}

func (c *Client) Sync() string {
	return c.logger // want `protected.Client.logger is read without a lock; every known write holds protected.Client.mu .*; 1 other function does the same`
}

// All the uses without the mutex are one defect.
func (c *Client) Ping() string { return c.logger }

// Other code keeps the function and calls it later.
func (c *Client) Install() {
	c.hook = func() string {
		return c.tag // want `protected.Client.tag is read without a lock`
	}
}

func (c *Client) SetTag(s string) {
	c.mu.Lock()
	c.tag = s
	c.mu.Unlock()
}

func (c *Client) Tag() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.tag
}

// The function that calls the literal takes the mutex.
func (c *Client) locked(f func() string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return f()
}

func (c *Client) Describe() string {
	return c.locked(func() string { return c.logger })
}

// The caller of the result can hold the mutex.
func (c *Client) Option() func() string {
	return func() string { return c.logger }
}

// No other goroutine sees the client.
func NewClient(s string) string {
	c := &Client{}
	c.SetLogger(s)
	return c.logger
}

// Each caller of peek holds the mutex.
func (c *Client) peek() string { return c.logger }

func (c *Client) Peek() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.peek()
}

// No function takes the mutex only to read the number of calls.
func (c *Client) Call() {
	c.mu.Lock()
	c.calls++
	c.mu.Unlock()
}

func (c *Client) Calls() int { return c.calls }

// The connection changes only one time. Connect sees that change.
func (c *Client) Connect() int {
	c.connect()
	return *c.conn
}

func (c *Client) connect() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		c.conn = new(int)
	}
}

func (c *Client) Connected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn != nil
}

// Worker has one goroutine that writes the state. It takes the mutex for the
// readers, and needs no mutex for its own reads.
type Worker struct {
	mu    sync.Mutex
	state int
	name  string
	limit int
}

func (w *Worker) Start(name string) {
	w.mu.Lock()
	w.name = name
	w.mu.Unlock()
	go w.run()
}

func (w *Worker) run() {
	for w.state < 10 {
		w.mu.Lock()
		w.state++
		w.mu.Unlock()
	}
	_ = w.name          // Start writes the name before it starts run.
	for range w.limit { // want `protected.Worker.limit is read without a lock`
		_ = w.State()
	}
}

func (w *Worker) SetLimit(n int) {
	w.mu.Lock()
	w.limit = n
	w.mu.Unlock()
}

func (w *Worker) State() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.state
}

func (w *Worker) Name() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.name
}

func (w *Worker) Limit() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.limit
}

// Log takes the mutex for its goroutine only. Other code must not call Append
// and Size at the same time.
type Log struct {
	mu    sync.Mutex
	block []byte
}

func (l *Log) Open() { go l.flush() }

func (l *Log) flush() {
	l.mu.Lock()
	_ = l.block
	l.mu.Unlock()
}

func (l *Log) Append(b []byte) {
	l.mu.Lock()
	l.block = b
	l.mu.Unlock()
}

func (l *Log) Size() int { return len(l.block) }

func (c *Client) Use() int {
	if !c.Connected() {
		return 0
	}
	return *c.conn
}

// The object is new.
func Banner() string {
	c := &Client{}
	c.logger = "banner"
	return c.logger
}

// withClient holds a mutex that has no name in its caller.
func withClient(all map[string]*Client, k string, f func(*Client) string) string {
	c := all[k]
	c.mu.Lock()
	defer c.mu.Unlock()
	return f(c)
}

func Show(all map[string]*Client, k string) string {
	return withClient(all, k, func(c *Client) string { return c.logger })
}

// Writer calls its method through a field. The analysis does not know that
// Write calls it, and Write is the only function that uses the buffer.
type Writer struct {
	mu   sync.Mutex
	buf  []byte
	emit func([]byte)
}

func NewWriter() *Writer {
	w := &Writer{}
	w.emit = w.emitPlain
	return w
}

func (w *Writer) emitPlain(b []byte) {
	w.mu.Lock()
	w.buf = b
	w.mu.Unlock()
}

func (w *Writer) Write(b []byte) int {
	w.emit(b)
	return len(w.buf)
}

func (w *Writer) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	_ = w.buf
}
