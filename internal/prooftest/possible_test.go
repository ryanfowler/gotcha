package prooftest

import "github.com/ryanfowler/gotcha/internal/report"

// possibleCases have the form of findings in real projects. In those with a defect, a run with the defect is possible: the code does not
// settle a condition on the way. In the other ones, the code excludes each such run, although the condition looks open.
var possibleCases = []pathCase{
	// syncthing cmd/strelaysrv/pool.go:60: a server gives a body that is not JSON.
	{name: "possiblejson", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<html>") }))
	defer server.Close()
	defer http.DefaultClient.CloseIdleConnections()
	Join(server.URL)
}

func Join(pool string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	resp, err := http.Post(pool, "application/json", nil)
	if err != nil {
		f.Close()
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		f.Close()
		return err
	}
	var answer struct{ Wait int }
	if err := json.Unmarshal(data, &answer); err != nil {
		return err
	}
	return f.Close()
}
`},
	// badger table/table.go:736: the length in a damaged file is too large.
	{name: "possiblechecksum", rule: report.RuleUseAfterError, shows: "panic", code: `
type block struct{ data []byte }

type table struct{ data []byte }

func (t *table) block() (*block, error) {
	if len(t.data) < 1 {
		return nil, io.ErrUnexpectedEOF
	}
	size := int(t.data[0])
	if size > len(t.data)-1 {
		return nil, errors.New("invalid length")
	}
	return &block{t.data[1 : 1+size]}, nil
}

func demo() {
	name := filepath.Join(os.TempDir(), "table")
	os.WriteFile(name, []byte{200, 1}, 0o600)
	Size(name)
}

func Size(name string) int {
	data, err := os.ReadFile(name)
	if err != nil {
		return 0
	}
	t := &table{data}
	b, err := t.block()
	if err != nil {
		log.Print(err)
	}
	return len(b.data)
}
`},
	// kubernetes cmd/kube-apiserver/app/testing/testserver.go:450: a flag of the caller has a wrong range.
	{name: "possibleflag", rule: report.RuleResourceLeak, shows: "file", code: `
type options struct{ ranges string }

func parse(list string) (*net.IPNet, error) {
	parts := strings.Split(list, ",")
	if len(parts) == 0 || parts[0] == "" {
		return &net.IPNet{}, nil
	}
	_, network, err := net.ParseCIDR(parts[0])
	if err != nil {
		return nil, fmt.Errorf("the range is wrong: %w", err)
	}
	return network, nil
}

func (o *options) complete() error {
	_, err := parse(o.ranges)
	return err
}

func demo() { Start([]string{"10.0.0.0"}) }

func Start(flags []string) error {
	o := &options{}
	for _, flag := range flags {
		o.ranges = flag
	}
	key, err := os.Open(".")
	if err != nil {
		return err
	}
	if err := o.complete(); err != nil {
		return err
	}
	return key.Close()
}
`},
	// kubernetes samples/generic/server/testing/testserver.go:164: the caller sets a wrong option.
	{name: "possibleoptions", rule: report.RuleResourceLeak, shows: "file", code: `
type Options struct {
	Port  int
	Watch bool
}

func (o Options) complete() (Options, error) {
	if o.Port < 0 || o.Port > 65535 {
		return Options{}, fmt.Errorf("%d is not a port", o.Port)
	}
	o.Watch = true
	return o, nil
}

func demo() { Start(Options{Port: 70000}) }

func Start(o Options) error {
	key, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := o.complete(); err != nil {
		return err
	}
	return key.Close()
}
`},
	// kubernetes devicemanager/plugin/v1beta1/stub.go:145: the watcher does not find the directory.
	{name: "possiblewatch", rule: report.RuleResourceLeak, shows: "file", code: `
type watcher struct {
	closed bool
	seen   map[string]os.FileInfo
}

func (w *watcher) add(path string, follow, recurse bool) error {
	if w.closed {
		return errors.New("closed")
	}
	register := func(path string, flags int) error {
		if follow {
			flags |= 1
		}
		if recurse {
			flags |= 2
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		w.seen[path] = info
		return nil
	}
	if recurse {
		return filepath.WalkDir(path, func(path string, _ fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			return register(path, 4)
		})
	}
	return register(path, 0)
}

func demo() { Start(&watcher{seen: map[string]os.FileInfo{}}, "missing") }

func Start(w *watcher, dir string) error {
	socket, err := os.Open(".")
	if err != nil {
		return err
	}
	if err := w.add(dir, true, false); err != nil {
		return err
	}
	return socket.Close()
}
`},
	// The return statement sets the named result.
	{name: "returnedlater", rule: report.RuleDeferredNilError, shows: "panic", code: `
func demo() { remove("/no/such/file") }

func done(err error) {
	if err == nil {
		panic("no error")
	}
}

func remove(name string) (err error) {
	defer done(err)
	if e := os.Remove(name); e != nil {
		return e
	}
	return errors.New("the file exists")
}
`},
	{name: "returnednil", code: `
func demo() { remove("/no/such/file") }

func done(err error) {
	if err != nil {
		panic("an error")
	}
}

func remove(name string) (err error) {
	defer done(err)
	if e := os.Remove(name); e != nil {
		fmt.Println(e)
	}
	return nil
}
`},
	// minio cmd/ftp-server-driver.go:445: the path has no bucket.
	{name: "possibletextempty", rule: report.RuleDeferredNilError, shows: "panic", code: `
func demo() { Remove("/") }

func done(err error) {
	if err == nil {
		panic("no error")
	}
}

func Remove(path string) (err error) {
	defer done(err)
	if bucket, _ := split(path); bucket == "" {
		return errors.New("the bucket has no name")
	}
	_, err = os.ReadFile("missing")
	return nil
}

func split(path string) (bucket, object string) { return splitBase("", path) }

func splitBase(base, path string) (bucket, object string) {
	path = strings.TrimPrefix(path, base)
	path = strings.TrimPrefix(path, "/")
	i := strings.Index(path, "/")
	if i < 0 {
		return path, ""
	}
	return path[:i], path[i+1:]
}
`},
	{name: "possibletextindex", rule: report.RuleDeferredNilError, shows: "panic", code: `
func demo() { Remove("a/b") }

func done(err error) {
	if err == nil {
		panic("no error")
	}
}

func Remove(path string) (err error) {
	defer done(err)
	if strings.LastIndex(path, "/") >= 0 {
		return errors.New("the bucket has no name")
	}
	_, err = os.ReadFile("missing")
	return nil
}
`},
	// No text gives these results.
	{name: "possibletextother", rule: report.RuleDeferredNilError, code: `
func demo() { Remove("/") }

func done(err error) { fmt.Println(err) }

func Remove(path string) (err error) {
	defer done(err)
	if bucket := first(path); bucket == "" {
		return errors.New("the bucket has no name")
	}
	_, err = os.ReadFile("missing")
	return nil
}

func first(path string) string {
	if strings.Contains(path, "/") {
		return path
	}
	return "x"
}
`},
	{name: "possibletextknown", rule: report.RuleDeferredNilError, code: `
func demo() { Remove("/") }

func done(err error) { fmt.Println(err) }

func Remove(path string) (err error) {
	defer done(err)
	if bucket := first(path); bucket == "" {
		return errors.New("the bucket has no name")
	}
	_, err = os.ReadFile("missing")
	return nil
}

func first(path string) string {
	i := strings.Index(path, "/")
	if i < 1 {
		return "none"
	}
	return path[:i]
}
`},
	{name: "possibletextsame", rule: report.RuleDeferredNilError, code: `
func demo() { Remove("/") }

func done(err error) { fmt.Println(err) }

func Remove(path string) (err error) {
	defer done(err)
	if strings.TrimPrefix(path, path) != "" {
		return errors.New("the bucket has no name")
	}
	_, err = os.ReadFile("missing")
	return nil
}
`},
	{name: "possibletextsmall", rule: report.RuleDeferredNilError, code: `
func demo() { Remove("/") }

func done(err error) { fmt.Println(err) }

func Remove(path string) (err error) {
	defer done(err)
	if strings.Index(path, "") < 0 || strings.Index(path, "/")+1 < 0 {
		return errors.New("the bucket has no name")
	}
	_, err = os.ReadFile("missing")
	return nil
}
`},
	// minio cmd/ftp-server-driver.go:203: an administrator removes the user during the session.
	{name: "possibleuserlist", rule: report.RuleDeferredNilError, shows: "panic", code: `
type users struct {
	mu    sync.Mutex
	names map[string]string
}

func (u *users) get(name string) (secret string, ok bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	secret, ok = u.names[name]
	return secret, ok
}

func (u *users) remove(name string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	delete(u.names, name)
}

var all = &users{names: map[string]string{"one": "secret"}}

var errNoSuchUser = errors.New("no such user")

var logged error

func trace(name string) func(err error) { return func(err error) { logged = err } }

type client struct{ secret string }

func clientOf(user string) (*client, error) {
	secret, ok := all.get(user)
	if !ok {
		return nil, errNoSuchUser
	}
	return &client{secret}, nil
}

// examine shows that the log did not get the error.
func examine(err error) {
	if err != nil && logged == nil {
		panic("the log has no error")
	}
}

func demo() {
	all.remove("one")
	examine(List("one"))
}

func List(user string) (err error) {
	stop := trace("list")
	defer stop(err)
	c, err := clientOf(user)
	if err != nil {
		return err
	}
	_ = c
	return nil
}
`},
	// minio cmd/ftp-server-driver.go:395: an administrator removes the user during the session.
	{name: "possibleuserremovedir", rule: report.RuleDeferredNilError, shows: "panic", code: `
type users struct {
	mu    sync.Mutex
	names map[string]string
}

func (u *users) get(name string) (secret string, ok bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	secret, ok = u.names[name]
	return secret, ok
}

func (u *users) remove(name string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	delete(u.names, name)
}

var all = &users{names: map[string]string{"one": "secret"}}

var errNoSuchUser = errors.New("no such user")

var logged error

func trace(name string) func(err error) { return func(err error) { logged = err } }

type client struct{ secret string }

func clientOf(user string) (*client, error) {
	secret, ok := all.get(user)
	if !ok {
		return nil, errNoSuchUser
	}
	return &client{secret}, nil
}

// examine shows that the log did not get the error.
func examine(err error) {
	if err != nil && logged == nil {
		panic("the log has no error")
	}
}

func demo() {
	all.remove("one")
	examine(RemoveDir("one", "dir"))
}

func use(c *client) error {
	if c.secret == "" {
		return errNoSuchUser
	}
	return nil
}

func RemoveDir(user, dir string) (err error) {
	stop := trace(dir)
	defer stop(err)
	if dir == "" {
		return errors.New("deleting all is not allowed")
	}
	c, err := clientOf(user)
	if err != nil {
		return err
	}
	return use(c)
}
`},
	// minio cmd/ftp-server-driver.go:445: an administrator removes the user during the session.
	{name: "possibleuserremovefile", rule: report.RuleDeferredNilError, shows: "panic", code: `
type users struct {
	mu    sync.Mutex
	names map[string]string
}

func (u *users) get(name string) (secret string, ok bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	secret, ok = u.names[name]
	return secret, ok
}

func (u *users) remove(name string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	delete(u.names, name)
}

var all = &users{names: map[string]string{"one": "secret"}}

var errNoSuchUser = errors.New("no such user")

var logged error

func trace(name string) func(err error) { return func(err error) { logged = err } }

type client struct{ secret string }

func clientOf(user string) (*client, error) {
	secret, ok := all.get(user)
	if !ok {
		return nil, errNoSuchUser
	}
	return &client{secret}, nil
}

// examine shows that the log did not get the error.
func examine(err error) {
	if err != nil && logged == nil {
		panic("the log has no error")
	}
}

func demo() {
	all.remove("one")
	examine(RemoveFile("one", "file"))
}

func use(c *client) error {
	if c.secret == "" {
		return errNoSuchUser
	}
	return nil
}

func RemoveFile(user, name string) (err error) {
	stop := trace(name)
	defer stop(err)
	if name == "" {
		return errors.New("a file must have a name")
	}
	c, err := clientOf(user)
	if err != nil {
		return err
	}
	return use(c)
}
`},
	// minio cmd/ftp-server-driver.go:471: an administrator removes the user during the session.
	{name: "possibleusermakedir", rule: report.RuleDeferredNilError, shows: "panic", code: `
type users struct {
	mu    sync.Mutex
	names map[string]string
}

func (u *users) get(name string) (secret string, ok bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	secret, ok = u.names[name]
	return secret, ok
}

func (u *users) remove(name string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	delete(u.names, name)
}

var all = &users{names: map[string]string{"one": "secret"}}

var errNoSuchUser = errors.New("no such user")

var logged error

func trace(name string) func(err error) { return func(err error) { logged = err } }

type client struct{ secret string }

func clientOf(user string) (*client, error) {
	secret, ok := all.get(user)
	if !ok {
		return nil, errNoSuchUser
	}
	return &client{secret}, nil
}

// examine shows that the log did not get the error.
func examine(err error) {
	if err != nil && logged == nil {
		panic("the log has no error")
	}
}

func demo() {
	all.remove("one")
	examine(MakeDir("one", "dir"))
}

func use(c *client) error {
	if c.secret == "" {
		return errNoSuchUser
	}
	return nil
}

func MakeDir(user, dir string) (err error) {
	stop := trace(dir)
	defer stop(err)
	c, err := clientOf(user)
	if err != nil {
		return err
	}
	if dir == "" || strings.Contains(dir, "//") {
		return errors.New("the name is wrong")
	}
	return use(c)
}
`},
	// minio cmd/ftp-server-driver.go:537: an administrator removes the user during the session.
	{name: "possibleuserput", rule: report.RuleDeferredNilError, shows: "panic", code: `
type users struct {
	mu    sync.Mutex
	names map[string]string
}

func (u *users) get(name string) (secret string, ok bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	secret, ok = u.names[name]
	return secret, ok
}

func (u *users) remove(name string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	delete(u.names, name)
}

var all = &users{names: map[string]string{"one": "secret"}}

var errNoSuchUser = errors.New("no such user")

var logged error

func trace(name string) func(err error) { return func(err error) { logged = err } }

type client struct{ secret string }

func clientOf(user string) (*client, error) {
	secret, ok := all.get(user)
	if !ok {
		return nil, errNoSuchUser
	}
	return &client{secret}, nil
}

// examine shows that the log did not get the error.
func examine(err error) {
	if err != nil && logged == nil {
		panic("the log has no error")
	}
}

func demo() {
	all.remove("one")
	examine(second(Put("one", "file", strings.NewReader("a"))))
}

func use(c *client) error {
	if c.secret == "" {
		return errNoSuchUser
	}
	return nil
}

func second(_ int64, err error) error { return err }

func Put(user, name string, data io.Reader) (n int64, err error) {
	stop := trace(name)
	defer stop(err)
	c, err := clientOf(user)
	if err != nil {
		return 0, err
	}
	n, err = io.Copy(io.Discard, data)
	if err != nil {
		return n, err
	}
	return n, use(c)
}
`},
	// minio internal/event/target/amqp.go:207: the server closes the connection before it opens the channel.
	{name: "possiblechannel", rule: report.RuleResourceLeak, shows: "file", code: `
type config struct {
	dial func(network, address string) (net.Conn, error)
}

type request interface{ body() []byte }

type openRequest struct{}

func (openRequest) body() []byte { return []byte("o") }

type declareRequest struct{ kind string }

func (d declareRequest) body() []byte { return []byte(d.kind) }

type conn struct{ c net.Conn }

func dial(address string) (*conn, error) { return dialConfig(address, config{}) }

func dialConfig(address string, cfg config) (*conn, error) {
	dialer := cfg.dial
	if dialer == nil {
		dialer = net.Dial
	}
	c, err := dialer("tcp", address)
	if err != nil {
		return nil, err
	}
	return &conn{c}, nil
}

func (c *conn) Close() error { return c.c.Close() }

func (c *conn) call(req request) error {
	if _, ok := req.(openRequest); !ok {
		c.c.SetDeadline(time.Now().Add(time.Second))
	}
	if _, err := c.c.Write(req.body()); err != nil {
		return err
	}
	answer := make([]byte, 1)
	_, err := io.ReadFull(c.c, answer)
	return err
}

type channel struct {
	c *conn
	f *os.File
}

func (c *conn) channel() (*channel, error) {
	if err := c.call(openRequest{}); err != nil {
		return nil, err
	}
	f, err := os.Open(".")
	if err != nil {
		return nil, err
	}
	return &channel{c, f}, nil
}

func (ch *channel) Close() error { return ch.f.Close() }

func (ch *channel) declare(kind string) error { return ch.c.call(declareRequest{kind}) }

// serve gives answers to a client, and closes the connection after them.
func serve(answers int, use func(address string)) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		for range answers {
			c.Read(make([]byte, 1))
			c.Write([]byte("k"))
		}
	}()
	use(listener.Addr().String())
}

func demo() { serve(0, func(address string) { Open(address) }) }

func Open(address string) (*channel, error) {
	c, err := dial(address)
	if err != nil {
		return nil, err
	}
	state, err := os.Open(".")
	if err != nil {
		return nil, err
	}
	ch, err := c.channel()
	if err != nil {
		return nil, err
	}
	return ch, state.Close()
}
`},
	// syncthing cmd/stdiscosrv/amqp.go:198: the same, and the error gets a text.
	{name: "possiblechannelurl", rule: report.RuleResourceLeak, shows: "file", code: `
type config struct {
	dial func(network, address string) (net.Conn, error)
}

type request interface{ body() []byte }

type openRequest struct{}

func (openRequest) body() []byte { return []byte("o") }

type declareRequest struct{ kind string }

func (d declareRequest) body() []byte { return []byte(d.kind) }

type conn struct{ c net.Conn }

func dial(address string) (*conn, error) { return dialConfig(address, config{}) }

func dialConfig(address string, cfg config) (*conn, error) {
	dialer := cfg.dial
	if dialer == nil {
		dialer = net.Dial
	}
	c, err := dialer("tcp", address)
	if err != nil {
		return nil, err
	}
	return &conn{c}, nil
}

func (c *conn) Close() error { return c.c.Close() }

func (c *conn) call(req request) error {
	if _, ok := req.(openRequest); !ok {
		c.c.SetDeadline(time.Now().Add(time.Second))
	}
	if _, err := c.c.Write(req.body()); err != nil {
		return err
	}
	answer := make([]byte, 1)
	_, err := io.ReadFull(c.c, answer)
	return err
}

type channel struct {
	c *conn
	f *os.File
}

func (c *conn) channel() (*channel, error) {
	if err := c.call(openRequest{}); err != nil {
		return nil, err
	}
	f, err := os.Open(".")
	if err != nil {
		return nil, err
	}
	return &channel{c, f}, nil
}

func (ch *channel) Close() error { return ch.f.Close() }

func (ch *channel) declare(kind string) error { return ch.c.call(declareRequest{kind}) }

// serve gives answers to a client, and closes the connection after them.
func serve(answers int, use func(address string)) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		for range answers {
			c.Read(make([]byte, 1))
			c.Write([]byte("k"))
		}
	}()
	use(listener.Addr().String())
}

func demo() { serve(0, func(address string) { Open(address) }) }

func Open(address string) (*conn, *channel, error) {
	c, err := dial(address)
	if err != nil {
		return nil, nil, fmt.Errorf("dial: %w", err)
	}
	state, err := os.Open(".")
	if err != nil {
		c.Close()
		return nil, nil, err
	}
	ch, err := c.channel()
	if err != nil {
		return nil, nil, fmt.Errorf("channel: %w", err)
	}
	state.Close()
	if err := ch.declare("fanout"); err != nil {
		ch.Close()
		c.Close()
		return nil, nil, fmt.Errorf("declare: %w", err)
	}
	return c, ch, nil
}
`},
	// vault builtin/logical/rabbitmq/path_role_create.go:133: the network fails when the code deletes the user.
	{name: "possibledelete", rule: report.RuleUseAfterError, shows: "panic", code: `
type api struct {
	address   string
	transport http.RoundTripper
}

func newAPI(address string) *api { return &api{address: address} }

func (a *api) setTransport(t http.RoundTripper) { a.transport = t }

type answer struct {
	status int
	body   io.ReadCloser
}

func (a *api) send(method, name string) (*answer, error) {
	req, err := http.NewRequest(method, a.address+"/"+name, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{}
	if a.transport != nil {
		client.Transport = a.transport
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	return &answer{resp.StatusCode, resp.Body}, nil
}

type Backend struct{ client *api }

func (b *Backend) connect(address string) *api {
	if b.client == nil {
		b.client = newAPI(address)
		b.client.setTransport(&http.Transport{DisableKeepAlives: true})
	}
	return b.client
}

func demo() {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTeapot)
		go server.Listener.Close()
	}))
	defer server.Close()
	new(Backend).Create(server.URL)
}

func (b *Backend) Create(address string) error {
	client := b.connect(address)
	resp, err := client.send("PUT", "user")
	if err != nil {
		return err
	}
	resp.body.Close()
	if resp.status == http.StatusOK {
		return nil
	}
	time.Sleep(100 * time.Millisecond)
	defer func() {
		resp, err := client.send("DELETE", "user")
		if err != nil {
			log.Print(err)
		}
		if resp.status != http.StatusOK {
			body, _ := io.ReadAll(resp.body)
			log.Printf("%s", body)
		}
		resp.body.Close()
	}()
	return errors.New("no permission")
}
`},

	// The code excludes the run.

	// The only call gives both parameters the same value. The search does not know this if a variable or a function has the condition.
	{name: "unlocksamevalue", rule: report.RuleMissingUnlock, code: `
type store struct {
	mu sync.Mutex
	n  int
}

func demo() { os.Setenv("SIZE", "seven77"); s := &store{}; Both(s); Both(s) }

func Both(s *store) { n := len(os.Getenv("SIZE")); s.set(n, n) }

func (s *store) set(low, high int) error {
	s.mu.Lock()
	if low == 7 && high == 8 {
		return errors.New("limits")
	}
	s.n = high
	s.mu.Unlock()
	return nil
}
`},
	{name: "unlocksamevaluepossible", rule: report.RuleMissingUnlock, shows: "deadlock", code: `
type store struct {
	mu sync.Mutex
	n  int
}

func demo() { os.Setenv("SIZE", "seven77"); s := &store{}; Both(s); Both(s) }

func Both(s *store) { n := len(os.Getenv("SIZE")); s.set(n, n) }

func (s *store) set(low, high int) error {
	s.mu.Lock()
	if low == 7 && high == 7 {
		return errors.New("limits")
	}
	s.n = high
	s.mu.Unlock()
	return nil
}
`},

	// kubernetes test/e2e/apps/deployment.go:1046: the program validates the text before it stores it.
	{name: "excludedselector", rule: report.RuleUseAfterError, shows: "", code: `
type selector struct{ limit time.Duration }

func selectorOf(text string) (*selector, error) {
	limit, err := time.ParseDuration(text)
	if err != nil {
		return nil, err
	}
	return &selector{limit}, nil
}

type store struct{ texts map[string]string }

func (s *store) put(name, text string) error {
	if _, err := selectorOf(text); err != nil {
		return err
	}
	s.texts[name] = text
	return nil
}

func demo() {
	s := &store{texts: map[string]string{}}
	s.put("a", "1s")
	s.put("b", "wrong")
	s.limits()
}

func (s *store) limits() (sum time.Duration) {
	for _, text := range s.texts {
		one, err := selectorOf(text)
		if err != nil {
			log.Print(err)
		}
		sum += one.limit
	}
	return sum
}
`},
	// kubernetes pkg/kubelet/kubelet.go:3300: one object makes both sets, thus they have the same size.
	{name: "excludedsize", rule: report.RuleUseAfterError, shows: "", code: `
type set struct{ words []bool }

type match struct{ ok bool }

type mapper struct{ names []string }

func (m *mapper) set(names ...string) set {
	s := set{make([]bool, len(m.names))}
	for i, name := range m.names {
		for _, want := range names {
			s.words[i] = s.words[i] || name == want
		}
	}
	return s
}

func compare(a, b set) (*match, error) {
	if len(a.words) != len(b.words) {
		return nil, fmt.Errorf("sizes %d and %d", len(a.words), len(b.words))
	}
	for i := range a.words {
		if a.words[i] && !b.words[i] {
			return &match{false}, nil
		}
	}
	return &match{true}, nil
}

func demo() { fits(&mapper{names: os.Args}, "a", "b") }

func fits(m *mapper, need, have string) bool {
	result, err := compare(m.set(need), m.set(have))
	if err != nil {
		log.Print(err)
	}
	return result.ok
}
`},
	// minio internal/rest/client.go:405: the text comes from a parsed URL.
	{name: "excludedurl", rule: report.RuleUseAfterError, shows: "", code: `
type api struct{ address *url.URL }

func demo() {
	for _, text := range []string{"http://127.0.0.1:1/", "%zz", "a b"} {
		if address, err := url.Parse(text); err == nil {
			(&api{address}).request("path")
		}
	}
}

func (a *api) request(method string) string {
	copied := *a.address
	copied.Path = "/" + method
	req, err := http.NewRequest("GET", copied.String(), nil)
	if err != nil {
		log.Print(err)
	}
	return req.URL.Path
}
`},
	// vault builtin/logical/pki/path_roles.go:1223: the import validates the data, and only valid data are in the store.
	{name: "excludedimport", rule: report.RuleUseAfterError, shows: "", code: `
type entry struct{ Limit string }

type issuer struct{ limit time.Duration }

func (e *entry) parse() (*issuer, error) {
	limit, err := time.ParseDuration(e.Limit)
	if err != nil {
		return nil, err
	}
	return &issuer{limit}, nil
}

type storage struct {
	mu   sync.Mutex
	data map[string][]byte
}

func (s *storage) importEntry(name, limit string) error {
	e := &entry{limit}
	if _, err := e.parse(); err != nil {
		return err
	}
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data[name] = data
	return nil
}

func (s *storage) load(name string) (*entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, ok := s.data[name]
	if !ok {
		return nil, os.ErrNotExist
	}
	e := new(entry)
	return e, json.Unmarshal(data, e)
}

func demo() {
	s := &storage{data: map[string][]byte{}}
	s.importEntry("good", "1s")
	s.importEntry("wrong", "text")
	s.limit("good")
	s.limit("wrong")
}

func (s *storage) limit(name string) time.Duration {
	e, err := s.load(name)
	if err != nil {
		return 0
	}
	i, err := e.parse()
	if err != nil {
		log.Print(err)
	}
	return i.limit
}
`},
	// consul agent/consul/state/usage.go:496: the names of the table and of the index are correct constants.
	{name: "excludedconstant", rule: report.RuleEarlyUse, shows: "", code: `
type row struct{ index int }

type tables map[string]map[string]*row

func (t tables) first(table, index string) (*row, error) {
	indexes, ok := t[table]
	if !ok {
		return nil, fmt.Errorf("no table %s", table)
	}
	found, ok := indexes[index]
	if !ok {
		return nil, fmt.Errorf("no index %s", index)
	}
	return found, nil
}

func newTables() tables { return tables{"usage": {"id": {index: 1}}} }

func demo() { usage(newTables()) }

func usage(t tables) (int, error) {
	found, err := t.first("usage", "id")
	last := found.index
	if err != nil {
		return 0, err
	}
	return last, nil
}
`},
	// VictoriaMetrics app/vmctl/vm/vm.go:349: the constant level is correct.
	{name: "excludedlevel", rule: report.RuleResourceLeak, shows: "", code: `
type zipper struct {
	w     io.Writer
	level int
}

func newZipper(w io.Writer, level int) (*zipper, error) {
	if level < -2 || level > 9 {
		return nil, fmt.Errorf("invalid level %d", level)
	}
	return &zipper{w, level}, nil
}

func demo() { pack(io.Discard) }

func pack(w io.Writer) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	z, err := newZipper(w, 1)
	if err != nil {
		return err
	}
	_ = z
	return f.Close()
}
`},
	// tailscale client/tailscale/dns.go:74: the user of the package sets a wrong address.
	{name: "possibleaddress", rule: report.RuleEarlyUse, shows: "panic", code: `
type Client struct{ BaseURL string }

func (c *Client) request(path string) (*http.Request, error) {
	return http.NewRequest("GET", c.BaseURL+path, nil)
}

func demo() { (&Client{BaseURL: "http://a b/"}).Names() }

func (c *Client) Names() (string, error) {
	req, err := c.request("names")
	req.Header.Set("Accept", "text/plain")
	if err != nil {
		return "", err
	}
	return req.URL.String(), nil
}
`},
	// A helper sets the good function only for one value of the parameter.
	{name: "possiblehelpersets", rule: report.RuleResourceLeak, shows: "file", code: `
type failing struct{}

func (failing) work() error { return errors.New("fail") }

type good struct{}

func (good) work() error { return nil }

type holder struct{ fn func() error }

func change(h *holder, b bool) {
	if b {
		h.fn = good{}.work
	}
}

func demo() { Read(".", true) }

func Read(name string, b bool) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	h := holder{fn: failing{}.work}
	change(&h, b)
	if err := h.fn(); err != nil {
		f.Close()
		return err
	}
	return nil
}
`},
	// A literal that sets the good function runs only for one value of the parameter.
	{name: "possibleliteral", rule: report.RuleResourceLeak, shows: "file", code: `
type failing struct{}

func (failing) work() error { return errors.New("fail") }

type good struct{}

func (good) work() error { return nil }

type holder struct{ fn func() error }

func demo() { Read(".", true) }

func Read(name string, b bool) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	h := holder{fn: failing{}.work}
	set := func() { h.fn = good{}.work }
	if b {
		set()
	}
	if err := h.fn(); err != nil {
		f.Close()
		return err
	}
	return nil
}
`},
	// A helper replaces the good function only for one value of the parameter.
	{name: "possiblehelperspoils", rule: report.RuleResourceLeak, shows: "file", code: `
type failing struct{}

func (failing) work() error { return errors.New("fail") }

type good struct{}

func (good) work() error { return nil }

type holder struct{ fn func() error }

func spoil(h *holder, b bool) {
	if b {
		h.fn = failing{}.work
	}
}

func demo() { Read(".", false) }

func Read(name string, b bool) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	h := holder{fn: good{}.work}
	spoil(&h, b)
	if err := h.fn(); err != nil {
		f.Close()
		return err
	}
	return nil
}
`},
	// The call only occurs if the helper replaced the good function.
	{name: "excludedhelper", rule: report.RuleResourceLeak, shows: "", code: `
type failing struct{}

func (failing) work() error { return errors.New("fail") }

type good struct{}

func (good) work() error { return nil }

type holder struct{ fn func() error }

func spoil(h *holder, b bool) {
	if b {
		h.fn = failing{}.work
	}
}

func demo() { Read(".", true) }

func Read(name string, b bool) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	h := holder{fn: good{}.work}
	spoil(&h, b)
	if !b {
		return f.Close()
	}
	if err := h.fn(); err != nil {
		f.Close()
		return err
	}
	return nil
}
`},
	{name: "copystore", rule: report.RuleSelfDeadlock, code: `
type store struct {
	mu   sync.Mutex
	full bool
	n    int
}

func demo() {
	s := &store{}
	s.fill()
	s.show()
}

// fill changes only its own copy of the store.
func (s store) fill() { s.full = true }

func (s *store) show() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.full {
		s.clear()
	}
}

func (s *store) clear() { s.mu.Lock(); s.n = 0; s.mu.Unlock() }
`},
	{name: "copystorelocal", code: `
type store struct {
	mu   sync.Mutex
	full bool
	n    int
}

func demo() {
	s := &store{}
	fill()
	s.show()
}

func fill() {
	var local store
	local.full = true
}

func (s *store) show() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.full {
		s.clear()
	}
}

func (s *store) clear() { s.mu.Lock(); s.n = 0; s.mu.Unlock() }
`},
	{name: "copystoreback", rule: report.RuleSelfDeadlock, shows: "deadlock", code: `
type store struct {
	mu   sync.Mutex
	full bool
	n    int
}

func demo() {
	s := &store{}
	*s = s.filled()
	s.show()
}

func (s store) filled() store {
	s.full = true
	return s
}

func (s *store) show() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.full {
		s.clear()
	}
}

func (s *store) clear() { s.mu.Lock(); s.n = 0; s.mu.Unlock() }
`},
}
