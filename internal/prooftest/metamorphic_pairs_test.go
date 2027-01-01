package prooftest

import "github.com/ryanfowler/gotcha/internal/report"

// plainPairs are the pairs for the rules that have no repair in variant_test.go.
var plainPairs = []defectPair{
	{
		name: "fieldafterunlock", rule: report.RuleUnlockedFieldAccess, bad: "s.mu.Unlock(); println(s.n)", good: "println(s.n); s.mu.Unlock()",
		// The other methods show that the mutex protects the field.
		code: `
type Store struct {
	mu sync.Mutex
	n  int
}

func demo() {}

func (s *Store) Count() { s.mu.Lock(); defer s.mu.Unlock(); s.n++ }

func (s *Store) Get() int { s.mu.Lock(); defer s.mu.Unlock(); return s.n }

func (s *Store) Set(n int) { s.mu.Lock(); defer s.mu.Unlock(); s.n = n }

func (s *Store) Add(n int) { s.mu.Lock(); defer s.mu.Unlock(); s.n += n }

func (s *Store) Reset() {
	s.mu.Lock()
	s.n = 0
	FIX
}
`,
	},
	{
		name: "writereadlocked", rule: report.RuleWriteUnderRLock, bad: "s.mu.RLock(); defer s.mu.RUnlock()", good: "s.mu.Lock(); defer s.mu.Unlock()",
		code: `
type store struct {
	mu sync.RWMutex
	n  int
}

func demo() {}

func Add(s *store) { s.add() }

func (s *store) Set(n int) { s.mu.Lock(); defer s.mu.Unlock(); s.n = n }

func (s *store) add() {
	FIX
	s.n++
}
`,
	},
	{
		name: "waitlocked", rule: report.RuleWaitWithLock, bad: "wg.Wait(); s.mu.Unlock()", good: "s.mu.Unlock(); wg.Wait()",
		code: lockedStore + `
func demo() { (&store{}).run() }

func (s *store) run() {
	var wg sync.WaitGroup
	s.mu.Lock()
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.mu.Lock()
		s.n++
		s.mu.Unlock()
	}()
	FIX
}
`,
	},
	{
		name: "mapafterunlock", rule: report.RuleMapAfterUnlock, bad: "s.mu.Unlock()", good: "defer s.mu.Unlock()",
		code: `
type store struct {
	mu  sync.Mutex
	all map[string]int
}

func demo() { s := &store{all: map[string]int{}}; go s.add("a"); s.sum() }

func (s *store) add(name string) { s.mu.Lock(); defer s.mu.Unlock(); s.all[name]++ }

func (s *store) sum() (total int) {
	s.mu.Lock()
	all := s.all
	FIX
	for _, n := range all {
		total += n
	}
	return total
}
`,
	},
	{
		name: "fataltest", rule: report.RuleTestFatal, bad: "t.Fatal(err)", good: "t.Error(err)",
		code: `
func demo() {}

func TestRemove(t *testing.T) {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := os.Remove("missing"); err != nil {
			FIX
		}
	}()
	wg.Wait()
}
`,
	},
	{
		name: "addaftergo", rule: report.RuleWGAddAfterGo, bad: "go func() { defer wg.Done(); work() }(); wg.Add(1)", good: "wg.Add(1); go func() { defer wg.Done(); work() }()",
		code: `
func demo() { run(func() {}) }

func run(work func()) {
	var wg sync.WaitGroup
	FIX
	wg.Wait()
}
`,
	},
	{
		name: "rowserror", rule: report.RuleIterationError, bad: "return names, nil", good: "return names, rows.Err()",
		code: `
func demo() {}

func Names(db *sql.DB) ([]string, error) {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	FIX
}
`,
	},
	{
		name: "commiterror", rule: report.RuleCommitError, bad: "tx.Commit(); return nil", good: "return tx.Commit()",
		code: `
func demo() {}

func Save(db *sql.DB, name string) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("INSERT INTO users (name) VALUES (?)", name); err != nil {
		return err
	}
	FIX
}
`,
	},
	{
		name: "outsidetx", rule: report.RuleOutsideTransaction, bad: "db.Exec", good: "tx.Exec",
		code: `
func demo() {}

func Save(db *sql.DB, name string) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("INSERT INTO users (name) VALUES (?)", name); err != nil {
		return err
	}
	if _, err := FIX("INSERT INTO names (name) VALUES (?)", name); err != nil {
		return err
	}
	return tx.Commit()
}
`,
	},
	{
		name: "staleerror", rule: report.RuleStaleError, bad: "json.Unmarshal(data, &names)", good: "err = json.Unmarshal(data, &names)",
		code: `
func demo() { load("missing") }

func load(name string) ([]string, error) {
	data, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	var names []string
	FIX
	if err != nil {
		return nil, err
	}
	return names, nil
}
`,
	},
	{
		name: "nilerrorstatus", rule: report.RuleNilError, bad: "return nil, err", good: `return nil, errors.New("wrong status")`,
		code: `
func demo() { get("http://localhost") }

func get(address string) ([]byte, error) {
	resp, err := http.Get(address)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		FIX
	}
	return io.ReadAll(resp.Body)
}
`,
	},
	{
		name: "unflushed", rule: report.RuleUnflushedWriter, bad: "defer zw.Close(); return buf.Bytes(), nil", good: "if err := zw.Close(); err != nil { return nil, err }; return buf.Bytes(), nil",
		code: `
func demo() { compress(nil) }

func compress(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		return nil, err
	}
	FIX
}
`,
	},
	{
		name: "truncate", rule: report.RuleMissingTruncate, bad: "os.O_CREATE|os.O_WRONLY", good: "os.O_CREATE|os.O_WRONLY|os.O_TRUNC",
		code: `
func demo() { save("new", nil) }

func save(name string, data []byte) error {
	f, err := os.OpenFile(name, FIX, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
`,
	},
	{
		name: "shortread", rule: report.RuleShortRead, bad: "conn.Read(header)", good: "io.ReadFull(conn, header)",
		code: `
func demo() {}

func Header(conn net.Conn) (byte, error) {
	header := make([]byte, 8)
	if _, err := FIX; err != nil {
		return 0, err
	}
	return header[7], nil
}
`,
	},
	{
		name: "drained", rule: report.RuleDrainedReader, bad: "json.NewDecoder(r.Body).Decode(&v)", good: "json.Unmarshal(data, &v)",
		code: `
func demo() { http.HandleFunc("/", handle) }

func handle(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	fmt.Println(len(data))
	var v struct{ Name string }
	if err := FIX; err != nil {
		return
	}
	fmt.Fprintln(w, v.Name)
}
`,
	},
	{
		name: "zeros", rule: report.RuleAppendAfterZeros, bad: "make([]string, len(files))", good: "make([]string, 0, len(files))",
		code: `
func demo() { list(nil) }

func list(files []os.FileInfo) []string {
	names := FIX
	for _, f := range files {
		names = append(names, f.Name())
	}
	return names
}
`,
	},
	{
		name: "copyempty", rule: report.RuleCopyToEmpty, bad: "make([]int, 0, len(in))", good: "make([]int, len(in))",
		code: `
func demo() { clone([]int{1}) }

func clone(in []int) []int {
	out := FIX
	copy(out, in)
	return out
}
`,
	},
	{
		name: "randomlast", rule: report.RuleRandomMissesLast, bad: "rand.Intn(len(names)-1)", good: "rand.Intn(len(names))",
		code: `
func demo() { pick([]string{"a", "b"}) }

func pick(names []string) string { return names[FIX] }
`,
	},
	{
		name: "decimalmode", rule: report.RuleDecimalFileMode, bad: "644", good: "0o644",
		code: `
func demo() { save("new", nil) }

func save(name string, data []byte) error { return os.WriteFile(name, data, FIX) }
`,
	},
	{
		name: "unitless", rule: report.RuleUnitlessDuration, bad: "5", good: "5*time.Second",
		code: `
func demo() { ask(context.Background(), "http://localhost") }

func ask(ctx context.Context, address string) error {
	ctx, cancel := context.WithTimeout(ctx, FIX)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", address, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}
`,
	},
	{
		name: "nilargument", rule: report.RuleDeferredNilError, bad: "defer finish(err)", good: "defer func() { finish(err) }()",
		code: `
func demo() { remove("missing") }

func finish(err error) {
	if err != nil {
		fmt.Println(err)
	}
}

func remove(name string) (err error) {
	FIX
	err = os.Remove(name)
	return err
}
`,
	},
	{
		name: "lostcontext", rule: report.RuleLostResult, bad: "req.WithContext(ctx)", good: "req = req.WithContext(ctx)",
		code: `
func demo() {}

func Ask(ctx context.Context, c *http.Client, req *http.Request) (*http.Response, error) {
	FIX
	return c.Do(req)
}
`,
	},
	{
		name: "samebuffer", rule: report.RuleOverwrittenElement, bad: "sc.Bytes()", good: "bytes.Clone(sc.Bytes())",
		code: `
func demo() { lines(strings.NewReader("")) }

func lines(r io.Reader) ([][]byte, error) {
	var all [][]byte
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		all = append(all, FIX)
	}
	return all, sc.Err()
}
`,
	},
	{
		name: "recovered", rule: report.RuleDeferredError, bad: "error { var err error; _ = err", good: "(err error) {",
		code: `
func demo() { run(func() {}) }

func run(work func()) FIX
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	work()
	return nil
}
`,
	},
	{
		name: "headerlate", rule: report.RuleHeaderAfterReply,
		bad:  `w.WriteHeader(http.StatusCreated); w.Header().Set("X-Name", "a")`,
		good: `w.Header().Set("X-Name", "a"); w.WriteHeader(http.StatusCreated)`,
		code: `
func demo() { http.HandleFunc("/", handle) }

func handle(w http.ResponseWriter, r *http.Request) {
	FIX
}
`,
	},
	{
		name: "replytwice", rule: report.RuleReplyAfterError, good: "return",
		code: `
func demo() { http.HandleFunc("/", handle) }

func handle(w http.ResponseWriter, r *http.Request) {
	data, err := os.ReadFile("data.txt")
	if err != nil {
		http.Error(w, "no data", http.StatusInternalServerError)
		FIX
	}
	w.Write(data)
}
`,
	},
	{
		name: "fatalhandler", rule: report.RuleFatalInHandler, bad: "log.Fatal(err)", good: `http.Error(w, "no data", 500); return`,
		code: `
func demo() { http.HandleFunc("/", handle) }

func handle(w http.ResponseWriter, r *http.Request) {
	data, err := os.ReadFile("data.txt")
	if err != nil {
		FIX
	}
	w.Write(data)
}
`,
	},
	{
		name: "emptybody", rule: report.RuleNoContentBody, bad: "http.StatusNoContent", good: "http.StatusOK",
		code: `
func demo() { http.HandleFunc("/", handle) }

func handle(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(FIX)
	w.Write([]byte("deleted"))
}
`,
	},
	{
		name: "requestuse", rule: report.RuleRequestUse, bad: "r.Context()", good: "context.WithoutCancel(r.Context())",
		code: `
func demo() {}

func Handler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := FIX
		go func() {
			if _, err := db.ExecContext(ctx, "DELETE FROM old"); err != nil {
				log.Print(err)
			}
		}()
		w.WriteHeader(http.StatusAccepted)
	}
}
`,
	},
	{
		name: "walkerror", rule: report.RuleUncheckedWalkError, good: "if err != nil { return err }",
		code: `
func demo() { size(".") }

func size(dir string) (total int64, err error) {
	err = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		FIX
		total += info.Size()
		return nil
	})
	return total, err
}
`,
	},
	{
		name: "nopanichandler", rule: report.RuleUselessRecover, bad: "defer func() { handlePanic() }()", good: "defer handlePanic()",
		code: `
func demo() { run(func() {}) }

func handlePanic() {
	if r := recover(); r != nil {
		fmt.Println(r)
	}
}

func run(work func()) {
	FIX
	work()
}
`,
	},
	{
		name: "closedfile", rule: report.RuleClosedResult, bad: "defer f.Close()", good: "",
		code: `
func demo() {}

func Open(name string) (*os.File, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	FIX
	return f, nil
}
`,
	},
	{
		name: "earlywait", rule: report.RuleWaitBeforeRead, bad: "err = cmd.Wait(); <-done", good: "<-done; err = cmd.Wait()",
		code: `
func demo() { run("true") }

func run(name string) error {
	cmd := exec.Command(name)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		io.Copy(os.Stdout, out)
	}()
	FIX
	return err
}
`,
	},
	{
		name: "argument", rule: report.RuleIndexPastCheck, bad: "2", good: "3",
		code: `
func demo() { run(os.Args) }

func run(args []string) {
	if len(args) < FIX {
		return
	}
	fmt.Println(args[2])
}
`,
	},
	{
		name: "canceledbody", rule: report.RuleAfterCancel, bad: "return resp, nil", good: `defer resp.Body.Close(); _, err = io.ReadAll(resp.Body); return nil, err`,
		code: `
func demo() {}

func Get(ctx context.Context, address string) (*http.Response, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", address, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	FIX
}
`,
	},
	{
		name: "replacedbody", rule: report.RuleAfterCancel, bad: "resp.Body = io.NopCloser(resp.Body)", good: "resp.Body = io.NopCloser(bytes.NewReader(nil))",
		code: `
func demo() {}

func Get(ctx context.Context, address string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", address, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	FIX
	cancel()
	return io.ReadAll(resp.Body)
}
`,
	},
	{
		name: "deferloop", rule: report.RuleDeferInLoop, bad: "defer f.Close()", good: "f.Close()",
		code: `
func demo() { openAll(nil) }

func openAll(names <-chan string) {
	for name := range names {
		f, err := os.Open(name)
		if err != nil {
			continue
		}
		FIX
	}
}
`,
	},
	{
		name: "onceerror", rule: report.RuleOnceError, bad: "var err error", good: "",
		code: `
func demo() { load() }

var (
	once sync.Once
	data []byte
	err  error
)

func load() ([]byte, error) {
	FIX
	once.Do(func() { data, err = os.ReadFile("data.txt") })
	return data, err
}
`,
	},
	{
		name: "pathtext", rule: report.RuleRequestInPath, bad: `r.FormValue("name")`, good: `filepath.Base(r.FormValue("name"))`,
		code: `
func demo() { http.HandleFunc("/", handle) }

func handle(w http.ResponseWriter, r *http.Request) {
	data, err := os.ReadFile(filepath.Join("files", FIX))
	if err != nil {
		http.Error(w, "no file", http.StatusNotFound)
		return
	}
	w.Write(data)
}
`,
	},
	{
		name: "commandtext", rule: report.RuleRequestInCommand, bad: `"sh", "-c", "ping -c 1 "+r.FormValue("host")`, good: `"ping", "-c", "1", "--", r.FormValue("host")`,
		code: `
func demo() { http.HandleFunc("/", handle) }

func handle(w http.ResponseWriter, r *http.Request) {
	out, err := exec.Command(FIX).Output()
	if err != nil {
		http.Error(w, "no answer", http.StatusBadGateway)
		return
	}
	w.Write(out)
}
`,
	},
	{
		name: "sqltext", rule: report.RuleRequestInSQL, bad: `"DELETE FROM users WHERE name = '"+r.FormValue("name")+"'"`, good: `"DELETE FROM users WHERE name = ?", r.FormValue("name")`,
		code: `
func demo() {}

func Handler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, err := db.Exec(FIX); err != nil {
			http.Error(w, "no change", http.StatusInternalServerError)
		}
	}
}
`,
	},
	{
		name: "maccompare", rule: report.RuleTimingCompare, bad: "want != got", good: "!hmac.Equal([]byte(want), []byte(got))",
		code: `
func demo() { http.HandleFunc("/", handle) }

var key = []byte(os.Getenv("KEY"))

func handle(w http.ResponseWriter, r *http.Request) {
	if len(key) == 0 {
		http.Error(w, "no key", http.StatusInternalServerError)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "no body", http.StatusBadRequest)
		return
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(body)
	want, got := hex.EncodeToString(mac.Sum(nil)), r.Header.Get("X-Signature")
	if FIX {
		http.Error(w, "wrong signature", http.StatusForbidden)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}
`,
	},
	{
		name: "unzip", rule: report.RuleUnlimitedDecompression, bad: "zr", good: "io.LimitReader(zr, 1<<20)",
		code: `
func demo() { http.HandleFunc("/", handle) }

func handle(w http.ResponseWriter, r *http.Request) {
	zr, err := gzip.NewReader(r.Body)
	if err != nil {
		http.Error(w, "no gzip", http.StatusBadRequest)
		return
	}
	data, err := io.ReadAll(FIX)
	if err != nil {
		http.Error(w, "no data", http.StatusBadRequest)
		return
	}
	fmt.Fprintln(w, len(data))
}
`,
	},
}

// lostFindings has the defects that gotcha does not see now. These are the usual causes:
//   - helper and package: many rules know only the functions of the standard library, and not a function that calls one of them.
//   - value: many rules do not follow a method value, such as the one in lock := s.mu.Lock.
//   - captured: a closure can change the variable, or keep it.
var lostFindings = []lostFinding{
	{"fieldafterunlock", "helper package value"},
	{"writereadlocked", "value"},
	{"waitlocked", "helper package value"},
	{"mapafterunlock", "value"},
	{"addaftergo", "helper package value"},
	{"rowserror", "helper package"},
	{"commiterror", "helper package value"},
	{"outsidetx", "helper package value"},
	{"staleerror", "captured"},
	{"nilerrorstatus", "captured"},
	{"unflushed", "helper package"},
	{"truncate", "helper package value"},
	{"shortread", "helper package"},
	{"drained", "helper package"},
	{"zeros", "captured"},
	{"randomlast", "helper package"},
	{"unitless", "helper package"},
	{"lostcontext", "helper package value"},
	{"samebuffer", "helper package"},
	{"headerlate", "helper package value"},
	{"replytwice", "package value"},
	{"fatalhandler", "package"},
	{"emptybody", "inner helper package value"},
	{"requestuse", "helper package value"},
	{"walkerror", "helper package value"},
	{"closedfile", "helper package value"},
	{"earlywait", "helper package value"},
	{"canceledbody", "captured helper package value"},
	{"replacedbody", "captured helper package value"},
	{"onceerror", "helper package value"},
	{"pathtext", "helper package"},
	{"commandtext", "helper package"},
	{"maccompare", "helper package"},
	{"unzip", "helper package"},
	{"file", "captured package"},
	{"body", "captured"},
	{"unlock", "helper package value"},
	{"unlockowner", "helper package value"},
	{"unlocklater", "helper package value"},
	{"lockagain", "package value"},
	{"lockagainowner", "package value"},
	{"lockagainpointer", "package value"},
	{"lockagainpointerowner", "package value"},
	{"unlockpointer", "helper package value"},
	{"locknew", "package value"},
	{"lockagainembedded", "helper value"},
	{"lockloop", "helper package value"},
	{"unlockagain", "helper package value"},
	{"otherunlock", "helper package value"},
	{"timeout", "captured"},
	{"failedload", "captured"},
	{"closelater", "captured"},
	{"useafterput", "helper package value"},
	{"addingoroutine", "helper package value"},
	{"nilerror", "captured"},
	{"aftererror", "helper package value"},
	{"aftererrorbranch", "helper package value"},
	{"aftererrorvalue", "helper package value"},
	{"beforecheck", "helper package value"},
	{"requestcaller", "value"},
	{"requestorder", "package value"},
}

// falseFindings has the findings in correct code that gotcha gives now.
var falseFindings = []falseFinding{
	// The races module does not see a lock that a function of a different package takes, if the name of this function does not look like
	// the name of a lock. The findings are proven.
	// See nameLooksLikeLock in internal/races/held.go.
	{"mapafterunlock", "package", report.RuleGoroutineRace, report.ConfidenceProven},
	{"writelocked", "package", report.RuleGoroutineRace, report.ConfidenceProven},
	// The next two programs have a false race on the field n and one on the field held.
	{"requestlock", "package", report.RuleGoroutineRace, report.ConfidenceProven},
	{"requestlock", "package", report.RuleGoroutineRace, report.ConfidenceProven},
	{"requestread", "package", report.RuleGoroutineRace, report.ConfidenceProven},
	{"requestread", "package", report.RuleGoroutineRace, report.ConfidenceProven},
	// These repairs are too indirect for the analysis, and the findings are only likely.
	{"locknew", "unchanged negated captured inner extracted copied helper expression", report.RuleSelfDeadlock, report.ConfidenceLikely},
	{"lockagainembedded", "unchanged negated inner extracted copied package expression", report.RuleSelfDeadlock, report.ConfidenceLikely},
	{"requestorder", "captured inner", report.RuleLockOrder, report.ConfidenceLikely},
}
