# gotcha

gotcha is a static analyzer for Go. It finds five types of defects:

- **Locks**: struct fields that are used without the mutex that guards them.
- **Races**: data races between goroutines, and unsafe channel closes.
- **Unsafe**: `unsafe` and cgo code that breaks the rules of the garbage
  collector, of memory layout, or of cgo.
- **Leaks**: goroutine leaks on unbuffered channels, unclosed HTTP response
  bodies, and `defer` statements in unbounded loops. This group also has the
  other defects of the logic, such as an ignored error.
- **Security**: a text of a request that becomes a part of an SQL statement, of
  a path, or of a shell command, a secret key in the source code, and an
  archive that can write outside of its folder.

gotcha needs no annotations in your code. If it is not certain, it usually stays
silent. Thus, a clean result does not prove that the code has no defects.
Continue to use the race detector (`go test -race`).

Each finding tells how sure gotcha is, and what the defect can do to your
program. See [Impact of a finding](#impact-of-a-finding).

## Install

gotcha requires Go 1.26 or later.

```sh
go install github.com/ryanfowler/gotcha/cmd/gotcha@latest
```

## Use

Analyze all the packages of a module:

```sh
gotcha ./...
```

For example, this function reads `total` while a goroutine writes it:

```go
package demo

// Sum returns the sum of the values.
func Sum(values []int) int {
	total := 0
	go func() {
		for _, v := range values {
			total += v
		}
	}()
	return total
}
```

gotcha reports the race and the steps that cause it. This is the `text` format,
which gotcha uses when the output does not go to a terminal; see
[Output formats](#output-formats):

```text
sum.go:11:9: error: total is read here and written at sum.go:8 in the goroutine that starts at sum.go:6; no lock or synchronization orders the two accesses [goroutine-race]
	sum.go:6:2: goroutine starts
	sum.go:8:4: total written in the goroutine
	sum.go:11:9: total read after the goroutine starts
```

Package patterns are the same as those of the `go` command. The default is `.`.
Run `gotcha -h` to see all the flags.

The flags use the POSIX and GNU syntax:

- Write `--format=json` or `--format json`. The short flags are `-f` (`--format`),
  `-j` (`--jobs`), `-o` (`--out`), and `-h` (`--help`).
- A boolean flag takes a value only after `=`, as in `--cache=false`.
- Flags and packages can be in any order. All arguments after `--` are packages.

### Concurrent appends

Two goroutines can race even if each has its own copy of a slice header.
When `append` fits in the spare capacity, it writes to the existing array.
Gotcha checks for overlap with another append or a constant-index access,
including through helper functions. This check needs a known backing array,
slice bounds, and number of appended elements. It skips destination writes
when growth requires a new array or when it cannot establish overlap.

### Investigate a missing race

Run `gotcha --explain-race sum.go:11 .` to see the goroutine race decisions
recorded for a source line. Use a path relative to the working directory
or an absolute path. The trace goes to standard error and bypasses the
disk cache. Findings and exit status follow the usual rules.

The trace can show a possible common lock, assumed ordering, a conditional
access dropped from a caller, or an unresolved call. It covers the
goroutine race analysis before report filters and field guard inference
when the locks module runs. It requires the `goroutine-race` rule. A line with no recorded
decision can still race.

### See why gotcha reports nothing at a line

`gotcha --explain=file:line` shows the same goroutine race decisions, and also the
decisions of the `locks` module and of the rule `resource-leak`:

```sh
gotcha --explain=store.go:42 ./...
```

The trace goes to standard error, and the run does not use the disk cache. You cannot
combine `--explain` with `--explain-race` or with `--serve`.

### Exit status

| Status | Meaning |
| --- | --- |
| 0 | There are no new findings. |
| 1 | There are findings. |
| 2 | The configuration is wrong, or some packages do not load. |
| 130 | An interrupt (Ctrl+C) stopped the analysis. There is no report. |

After an interrupt, gotcha completes the packages in progress and then stops. A
second interrupt stops it immediately.

If some packages do not compile, gotcha reports the findings of the other
packages and then exits with status 2. A package that imports a package with
errors is also not analyzed. The flags `--fix` and `--write-baseline` need all the
packages.

The missing packages can contain callers that show a defect. Thus, the
[whole-program analysis](#whole-program-analysis) then does not use the absence of
such callers to remove a finding: it does not assume that a parameter always gets a new
object, or that a field always has a value.

## Rules

<!-- The table of the rules. internal/report/rules.go has the texts. -->
| Rule | Module | Finds |
| --- | --- | --- |
| `unlocked-field-access` | `locks` | A field used without its mutex in a function that locks it (before acquiring or after releasing) |
| `unlocked-access-outlier` (if supported) | `locks` | A field that is accessed without the mutex that most accesses hold, or after the function released the mutex that all writes hold |
| `protected-data` (if supported) | `locks` | Data that is used after the release of its lock, with a different lock held, or with no lock; a shared object that is changed in place while other code reads it |
| `map-use-after-unlock` | `locks` | A map that is read under a lock, and then used after the release of the lock while other code changes it |
| `write-under-rlock` | `locks` | A field that is written while only a read lock is held |
| `self-deadlock` | `locks` | A mutex acquired while already held by the same goroutine, also in the next iteration of a loop, or a recursive `sync.Once.Do` call |
| `lock-order-inversion` (opt-in) | `locks` | Two mutexes acquired in opposite orders |
| `wait-with-lock` | `locks` | A wait for a goroutine while holding a mutex that the goroutine needs |
| `lost-map-entry` (opt-in) | `locks` | A new map entry that can replace the entry of another goroutine, because the function released the lock after it found no entry. The changes to the first entry are then lost |
| `unlocked-conn-write` (opt-in) | `locks` | A write to a WebSocket connection, a gRPC stream, or an `http.ResponseWriter` without the mutex that other writes hold |
| `mismatched-unlock` | `locks` | A mutex released with `Unlock` while held with `RLock`, or `RUnlock` while held with `Lock` |
| `double-unlock` | `locks` | A mutex released after it was already unlocked |
| `missing-unlock` | `locks` | A mutex acquired in a function and not released on a return path |
| `cond-wait-unlocked` | `locks` | `sync.Cond.Wait` called without holding its associated mutex |
| `goroutine-race` | `races` | A variable that goroutines share without synchronization. Also two goroutines that write at the same time to a websocket connection (`gorilla/websocket` and `fasthttp/websocket`), to a gRPC stream, or to an `http.ResponseWriter`, which permit only one writer. For the first two, the same is true for readers |
| `request-race` | `races` | Data of a server that requests, or a goroutine in the background, change without a lock while other requests use it. A goroutine that a server starts for each connection or message is also a request, also if a library starts it |
| `lazy-init-race` (opt-in) | `races` | Data of a server that the first request sets without a lock. The code is correct if other code always sets the data before the first request |
| `close-send-race` | `races` | A channel that is closed while another goroutine can send on it or close it |
| `double-close` | `races` | A channel that is closed more than once on the same execution path |
| `send-after-close` | `races` | A send on a channel after it was already closed on the same execution path |
| `pool-use-after-put` | `races` | An object used or returned after being put back into a `sync.Pool` |
| `pool-put-after-failed-request` (opt-in) | `races` | A buffer that goes back to a pool after an HTTP request that uses it as the body failed |
| `write-through-shallow-copy` (opt-in) | `races` | A write through a copy of a struct that changes an object of the original |
| `append-to-package-slice` (opt-in) | `races` | An append that can write to the array of a package variable |
| `mixed-atomic-access` (if supported) | `races` | A field that is accessed both with and without `sync/atomic` |
| `test-use-after-end` | `races` | A goroutine that can use a test after the test ends |
| `test-fatal-in-goroutine` | `races` | A goroutine that calls `Fatal`, `FailNow`, or `Skip` on a test |
| `wg-add-in-goroutine` | `races` | A `sync.WaitGroup.Add` called inside a goroutine that `Wait` can outrun |
| `wg-add-after-go` | `races` | A `sync.WaitGroup.Add` called after a `go` statement whose goroutine calls `Done` |
| `uintptr-safepoint` | `unsafe` | A `uintptr` from a Go pointer that is live across a garbage collector safepoint |
| `unsafe-align` | `unsafe` | A pointer cast that accesses memory after an object, or misaligns a pointer |
| `atomic-align-32` | `unsafe` | A 64-bit atomic operation on a field that is misaligned on 32-bit platforms |
| `readonly-mutation` | `unsafe` | A write to a byte slice that aliases a string |
| `legacy-header` | `unsafe` | A slice or string that is made from a `reflect.SliceHeader` or `reflect.StringHeader` variable |
| `cgo-nested-ptr` | `unsafe` | Go memory that contains Go pointers and is passed to C |
| `goroutine-leak` | `leaks` | A goroutine that blocks forever on a local channel after its caller returns. It sends and no code receives, or it receives and no code sends or closes the channel |
| `missing-signal` | `leaks` | A goroutine that can return without the send, the close, or the `WaitGroup.Done` that other code waits for |
| `shutdown-without-wait` | `leaks` | A call of `Shutdown` that does not wait for the active requests or for other work: its context is already done, or the main function returns while a goroutine shuts down the `http.Server` |
| `request-use-after-return` | `leaks` | A goroutine that uses the context, the body, or the response of a request after the handler of the request can return |
| `http-body-leak` | `leaks` | An `*http.Response.Body` that is not closed on a successful return path. Also the `Body` of an object that the code gets from S3. A helper function, also one of a different package, can send the request. It is correct if the function cancels the context of the request when it returns, as in `defer cancel()`: this closes the connection. But in a loop, the connections accumulate until the function returns |
| `resource-leak` | `leaks` | A file, root directory, zip reader, network/packet connection or listener, database connection, result set, statement, or transaction, also one of gorm, that is not closed on a return path. Also a connection, client, or cursor of common packages, such as gRPC, WebSocket, SSH, MongoDB, and MinIO, and a reader that an interface method, or a function of a different package, opens and returns with an error: `(io.ReadCloser, error)`. The function can also get each of these from a helper function, also one of a different package. The rule ignores a path that needs the error of a function that never fails, such as `crypto/rand.Read` or a method of `bytes.Buffer`. The source of the function shows this |
| `use-before-error-check` | `leaks` | A use of a response, a connection, a result set, or a similar value before the error check, such as `defer resp.Body.Close()`, or with an error that the code ignores. Also a use, before the error check, of the result of a function that gives nil with each error. If the call fails, the value is nil, and the code panics |
| `use-after-error` | `leaks` | A use of the nil result of a call after its error: the code logs the error and continues, or it handles only one error, such as `os.IsNotExist` |
| `use-after-cancel` | `leaks` | A response, a result set, a transaction, or a stream that the code uses, or returns to its caller, after it cancels the context of the call, as in `defer cancel()`. The body of the response is then not readable |
| `ended-context` | `leaks` | A call that gets a context that already ended, such as `server.Shutdown(ctx)` after `<-ctx.Done()`, or a query with the context of an errgroup after `Wait`. The call fails at once |
| `reply-after-error` | `leaks` | A handler that sends an error or a redirect, as with `http.Error`, and then continues and uses the response again, because a `return` statement is missing. It knows `net/http`, gin, and echo |
| `header-after-reply` | `leaks` | A handler that sets a header, a cookie, or the status code after it sent the response, as with `w.Header().Set` after `w.WriteHeader`. The client does not get the value. It knows `net/http`, gin, and echo |
| `unchecked-iteration-error` | `leaks` | A loop such as `for rows.Next()` without a check of `rows.Err()` after it. `Next` also gives `false` if the connection fails or the context ends, and the code then uses only a part of the result. It knows each iterator with the methods `Next` and `Err`, such as those of `database/sql`, pgx, MongoDB, and Redis. Also a `bufio.Scanner` that reads the output of a command or the body of a response, and stops at a line of more than 64 KB |
| `unchecked-commit-error` | `leaks` | A `Commit` of a transaction whose error the code ignores. If the commit fails, the changes are lost, and the program continues as if the database has them. It knows each transaction type with the methods `Commit` and `Rollback` or `Discard`, such as those of `database/sql`, pgx, bbolt, and badger, and also those of gorm and MongoDB |
| `stale-error-check` | `leaks` | A check of an error that is always `nil`, because the code examined it before or never assigns it, directly after a call whose error the code ignores, as in `json.Unmarshal(data, &v); if err != nil`. The code does not see the failure of the call |
| `nil-error-return` | `leaks` | A function that finds a failure and returns an `err` that is always `nil` there, as in `if resp.StatusCode != 200 { return nil, err }` after the check of `err`. The caller sees a success. The same is true for `if err != nil \|\| resp.StatusCode != 200 { return nil, err }`. The signs of a failure are a wrong status, a different error, a failed type assertion, or a call that logs an error |
| `nil-error-use` | `leaks` | A failure that the code describes with an error that is `nil`, as in `if err != nil \|\| resp.StatusCode != 200 { http.Error(w, err.Error(), 502) }`, which panics for a wrong status. The rule also reports the verb `%w` of `fmt.Errorf`, and a log that gets the `nil` error and not the real one |
| `shadowed-error` (opt-in) | `leaks` | A return of an error variable that is always nil, after a failure whose error stays in an inner variable with the same name, as in `_, err := f()` inside a loop |
| `lost-once-error` | `leaks` | A function that keeps the error of a `sync.Once` in a local variable, as in `once.Do(func() { shared, err = connect() })` and then `return shared, err`. If the first call fails, each later caller gets no value and no error. The rule reports a function that also returns a value that the closure sets, or that continues its work after the call |
| `unflushed-writer` | `leaks` | A buffer that the code reads before the writer that fills it is complete, for example because `Close` is deferred: `defer zw.Close()` and then `return buf.Bytes()`. The end of the data is missing. It knows the writers of the standard library that compress data, make archives and forms, or collect small writes, and similar packages |
| `missing-truncate` | `leaks` | A file that `os.OpenFile` opens with `O_CREATE` but without `O_TRUNC`, and that the function writes from its start. If the file exists and is longer, the end of the old content stays |
| `transport-per-call` | `leaks` | A function that makes an `http.Transport` for its own requests, without a limit for the idle connections. Each call can leave an open connection and two goroutines. Use one client for all requests |
| `short-read` | `leaks` | A `Read` from a stream, such as a network connection, whose number of bytes the code ignores before it uses the buffer, as in `conn.Read(header)`. One call can fill only a part of the buffer. Use `io.ReadFull` |
| `wait-before-read` | `leaks` | A call of `Wait` or `Run` of an `exec.Cmd` while a goroutine can still read the output from `StdoutPipe` or `StderrPipe`. `Wait` closes the pipe, and the last part of the output is lost |
| `spin-after-done` | `leaks` | A loop that receives from `ctx.Done()`, or from a channel with a name such as `stopCh`, in a `select` statement and does not stop, for example because `break` stops only the `select` statement. Also a loop that sees that a channel is closed, and continues to receive from it. The loop then runs without a pause |
| `busy-wait` | `leaks` | A loop that waits for a different goroutine and does not pause, for example a `select` statement with an empty `default` case in a `for` loop. The loop uses a complete CPU |
| `unclosed-pipe` (opt-in) | `leaks` | A goroutine that writes to a pipe of `io.Pipe` and can return without closing it. The reader then waits forever |
| `drained-reader` | `leaks` | A second read of a stream that the code read before, such as a decode of `r.Body` after `io.ReadAll(r.Body)`, or a loop that sends the same `bytes.Reader` with each request. The second read gets no data. It knows `net/http` and gin |
| `wait-before-receive` | `leaks` | A call of `Wait` for goroutines that send to a channel, if the code receives only after `Wait` and the channel does not have room for all the values, as in `errs := make(chan error, 1)` with one goroutine for each job. The second error then stops its goroutine, and `Wait` never returns |
| `lost-deferred-error` | `leaks` | An error that a deferred function literal assigns to a local variable, as in `if r := recover(); r != nil { err = fmt.Errorf(...) }` in a function with the result `error` and not `(err error)`. The deferred call runs after the results have their values, so the caller gets a nil error |
| `typed-nil-error` (opt-in) | `leaks` | A nil pointer of an error type that a function returns as an `error`, or that the code compares with nil as an `error`, as in `return validate(u)` where `validate` gives a `*ValidationError`. An interface that contains a nil pointer is not equal to nil, so the caller sees a failure when there is none |
| `removal-in-loop` | `leaks` | A removal of the current element from the slice that a loop reads, as in `for i, x := range list { if x.old() { list = append(list[:i], list[i+1:]...) } }`. The loop then does not examine the next element, and a later removal can panic. A loop that ends after the removal, or that looks for one element, is not a finding |
| `overwritten-element` | `leaks` | A pointer or a slice that a loop keeps for each iteration although all of them use the same memory, as in `var u User; for rows.Next() { rows.Scan(&u.Name); users = append(users, &u) }`, `chunks = append(chunks, buf[:n])` after `r.Read(buf)`, or `lines = append(lines, scanner.Bytes())`. The next iteration overwrites the earlier elements. The same applies to a slice of a read buffer that a channel, a map, or a goroutine gets |
| `atomic-check-then-set` (opt-in) | `leaks` | A check of an atomic flag, and then a separate store, around work that must run only one time, as in `if !s.closed.Load() { s.closed.Store(true); close(s.done) }`. Two goroutines can both pass the check, and the second close panics. Use `CompareAndSwap` |
| `lost-field-write` | `leaks` | A write to a field of a copy that no code reads after that, as in `for _, item := range items { item.done = true }`. The variable of a range loop, the result of a map lookup, and a receiver that is not a pointer are copies, so the change is lost. Write to the element itself, or use a pointer |
| `lost-result` | `leaks` | A call that only makes a new value, and whose result no code uses, such as `req.WithContext(ctx)`, `t.Add(time.Hour)`, `u.Query().Set("page", "2")`, `log.Error().Err(err)` of zerolog without `Msg`, `logrus.WithError(err)` without a level, or `list = append(list, x)` if no code reads `list` after that and it is a parameter, a list of errors, or a copy of a field or map element. The call has no effect |
| `deferred-nil-error` | `leaks` | A deferred call that gets an error variable as an argument before the function assigns the error, as in `defer span.End(err)` at the start of a function. The call always gets nil. Use `defer func() { span.End(err) }()` |
| `unitless-duration` | `leaks` | A timeout or a pause without a unit, such as `http.Client{Timeout: 30}`, `context.WithTimeout(ctx, 5)`, or `time.Sleep(time.Duration(cfg.IntervalSeconds))`. The number is a number of nanoseconds, so the timeout occurs immediately. Use `30 * time.Second` |
| `trim-cutset` | `leaks` | A set of characters that looks like a prefix or a suffix, as in `strings.TrimRight(name, ".json")` or `strings.TrimLeft(url, "https://")`. The function removes each of these characters, so `person.json` becomes `per`. Use `strings.TrimSuffix` or `strings.TrimPrefix` |
| `time-layout` | `leaks` | A layout with a wrong element in `Format` or `time.Parse`, such as `2006-01-02 03:04:05` (a 12-hour clock without `PM`, so 15:00 becomes 03:00), `15:01:05` (the month and not the minutes), or `yyyy-MM-dd` |
| `decimal-file-mode` | `leaks` | A decimal number as a file mode, as in `os.WriteFile(name, data, 644)` or `os.MkdirAll(dir, 755)`. The mode is 01204 or 01363. Use `0644` or `0755` |
| `append-after-zeros` | `leaks` | A loop that appends to a slice which already has empty elements, as in `names := make([]string, len(users)); for _, u := range users { names = append(names, u.Name) }`. The result starts with empty elements. Use `make([]string, 0, len(users))` |
| `copy-to-empty` | `leaks` | A call of `copy` to a slice without elements, as in `out := make([]T, 0, len(in)); copy(out, in)`. It copies nothing. Use `make([]T, len(in))` or `slices.Clone` |
| `other-slice-sort` (opt-in) | `leaks` | A call of `sort.Slice` whose function compares the elements of a different slice, as in `sort.Slice(sorted, func(i, j int) bool { return users[i].Age < users[j].Age })`. The elements of `users` do not move, so the order of `sorted` is wrong |
| `lost-fraction` | `leaks` | An integer division whose fraction the code needs, as in `math.Ceil(float64(total / size))` or `done / total * 100`. The division removes the fraction, so `Ceil` has no effect, and the percentage is 0 until `done` is equal to `total`. Also `int(rand.Float64()) * n`, which is always 0 |
| `random-misses-last` | `leaks` | A random index that is never the last one, as in `names[rand.Intn(len(names)-1)]`. The call also panics if the list has one element. Use `rand.Intn(len(names))` |
| `swapped-error-target` | `leaks` | A call of `errors.Is` with its arguments in the wrong order, as in `errors.Is(sql.ErrNoRows, err)`. The result is false if `err` wraps `sql.ErrNoRows` |
| `command-with-arguments` | `leaks` | A command whose name contains the arguments, as in `exec.Command("git status")`. There is no program with this name, so the command always fails. Use `exec.Command("git", "status")` |
| `always-true-check` (opt-in) | `leaks` | A condition that is always true or false, as in `err != io.EOF \|\| err != io.ErrUnexpectedEOF`. The operator is probably wrong |
| `inverted-guard` (opt-in) | `leaks` | A condition that uses a value only if it is nil or empty, and then panics, as in `user == nil && user.Name == ""` or `len(args) > 0 \|\| args[0] == "-h"` |
| `index-past-check` | `leaks` | A constant index that is too large for the length that the code examined, as in `if len(args) < 2 { return }` and then `args[2]`. The code panics for the shortest list that passes the check |
| `unchecked-search` (opt-in) | `leaks` | A slice expression with the unexamined result of `strings.Index` or a similar function in a text from outside of the program, such as a header, as in `s[:strings.Index(s, ":")]`. The search gives -1 if it finds nothing, and the code then panics |
| `duration-product` (opt-in) | `leaks` | A duration that already has a unit, and that the code multiplies by a unit, as in `time.Since(start) * time.Second`. The result is much too large |
| `wrapped-error-test` (opt-in) | `leaks` | A test with `os.IsNotExist`, `==`, or a type assertion for an error from a function that always puts its errors inside a new one with `fmt.Errorf` or `errors.Wrap`. The test never succeeds; use `errors.Is` or `errors.As` |
| `nil-result-use` | `leaks` | A use of a result that can be nil although there is no error |
| `failed-retry` | `leaks` | A retry that uses a command or a request again, although it works only one time |
| `unchecked-walk-error` | `leaks` | A function for `filepath.Walk` that uses the file information before it examines the error |
| `nil-map-write` (opt-in) | `leaks` | A write to a map that no code makes |
| `unreleased-slot` (opt-in) | `leaks` | A return path that keeps the slot of a semaphore |
| `stuck-flag` (opt-in) | `leaks` | A return after a failure that does not clear the flag of an operation |
| `closed-result` | `leaks` | A function that returns a file, a connection, or a reader of it, and closes it with a deferred call |
| `fresh-error-compare` | `leaks` | A comparison such as `err == errors.New("not found")`, which gives the same result for each error |
| `range-variable-change` (opt-in) | `leaks` | A change of the variable of a `range` loop that has no effect, such as `i++` to skip an element |
| `swapped-arguments` | `leaks` | A call such as `strings.Split(",", text)`, `time.Parse(value, layout)`, or `bcrypt.CompareHashAndPassword(password, hash)` with its arguments in the wrong order |
| `chained-context` (opt-in) | `leaks` | A loop that assigns the context of an iteration to the variable of its parent, as in `ctx, cancel = context.WithTimeout(ctx, time.Second)`. After the first context ends, each later call fails at once |
| `unhashed-data` | `leaks` | A call such as `sha256.New().Sum(data)`, although no code writes the data to the hash. `Sum` appends the hash of nothing to `data`, so the hash is the same for each input, and the result contains the data as plain text |
| `useless-recover` | `leaks` | A call of `recover` that no deferred function makes directly, as in `defer recover()` or `defer func() { handlePanic() }()` where `handlePanic` calls `recover`. It always gives nil, and the panic ends the program. Use `defer handlePanic()` |
| `unparsed-flag` | `leaks` | A read of a command-line flag before `flag.Parse`, as in `port := *flag.Int("port", 8080, "")`. The code always gets the default value. Keep the pointer, and read it after `flag.Parse` |
| `endless-marshal` | `leaks` | A method such as `MarshalJSON` or `UnmarshalYAML` that gives its own receiver to the encoder or the decoder, as in `return json.Marshal(t)`. The package calls the method again without end, until the stack overflows. Convert the receiver to a type without methods first |
| `lost-buffer` (opt-in) | `leaks` | A loop that makes a new `bufio.Reader` or `bufio.Scanner` for each read of one stream, as in `for { line, err := bufio.NewReader(conn).ReadString('\n') }`. The data in the old buffer is lost if two lines arrive together. Make the reader before the loop |
| `impossible-not-found` | `leaks` | A failure for a missing entry that never occurs, because the call does not give `sql.ErrNoRows`, `gorm.ErrRecordNotFound`, `mongo.ErrNoDocuments`, or `redis.Nil`, as in `rows, err := db.Query(q); if err == sql.ErrNoRows { return errUnknownUser }`. `Query` gives no error if there is no row, so the code for a missing entry never runs. The rule also finds a status 404 for an error of a call that changes or removes an entry in gorm, in SQL, or in MongoDB, as in `if err := db.Delete(&Book{}, id).Error; err != nil { c.JSON(404, ...) }`, if the function does not look for the entry in a different way. Examine the result, or use `QueryRow` |
| `sql-count` | `leaks` | A constant SQL statement whose number of values is wrong: a call with more or fewer arguments than placeholders, an `INSERT` with more or fewer values than columns, or a `Scan` with more or fewer variables than the `SELECT` has columns. The call fails, or gives a wrong result |
| `shell-syntax` | `leaks` | A path such as `~/.config` or `$HOME/data` in a call such as `os.Open`, or an argument such as `\|` or `2>&1` for `exec.Command`. Only a shell understands these texts, and no shell reads them here |
| `joined-url` | `leaks` | A URL as the first argument of `path.Join` or `filepath.Join`, as in `path.Join("https://example.com", name)`. The result is `https:/example.com/name`, which has no host. Use `url.JoinPath` |
| `useless-count` | `leaks` | A limit for which the call does nothing, as in `strings.SplitN(line, "=", 1)`, which always gives one element, or `strings.Replace(text, "a", "b", 0)`, which replaces nothing. Also `FindAll` of a regular expression with 0 |
| `local-time-as-utc` | `leaks` | A local time that a text marks as UTC, as in `time.Now().Format("2006-01-02T15:04:05Z")`. This `Z` is only a letter, so the text is wrong by the offset of the local time zone. Use `time.Now().UTC()`, or the layout `time.RFC3339`. The rule also finds `time.Parse` of a text that `time.Now().Format` makes without a time zone, if the code compares the result with the clock. `Parse` gives a time in UTC, so use `time.ParseInLocation` |
| `refused-command` (opt-in) | `leaks` | A command that `os/exec` always refuses. An `exec.Cmd` runs only once, so a loop that calls `cmd.Run()` again gets the error `exec: already started`. `Output` also fails if the code already set `cmd.Stdout` or called `StdoutPipe` |
| `write-to-read-only-file` | `leaks` | A write to a file that the code opened only for reading, as in `f, err := os.OpenFile(name, os.O_CREATE\|os.O_APPEND, 0o644)`. Without `os.O_WRONLY` or `os.O_RDWR`, each write fails with `bad file descriptor` |
| `wrong-letter-case` | `leaks` | A comparison that never matches because of its letter case, as in `strings.ToLower(role) == "Admin"`, or a direct lookup of a header with a key that is not canonical, as in `r.Header["x-request-id"]`. Use `"admin"`, or `r.Header.Get` |
| `untrimmed-line` (opt-in) | `leaks` | A line from `ReadString('\n')` that the code compares or converts with its newline, as in `line, _ := r.ReadString('\n'); if line == "exit"`. The comparison is never true, and `strconv.Atoi(line)` always fails. Use `strings.TrimSpace` first |
| `recursive-glob` (opt-in) | `leaks` | A pattern with `**` in `filepath.Glob`, `filepath.Match`, `path.Match`, or `fs.Glob`, as in `filepath.Glob("src/**/*.go")`. Go gives `**` the same meaning as `*`, so the pattern finds only the files that are exactly one folder deeper. Use `filepath.WalkDir` |
| `error-as-json` | `leaks` | An error value that the code writes as JSON, as in `c.JSON(500, gin.H{"error": err})` or `json.Marshal(map[string]any{"error": err})`. An error has no exported fields, so the JSON is `{"error":{}}`, and the message is lost. Use `err.Error()` |
| `ignored-tag-option` | `leaks` | A struct tag whose option has no effect, as in `json:"name, omitempty"` with a space, `json:"name,omitemtpy"`, or `json:"omitempty"` without the comma. The encoder ignores the option, or uses it as the name of the field. Write `json:"name,omitempty"` |
| `no-content-body` | `leaks` | A body that the client never gets, because the status permits no body, as in `c.JSON(http.StatusNoContent, gin.H{"message": "deleted"})`, or a write after `w.WriteHeader(http.StatusNoContent)`. Use the status 200, or remove the body |
| `mixed-time-units` | `leaks` | Two numbers with different units of time in one calculation, as in `time.Now().Unix() + int64(24*time.Hour)`, `now.UnixNano() - start.Unix()`, `time.Unix(t.UnixMilli(), 0)`, or `http.Cookie{MaxAge: int(24*time.Hour)}`. Use `time.Time` and its methods `Add`, `Sub`, and `Before`, and `Seconds` for the age of a cookie |
| `wrong-address` | `leaks` | An address that the call always refuses: `http.Get("localhost:8080/status")` without a scheme, `net.Dial("tcp", "http://localhost:8080")` with a scheme, or `http.ListenAndServe("8080", nil)` without a colon before the port |
| `fatal-in-handler` | `leaks` | A request handler that calls a function such as `log.Fatal`, as in `if err != nil { log.Fatal(err) }` after a query. One failed request then stops the server for all clients. Send an error to the client and return |
| `empty-json` (opt-in) | `leaks` | JSON of a struct whose fields all start with a small letter, as in `json.Marshal(struct{ name string }{"a"})`. The result is always `{}`, and a decoder sets no field. Export the fields |
| `target-without-pointer` | `leaks` | A variable without `&` in a call that writes to it, as in `rows.Scan(id, &name)`, `c.ShouldBindJSON(user)`, `db.First(user, id)`, or `result.Decode(user)`. The call always fails. Use `&user` |
| `reply-after-bind` | `leaks` | A handler of gin that calls `c.JSON(422, ...)` after `c.BindJSON` failed. BindJSON already sent the status 400, so the client does not get 422 |
| `middleware-without-abort` | `leaks` | A middleware of gin that refuses a request with `c.JSON(401, ...)` and returns without `c.Abort()`. The next handlers still run, so the request gets past the check |
| `early-env-read` | `leaks` | A package variable that reads the environment, such as `var key = os.Getenv("JWT_SECRET")`, although `main` calls `godotenv.Load` or `viper.ReadInConfig` later. The variable is then empty, or has its default value |
| `wrong-token-key` | `leaks` | A key for a JWT with a type that the signing method refuses, such as `jwt.NewWithClaims(jwt.SigningMethodES256, claims).SignedString([]byte(secret))`. The call always fails |
| `ignored-zero-field` | `leaks` | An update or a condition of gorm with a struct that has a zero value, as in `db.Model(&u).Updates(User{Active: false})` or `db.Where(&Job{Done: false}).Find(&jobs)`. gorm ignores the fields that are `false`, `0`, empty, or `nil`, so the update does not change the field, and the query also finds the jobs that are done |
| `count-after-offset` | `leaks` | A count of gorm that keeps the offset of the page, as in `db.Offset(offset).Limit(10).Find(&users).Count(&total)`, or `q.Offset(offset).Find(&users)` and then `q.Count(&total)`. The total is correct on the first page. On each other page, it is 0 in gorm v2, and the count gives an error in gorm v1. Call `Count` first |
| `ignored-hash-error` | `leaks` | Code that ignores the error of `bcrypt.GenerateFromPassword`, as in `hash, _ := bcrypt.GenerateFromPassword([]byte(user.Password), 10)`. The function returns no hash for a password with more than 72 bytes, so the code stores an empty hash and the person cannot log in. The rule is silent for a constant password, and for a field with a limit for its length. Examine the error |
| `kept-condition` | `leaks` | Two queries of gorm v2 that add conditions to one shared query, as in `q := db.Model(&Order{}); q.Where("status = ?", "open").Count(&open); q.Where("status = ?", "paid").Count(&paid)`. The second query has the two conditions, so its result is always 0. The rule also knows a query in a loop. It is silent if the two conditions are equal. Start each query with `q.Session(&gorm.Session{})` |
| `loose-or` | `leaks` | A query of gorm with a condition and then two alternatives, as in `db.Where("owner = ?", id).Where("name LIKE ?", text).Or("mail LIKE ?", text)`. The database reads it as `(owner AND name) OR mail`, so a search also gives the rows of other owners. The alternatives are two searches with `LIKE`, or two values of one column. The rule also finds a condition after `Or`. Write the alternatives in one text, as in `Where("name LIKE ? OR mail LIKE ?", text, text)` |
| `lost-update` | `leaks` | A function that reads a number, calculates the new number from it, and writes it, as in `SELECT balance FROM accounts` and `UPDATE accounts SET balance = $1`, or in `db.First(&user, id); user.Balance -= amount; db.Save(&user)` of gorm. Two requests at the same time read the same number, and one change is lost. The rule is silent if the function uses a lock, or if the row has a field `Version`. It is also silent for a transaction of SQLite, because there the second write fails. Let the database calculate the new number, as in `SET balance = balance - $1` |
| `ignored-request-error` | `leaks` | A handler that ignores the error of `json.NewDecoder(r.Body).Decode(&user)`, `c.ShouldBindJSON(&user)`, or a similar call, and then stores the data, as in `db.Create(&user)`. The rule knows gorm, MongoDB, and SQL statements with `INSERT` or `UPDATE`. It is silent if the function examines a field, gives the struct to a function that can refuse it, or stores a value in the struct before it reads the request |
| `lost-query-error` | `leaks` | A query of gorm whose result the code ignores, as in `db.Create(&user)`, with a later test of `db.Error` or `db.RowsAffected`. gorm does not change `db`, so this error is always nil, and the number of rows is always 0. The rule is silent if `db` is the result of a method such as `Where`, because gorm changes such a value |
| `reused-request-text` | `leaks` | A handler of the framework fiber that keeps a text of the request, as in `users[c.Params("id")] = user` for a map that all requests use, or that uses it in a goroutine that can run after the handler returns. fiber uses the memory of the text again for the next request, so the text changes. The rule is silent for a copy, such as `strings.Clone(text)`, and if the program sets `Immutable` in the configuration of fiber |
| `request-part-panic` | `leaks` | A part of a request without an examination, as in `strings.Split(r.Header.Get("Authorization"), " ")[1]`, `header[7:]`, `r.Header["X-Id"][0]`, `body["name"].(string)`, or `total / limit` for a number that can be 0. The rule reports the header `Authorization` only in a middleware or in a function that examines the login. For fiber, see `request-stops-server` |
| `unchecked-download` | `leaks` | A download that saves the body of an HTTP response in a file without an examination of the status, as in `io.Copy(file, resp.Body)`. The rule is silent if the function or its callers in the package possibly examine the status, the type of the content, or a hash of the file, and if they read the file as an archive |
| `unchecked-update` | `leaks` | An `UPDATE` that takes an amount only if the row has it, as in `UPDATE items SET free = free - $1 WHERE id = $2 AND free >= $1`, whose number of changed rows the code ignores. If the row has less, the statement changes nothing and gives no error. The rule compares the arguments, so it is silent for `SET unread = unread - 1 WHERE unread > 0`. It is also silent if the package locks the row. The rule knows `database/sql`, sqlx, pgx, and gorm |
| `outside-transaction` | `leaks` | A write through the database while a transaction of the same database is open. The write stays after a rollback, and it can wait forever for a lock or a connection. The rule knows `database/sql`, sqlx, pgx, and gorm |
| `defer-in-loop` | `leaks` | A `defer` statement inside an unbounded loop (`for {}`, `for range ch`, `for rows.Next()`, `for sc.Scan()`, or `for ctx.Err() == nil`) that accumulates deferred calls |
| `wildcard-credentials` (opt-in) | `security` | A CORS configuration that allows each origin and also credentials, such as `AllowAllOrigins: true` with `AllowCredentials: true`. A browser refuses the answer to a request with cookies |
| `request-in-sql` | `security` | A text of a request that becomes a part of an SQL statement, as in `db.First(&user, c.Param("id"))` or `db.Query("SELECT * FROM users WHERE name = '" + r.FormValue("name") + "'")`. gorm uses a condition that is not a number as SQL, so the path `/users/1 OR 1=1` finds each user. The rule also knows the fields of a struct that a request fills, as in `c.ShouldBindJSON(&body)`, and the functions that put a parameter into a statement, as in `store.Find(c.Param("id"))`. Use `db.First(&user, "id = ?", id)` |
| `request-in-path` | `security` | A text of a request that becomes a part of the path of a file, as in `os.Open(filepath.Join(dir, r.FormValue("name")))`. With the text `../../etc/passwd`, a client leaves the folder. The rule also knows the fields of a struct that a request fills, and the functions that put a parameter into a path. A parameter of a route can also contain `../`: `r.PathValue("name")` decodes `%2F`, and a route such as `/files/*path` gives all of the remaining path. Use `os.Root`, or examine the text with `filepath.IsLocal` |
| `request-in-command` | `security` | A text of a request inside a command for a shell, as in `exec.Command("sh", "-c", "ping -c 1 "+r.FormValue("host"))`. With the text `; rm -rf ~`, a client can run a different command. The rule is silent if the code possibly examines the text, and if the client selects the program on purpose, as in a web shell. It also knows the functions that give a parameter to a shell, a shell on a different computer (`ssh` and `golang.org/x/crypto/ssh`), and a shell in a container. Start the program without a shell, and give the text as an argument |
| `request-in-redirect` (opt-in) | `security` | A redirect to an address that a text of the request selects, as in `http.Redirect(w, r, r.FormValue("next"), http.StatusFound)`. A link to this server can then go to each website, for example a copy of the login page. The rule is silent if the code possibly examines the text. Refuse an address that has a scheme or a host |
| `constant-token-key` | `security` | A key for tokens or session cookies that is a constant in the source code, as in `token.SignedString([]byte("my-secret"))`, `return []byte("my-secret"), nil` in the key function of `jwt.Parse`, or `sessions.NewCookieStore([]byte("secret"))`. Each person who sees the code can make a valid token for each user. Read the key from the environment |
| `timing-mac-compare` | `security` | A comparison of a message authentication code with `==` or `bytes.Equal`, as in `hex.EncodeToString(mac.Sum(nil)) == signature`. The time of the comparison tells an attacker how many bytes are correct. The rule is silent if neither the function nor the other value belongs to the check of a client. Use `hmac.Equal` |
| `archive-path-escape` | `security` | A file of an archive that the code extracts without an examination of its name, as in `os.Create(filepath.Join(dir, file.Name))` for a `zip.File` or a `tar.Header`. With the name `../../.ssh/authorized_keys`, the archive writes outside of the folder. The rule also reports `os.Symlink(header.Linkname, path)` without an examination of the target, because a later file can have a path through this link. Use `os.Root`, or refuse a name for which `filepath.IsLocal` gives false |
| `request-in-html` (opt-in) | `security` | A text of a request inside an HTML page, as in `fmt.Fprintf(w, "<h1>Hello %s</h1>", r.FormValue("name"))` or `template.HTML(c.Query("text"))`. A link can then contain a script that runs in the browser of a different person. Use `html/template`, or `html.EscapeString` |
| `plain-password` (opt-in) | `security` | A comparison of the stored password with the password of a request, as in `db.Where("name = ? AND password = ?", name, r.FormValue("password"))` or `user.Password != body.Password`. The database then contains the passwords without a hash. Store a hash from `bcrypt`, and compare it with `bcrypt.CompareHashAndPassword` |
| `weak-password-hash` (opt-in) | `security` | A password in a database that has a fast hash, as in `user.Password = fmt.Sprintf("%x", md5.Sum([]byte(body.Password)))`, or in a query or a condition. An attacker with a copy of the database can try billions of passwords in a second. Use `bcrypt.GenerateFromPassword` and `bcrypt.CompareHashAndPassword` |
| `predictable-secret` (opt-in) | `security` | A password, a one-time code, a session ID, or a similar secret with random numbers from a seed that an attacker can guess, as in `rand.Seed(time.Now().UnixNano())` and `rand.Intn(900000)` in a function `generateOTP`. The name of the function, or the use of the result, must tell that the text is a secret. The rule is silent if the code does not select a seed, because Go then uses a random seed. It is also silent for `rand.Seed` in a module for Go 1.24 or later, because Go then ignores the call |
| `reflected-origin` (opt-in) | `security` | A CORS answer that repeats the origin of each request and permits credentials, as in `w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))` with `Access-Control-Allow-Credentials: true`, or a function `AllowOriginFunc` that always gives true. Each website can then send requests with the cookies of the user, and read the answers. The rule reports only a program that sets `SameSite=None` for a cookie, or that has the sessions of `gorilla/sessions` 1.4 with this default, because current browsers do not send other cookies. It is silent if the program also sets `SameSite` to `Lax` or `Strict` for a cookie, or if the code possibly examines the origin. Compare the origin with a list |
| `insecure-none-cookie` | `security` | A cookie with `SameSite=None` that is not secure, as in `http.Cookie{SameSite: http.SameSiteNoneMode}` without `Secure: true`, or the calls `c.SetSameSite(http.SameSiteNoneMode)` and `c.SetCookie(..., false, true)` of gin. A browser discards the cookie. Set `Secure`, or use `SameSite=Lax` |
| `wrong-token-time` | `security` | A JSON web token whose end `exp` is not a number of seconds, as in `jwt.MapClaims{"exp": time.Now().Add(d).UnixMilli()}` or `"exp": time.Now().Add(d)`. A number of milliseconds or nanoseconds makes the token valid for thousands of years. Use `time.Now().Add(d).Unix()` |
| `constant-iv` (opt-in) | `security` | An encryption with a constant initialization vector or nonce, as in `cipher.NewCBCEncrypter(block, []byte("1234567890123456"))`. An attacker can then compare the messages, or read parts of them. Make a new value with `crypto/rand` for each message |
| `request-sets-role` (opt-in) | `security` | A function that makes an account with rights that the request selects, as in `c.BindJSON(&user)` and `db.Create(&user)`, if the struct has a field such as `Role` or `IsAdmin`. A client can thus become an administrator. The rule examines functions with names such as `Register` or `SignUp`, and functions with which a person changes the own account, such as `UpdateProfile`, as in `c.BindJSON(&changes)` and `db.Model(&user).Updates(changes)`. Set the field in the code, or copy only the permitted fields |
| `request-in-url` (opt-in) | `security` | A request to a server that a client selects, as in `http.Get(r.FormValue("url"))` or `http.Get("http://" + c.Query("host"))`. The client can thus reach the internal network. The rule is silent if the code possibly examines the text. Permit only known hosts |
| `password-in-reply` (opt-in) | `security` | A handler that reads a user from the database and sends the full struct as JSON, with the password or its hash, as in `db.First(&user, id); c.JSON(200, user)`. The rule also knows the functions that give such a user to their caller, and those that send a parameter as JSON. It is silent if the code possibly removes the password, or does not read it. Give the field the tag `json:"-"` |
| `unchecked-token` | `security` | A middleware, or a function such as `ValidateToken`, that ignores the error of `jwt.Parse`, as in `token, _ := jwt.ParseWithClaims(text, claims, key)`, and does not read `token.Valid`. The parser gives the claims also if the signature is wrong, so a client can make a token for any user. Reject the token if the error is not nil |
| `served-env-file` | `security` | A server that serves its working folder, as in `http.FileServer(http.Dir("."))`, in a program that reads secrets from the file `.env` there with `godotenv.Load()`. A client gets the secrets with `GET /.env`. The rule examines each package alone. It is silent if the route is only for one file or for a folder below. Serve a folder that has only public files |
| `token-without-end` (opt-in) | `security` | A JSON web token for the login of a person that has no end, as in `jwt.NewWithClaims(method, jwt.MapClaims{"user_id": id})`, or with a struct that embeds `jwt.RegisteredClaims` and does not set `ExpiresAt`. The rule also examines the claims that the code sets after `jwt.New`. A stolen token is then valid until the server gets a new key. The rule is silent if the code can add the end later, or if a claim such as `session_id` lets the server refuse the token. Set the claim `exp`, or the field `ExpiresAt` |
| `password-in-log` (opt-in) | `security` | A handler that prints the password of a request, as in `log.Println(req.Email, req.Password)` or `fmt.Println(r.FormValue("password"))`, or the full struct with the password, as in `log.Printf("%+v", req)`. Each person who can read the log then knows the password. The rule is silent if the code changes the password before, for example to a hash. Omit the password from the message |
| `token-in-log` | `security` | A function that signs a JSON web token, gives it to its caller or to the client, and also prints it, as in `text, err := token.SignedString(key); fmt.Println(text); return text, err`. Each person who can read the log can then use the account. The rule is silent for a function that only prints the token, such as a command that makes a token. Omit the token from the message |
| `one-time-code-in-reply` (opt-in) | `security` | A handler that makes a one-time code or a token for a new password and also sends it in its reply, as in `otp := generateOTP(); save(req.Email, otp); c.JSON(200, gin.H{"otp": otp})`. An attacker who knows only the address of a person can then use the account. The rule is silent for a handler that first examines a code, and for a reply that depends on a setting for development. Send the code only in the message to the person |
| `public-profiler` | `security` | A server that has handlers for clients on `http.DefaultServeMux` in a package that imports `net/http/pprof`, as in `http.HandleFunc("/orders", orders); http.ListenAndServe(":8080", nil)`. The import adds the profiler to the same mux, so each client can use it. The rule is silent for a server that only has paths for monitoring, and for an address of this computer. Give the server its own `http.NewServeMux` |
| `default-token-key` (opt-in) | `security` | A constant that replaces a missing setting for the key of tokens or session cookies, as in `getEnv("JWT_SECRET", "my-secret")`, or `if secret == "" { secret = "my-secret" }` after `os.Getenv("JWT_SECRET")`, or a struct tag such as `envDefault:"my-secret"`. A server without the setting then has a key that each reader of the source code knows. The rule is silent if the package possibly refuses the constant, for example in production. Stop the program if the setting is missing |
| `constant-login-password` (opt-in) | `security` | A login that compares the user name and the password with constants, as in `if username == "admin" && password == "my-password"`. Each person who can read the source code can log in. The rule is silent if the code compares only the password, because the constant can then have a different meaning. It is also silent in packages for examples. Store a hash of the password in the settings or in the database |
| `readable-login-cookie` (opt-in) | `security` | A cookie with a name such as `token` or `session` without `HttpOnly` that the server itself reads, as in `c.SetCookie("token", token, 3600, "/", "", true, false)` and `c.Cookie("token")`. Each script in the page can then read the login of the person. The rule is silent for a cookie that no code of the package reads, and for a cookie against CSRF. Set `HttpOnly` to true |
| `request-token-in-log` | `security` | A server that writes the header `Authorization` of a request to its log, as in `token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "); log.Println(token)`. Each person who can read the log can then use the account. The rule also finds a message with all the headers, as in `log.Println(r.Header)`, if the package reads a login from a request. The rule is silent if the message is about a header or a token that the server refused. Omit the header from the message |
| `host-in-secret-link` (opt-in) | `security` | A message with a link that resets a password, confirms an address, or logs a person in, and that uses the host of the request, as in `"https://" + r.Host + "/reset-password?token=" + token`. An attacker can ask for the link of a victim and send the name of an own server in the header `Host`. If the victim opens the link, the attacker gets the token and thus the account. The rule finds `r.Host`, `c.Hostname()`, and headers such as `X-Forwarded-Host` and `Origin`. It is silent if the code possibly refuses some hosts, as in `allowedHosts[r.Host]`, and for functions with `admin` or `invite` in the name |
| `unsigned-login-cookie` (opt-in) | `security` | A server that identifies a person by a cookie such as `user_id` or `role` without a signature, as in `cookie, _ := r.Cookie("user_id")` and `db.QueryRow("... WHERE id = ?", cookie.Value)`. A client can change the cookie and then use each account. The rule finds a value that goes to a database, to a function such as `GetUserByID`, or to the context of the request, and a comparison such as `role.Value == "admin"`. It is silent if the package also uses a session, a token, or a signature, or if the function that reads the cookie also makes it |
| `request-stops-server` | `security` | A server of fiber or gRPC that has no code to recover from a panic, with a handler in which a request can cause a panic. For fiber, examples are `strings.Split(c.Get("Authorization"), " ")[1]`, `body["name"].(string)` for a map that the request fills, `total / limit` for a number of the request, and `uuid.MustParse(c.Params("id"))`. For gRPC, examples are `md["tenant"][0]` for the metadata of the request, and `req.User.Name` without a comparison of `req.User` with nil. The rule reports the start of the server, and also finds handlers in other packages of the program |
| `unlimited-message-length` | `security` | A server that accepts connections, reads a length of 32 or 64 bits from a client, and makes a buffer of this size without a limit, as in `io.ReadFull(conn, header)` and `make([]byte, binary.BigEndian.Uint32(header))`. A client that sends a few bytes can thus use the memory of the server. The rule also finds a server that gives the connection to such a function in a different package of the module. The rule is silent if the code compares the length with a limit, or if the server only listens on a Unix socket, on a vsock, or on the local computer |
| `websocket-from-any-site` (opt-in) | `security` | A server that identifies a person with a cookie and then opens a WebSocket that accepts the pages of all sites, as in `websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}`. The page of an attacker can thus use the WebSocket with the login of the person. The rule knows the packages `gorilla/websocket`, `coder/websocket`, and `nhooyr.io/websocket`. It reports only a program that sets `SameSite=None` for a cookie, or that has the sessions of `gorilla/sessions` 1.4 with this default, because current browsers do not send other cookies. It is silent if the handler reads the header `Origin` |
| `client-stops-server` | `security` | A goroutine of a server for WebSockets or TCP connections with which one client can stop the server for all clients. It calls `log.Fatal` or panics if the connection fails, or it panics if a message does not have the expected form, as in `message["room"].(string)` or `strings.Split(line, " ")[1]`. The rule is silent if the code examines the message, or if the package is also a client of WebSockets |
| `weak-redirect-check` | `security` | A check of the address of a redirect that accepts a different website, as in `strings.HasPrefix(next, "/") && !strings.HasPrefix(next, "//")`, which accepts `/\evil.example`. gotcha runs the check with some addresses. It reports only code that accepts a path, refuses `https://evil.example/`, and then sends the redirect to the hidden address without a change |
| `weak-origin-check` | `security` | A check of the header `Origin` that a different website can pass, as in `strings.HasSuffix(origin, "example.com")`, which accepts `https://evilexample.com`. gotcha runs the check with some origins. It reports only code that refuses `https://evil.example`, but accepts an origin that an attacker can register. The check must be for a CORS header, or in a function such as `CheckOrigin` or `AllowOriginFunc` |
| `weak-host-check` (opt-in) | `security` | A check of the address for a request that a different host can pass, as in `strings.Contains(link, "youtube.com")`, which accepts `https://evil.example/youtube.com`. gotcha runs the check with some addresses. It reports only code that refuses `https://evil.example/`, but sends a request to an address of an attacker. For a redirect, `weak-redirect-check` reports the same defect |
| `token-for-wrong-host` (opt-in) | `security` | A token that the code adds to a request after a check of the host that a different host can pass, as in `if strings.Contains(url, "github.com") { req.Header.Set("Authorization", token) }`. gotcha runs the check with some addresses. It reports only code that sends no token to `https://evil.example/`, but sends it to a different address of an attacker. It is silent if all callers give an address with a constant host |
| `token-follows-redirect` (opt-in) | `security` | A function for `CheckRedirect` that adds the token to the request of each redirect, as in `req.Header.Set("Authorization", via[0].Header.Get("Authorization"))`. It is silent if the function uses more of the address of the request than the scheme, or gives the request to a different function, because this can be a check of the host. It is also silent if a setting of the program permits it |
| `weak-path-check` (opt-in) | `security` | A check of a path that `../` can pass, as in `os.Open(filepath.Join(dir, strings.ReplaceAll(r.FormValue("name"), "../", "")))`, where `....//` becomes `../`. gotcha runs the code with some paths. It reports only code that stops `../../etc/passwd`, but uses a file outside of the folder for a different text. The text comes from a request or is the name of a file in an archive |
| `request-as-option` | `security` | A text of a request that `git` or `ssh` can interpret as an option, as in `exec.Command("git", "show", r.FormValue("commit"))`. With the text `--output=/home/app/config`, git writes to this file. With `-oProxyCommand=id` as the host, ssh runs a program. The rule knows the commands of git that have this option. It is silent after `--` and `--end-of-options`, and if the code possibly examines the text. It also knows the functions that start a program with their parameters |
| `request-in-mail-header` (opt-in) | `security` | A text of a request in a header line of an email, as in `smtp.SendMail(addr, auth, from, to, []byte("Subject: "+r.FormValue("subject")+"\r\n\r\n"+body))`. With a line break in the text, a client can add header lines and replace the text of the email. The rule is silent if the code possibly examines the text, and for a text in the body. It also knows the functions that put a parameter into a header line |
| `request-sized-memory` | `security` | A number of a request that is the size of new memory, as in `limit, _ := strconv.Atoi(r.URL.Query().Get("limit")); items := make([]Item, 0, limit)`. With `limit=4000000000`, the Go runtime stops the full program, and a server cannot recover from this error. The rule is silent if the code possibly limits the number, and for a number with 32 bits or less. It also knows the functions that use a parameter as the size, and the functions that read the number from the request |
| `unlimited-decompression` | `security` | Code that decompresses the body or a file of a request and reads all data without a limit, as in `zr, err := gzip.NewReader(r.Body); data, err := io.ReadAll(zr)`. The rule knows gzip, zlib, flate, bzip2, zstd, brotli, and the files in a ZIP archive, and the functions that do this with a parameter. The rule is silent if the code limits the decompressed data, if the compressed data is possibly shorter than 4 MiB, or if the package reads the size of the decompressed files in a ZIP archive |
| `unlimited-image-size` | `security` | Code that decodes an image of a request and does not examine its size, as in `file, _, err := r.FormFile("avatar"); img, _, err := image.Decode(file)`. The rule knows the decoders of PNG, JPEG, and GIF in the standard library, `imaging.Decode`, and the functions that decode a parameter. The rule is silent if the package calls a function `DecodeConfig`, or if an unknown function can refuse the file |
| `constant-oauth-state` | `security` | A handler that starts an OAuth login with a constant or empty state, as in `http.Redirect(w, r, conf.AuthCodeURL("state"), http.StatusFound)`. The rule is silent if an option such as `oauth2.S256ChallengeOption` connects the login to the browser, and for a program on the computer of the person, which does not start the login in a handler, or listens at `localhost`, or gives the login an address of `localhost` with a port that is not constant |
| `unverified-webhook` | `security` | A handler that gives the body of a request to `github.ParseWebHook`, `gitlab.ParseWebhook`, `gitlab.ParseHook`, or `slackevents.ParseEvent` with `OptionNoVerifyToken`, or that uses `github.ValidatePayload` with an empty secret. The rule is silent if a name in the package tells about a signature, a secret, or a different examination of the sender |
| `unescaped-ldap-filter` (opt-in) | `security` | A name of a person in the filter of `ldap.NewSearchRequest` without `ldap.EscapeFilter`, as in `"(uid=" + username + ")"`. The name is a text of a request, or a parameter or a field such as `username`. The rule is silent if the code possibly examines or changes the name, or logs in with it first, and for a function that reads the groups of a person |
| `readable-private-key` | `security` | A private key in a file that all users can read, as in `os.WriteFile("key.pem", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: key}), 0o644)`. The rule also knows `pem.Encode` with a file of `os.Create` or `os.OpenFile`. It is silent if the function calls `Chmod` or `Umask`, or makes a temporary folder or a folder that only one user can open |
| `skipped-login` (opt-in) | `security` | A middleware that does not examine the login if the address contains a text, as in `if strings.Contains(r.RequestURI, "/login") { next.ServeHTTP(w, r); return }`. The rule also knows `r.URL.String()`, `r.URL.RequestURI()`, `c.OriginalURL()` of fiber, and `strings.HasSuffix`. It is silent if the code can refuse the request before this test, or if it examines such a request in a different way |
| `missing-secret` | `security` | A comparison of a login header, such as `Authorization` or `X-API-Key`, or of the password from `r.BasicAuth()` with a variable of the environment that is possibly empty, as in `if r.Header.Get("X-API-Key") != os.Getenv("API_KEY")`. Also such a variable as the key of a token, as in `token.SignedString([]byte(os.Getenv("JWT_SECRET")))`, or of an HMAC that the code compares. The rule also knows `subtle.ConstantTimeCompare`, `hmac.Equal`, and `bytes.Equal`. It is silent if the package examines the variable, or if the code refuses an empty text of the request |
<!-- The end of the table of the rules. -->

An opt-in rule finds suspicious code, but the code can be correct. An opt-in
rule runs only if you name it or use `--enable=all`.

The rules `unlocked-access-outlier`, `protected-data`, and `mixed-atomic-access` run by default, but a
default run reports only the findings that the whole program supports. See
[Support for a finding](#support-for-a-finding). If you name one of these rules,
gotcha reports all the findings of the rule. Some of them can be in correct code.

If any other rule reports correct code, that is a bug in gotcha. Please
[open an issue](https://github.com/ryanfowler/gotcha/issues).

### Impact of a finding

A finding has these properties. The `pretty` format and the browser UI show
them, and the `json` and `sarif` formats contain them. The `text` format does not
contain them.

| Property | Meaning |
| --- | --- |
| `confidence` | `proven`, `likely`, or `unsupported` |
| `assumptions` | For a `likely` finding: what gotcha could not see in the code |
| `gap` | For a finding about two runs of the program: the first part of the proof that is missing |
| `consequence` | What the defect can do |
| `exposure` | Which code of the package leads to the defect |
| `trigger` | What must occur for the defect to show |

**Confidence.** A finding is `proven` if the analyzed code is sufficient. Each
run that does the evidence steps in the given order has the defect. `proven` does
not tell you that such a run is frequent, or that the input of your program leads
to it. A `likely` finding also depends on its assumptions. Each assumption is a
condition that gotcha did not find in the code. Read the assumptions first: if one of
them is false for your program, the code is correct.

A `proven` finding also has a run that gets from the first evidence step to the defect. gotcha takes it that the first step
runs at some time. If a condition after it must have one result, gotcha examines what decides it. A failed read of a file, or a time limit that ends, can occur. A setting or an argument possibly never has the
value that the defect needs. The finding is then `likely`, and an assumption names the condition:

```text
The condition at reader.go:41 can be true at this time.
```

A step that possibly ends the program, such as `os.Exit` under a condition, has the same effect. gotcha takes it that a function
returns if it cannot see the source, such as the method of an interface. The exceptions are names such as `Fatal` and `Panic`.

Some rules need no second run for a proof, but only a part of their findings is `proven`:

- Rules about several steps in one function, such as `resource-leak`, `goroutine-race`, `missing-unlock`, or `double-close`:
  something outside of the program decides each condition between the steps, or each result of the condition leads to the defect.
- `use-before-error-check` and `use-after-error`: the source of the called function, or the documentation of the standard
  library, shows that a failed call gives nil, and the code always panics for nil.
- `nil-error-use`: an earlier check shows that the error is nil, and each condition between the check and the use is as in the
  first point.
- `nil-result-use`: the called function gives nil because of the error of a call that something outside of the program decides,
  such as `os.ErrNotExist`. The caller then cannot know that there is a value.
- `http-body-leak`: the code shows that the response keeps its connection. The assumptions tell what it does not show:
  the request can have the method `HEAD`, the client or the context can have a time limit, or the code possibly reads the
  body to its end.

**Gap.** The findings about two runs of the program, such as `unlocked-field-access`, can
be `proven` with the evidence of the whole program. If one is not, `gap` tells why, unless
an assumption already tells it. Its
`step` is the first part of the proof that gotcha did not find:

| Step | What a proof needs |
| --- | --- |
| `name` | The object of the two accesses has a name in the whole program |
| `run` | A request or a goroutine makes each access |
| `object` | The two runs get the same object |
| `time` | The two runs can be at the same time |
| `condition` | Nothing separates the accesses, such as a lock of a caller |

A gap does not show that the code is correct. With `run`, for example, a library can start the
function in a way that gotcha does not follow.

gotcha does not report a finding about two runs if the whole program shows that the two accesses are never at the same
time. This is the case if only `init` functions change the data, if one goroutine makes all the accesses to an object, or if
the program never runs one of the accesses. The packages that you examine must contain a `main` package and all the packages
of the module that it imports.

To report only the `proven` findings, use `--confidence=proven`. This filter does
not change a baseline that you write with `--write-baseline`.

Some findings need evidence from the whole program. If the program does not give this
evidence, the finding is `unsupported`, and gotcha does not report it. The `pretty` format shows
the number of these findings. To report them also, use `--confidence=unsupported`. They are
often in correct code, so `--fix` does not change them. A baseline that you write with this
value also accepts them.

**Consequence.** These are the values, the most severe first:

| Consequence | Meaning |
| --- | --- |
| `crash` | A panic or a fatal error can stop the program. |
| `deadlock` | Goroutines can wait forever. |
| `corruption` | Memory can have an invalid value, or a mix of two values. |
| `vulnerability` | A client can read, change, or do something without permission. |
| `wrong-result` | Code can use an old value, lose an update, or skip a step. |
| `leak` | The program keeps memory, connections, or goroutines. |

**Exposure.** The values are `request-handler`, `background` (a goroutine),
`startup` (an `init` function), `command` (the `main` function), `test`, and
`library` (code that other packages call). If the `locks` module and the rule
`request-race` are off, gotcha does not see which code of other packages leads to
the defect.

For a first selection, start with the `proven` findings in a `request-handler`
that have the consequence `crash`, `deadlock`, `corruption`, or `vulnerability`.

### Whole-program analysis

A missing lock is a defect only if two goroutines use the same object at the same
time. Often the code that shows this is in other packages. Thus, gotcha joins all
the packages that you name, and follows these runs:

- Each request runs a handler. gotcha knows the handlers of `net/http`, gRPC, Gin,
  Echo, Fiber, and fasthttp, and the paths of a Vault plugin.
- A goroutine that waits for events in a loop runs at the same time as the
  requests.
- A library can run a function that you give to it. gotcha reads the source of the library
  to see how: during the call, in a goroutine, or in a goroutine for each event, such as a
  message. Thus gotcha knows the handlers of a DNS server (`miekg/dns`) or the function of a
  timer without a list of these libraries. If the source does not show how the library runs the
  function, there is no proof.

From there, gotcha follows the calls, also through an interface that has only one
implementation in the program. It also follows the object. Two requests share
the server, and thus the store in a field of the server. They do not share a new
object, or an element of a map.

If two such runs lead to the accesses of a finding, for the same object, the
finding is `proven`. Its trigger names the two runs. If callers hold locks in both runs,
gotcha compares the names of these locks. There is no proof if the two runs possibly hold
the same lock, or if a lock has no name, such as one behind a pointer. There is also no proof if one of the accesses comes
after code that can wait, such as an operation on a channel: the channel can be a lock.

The program can make two objects of one type, such as two servers. Then two runs can
use different objects. The object is the same if the code gives one value to both runs, or
if the program has only one place that makes such an object, and runs it one time.
gotcha then knows the object also if the two runs get it through the fields of different
objects.
Otherwise, the finding is `likely`, and an assumption tells this.

gotcha assumes that a handler gets requests if the code gives it to a function that
registers it, such as `http.HandleFunc`. It does not examine if the program serves the
router or the server that has the handler.

Middleware can hold a lock while it calls the next handler. There is then no proof for the
handlers that it gets. If it gets a router, there is no proof for two requests at all. There
is also no proof if the two runs need different values of one field, such as a mode: possibly,
the program never does both. The finding is then `likely`.

A finding of `lock-order-inversion` is `proven` if two runs take the same two locks in
opposite orders. Both locks must be the same, and the two runs must not hold
another common lock. gotcha also proves this for two packages, such as a store that calls a
listener while it holds its lock.

A finding of `self-deadlock` about two read locks is `proven` if a different run can call `Lock` between them: this
call waits for the first read lock, and the second one waits for this call.

For the best result, name all the packages of the program: use `./...`. If you name only a
library or some of the packages, or if a package has an error, other code can have another
type for an interface, or another configuration. A finding that depends on this is `likely`.

#### Support for a finding

Some findings have no proof, but the program gives good evidence. gotcha looks for
two different runs: a request or a goroutine that makes the access, and another one
that changes the data. Each run must get the object through fields, from an object
that it starts with or from a package variable. A program seldom has two such objects of one type. If gotcha
finds two such runs, the program *supports* the finding. The finding stays `likely`,
and its trigger names the two runs.

The program gives no support if the code can put the two runs in an order. These
are examples:

- A caller of the access can hold a lock. This includes a function literal that the
  code gives to another function.
- The code of the access can wait for an event before it.
- One run starts the other and waits for its end.
- Only the last user of the object makes the change.
- The access is in a function that prepares the object, such as `Init` or `Open`.

An atomic change needs less evidence. The author of an atomic operation expects that
other goroutines use the data. Thus gotcha then needs only a run that makes the plain
access. It does not need to know the run that makes the atomic change. A default run does
not report a plain write if all the atomic operations only read the data. It also does not
report accesses in two packages or copies of the complete struct.

A finding without support is `unsupported`. Use `--confidence=unsupported` to see it.

gotcha uses support only for the rules `unlocked-access-outlier`, `protected-data`, and
`mixed-atomic-access`.

### Names of locked functions

Sometimes gotcha does not see all the callers of a method, for example because
the code stores the method in a field. If the name of the method ends in
`Locked`, such as `resetLocked`, gotcha then assumes that the callers hold the
mutex of the receiver. This is the field `mu`, an embedded mutex, or the only
mutex of the struct. gotcha does not use this convention for a type if one of its
`Locked` methods takes that mutex itself.

### Select rules

The flags `--enable` and `--disable` accept a comma-separated list of modules and
rules. If you set `--enable`, only the rules in that list run. The name `all`
selects every rule, with the opt-in rules.

The rules about vulnerabilities, such as `request-in-sql`, are in the module
`security`. The module `leaks` does not select them.

```sh
# Run only the races module.
gotcha --enable=races ./...

# Run only the rules about vulnerabilities.
gotcha --enable=security ./...

# Run all the modules, but not one of the rules.
gotcha --disable=atomic-align-32 ./...

# Run all the modules and one opt-in rule.
gotcha --enable=locks,races,unsafe,leaks,security,shadowed-error ./...

# Run all the modules, and report all the findings of mixed-atomic-access, also those
# that the whole program does not support.
gotcha --enable=locks,races,unsafe,leaks,security,mixed-atomic-access ./...

# Run every rule, with the opt-in rules.
gotcha --enable=all ./...
```

### Tune the locks module

The `locks` module infers the mutex that guards each field. It uses the accesses
to the field that hold a lock. These flags control the inference:

| Flag | Default | Meaning |
| --- | --- | --- |
| `--min-accesses` | `4` | The smallest number of accesses to a field for which a guard is inferred |
| `--dominance-ratio` | `0.75` | The smallest share of the accesses that must hold the same lock |

To analyze `_test.go` files too, set `--include-tests`. This flag applies to all
the modules.

### Select build tags

gotcha analyzes the files that the go command selects for a build. To select the
files that need build tags, set `--tags` to a comma-separated list:

```sh
gotcha --tags=integration,sqlite ./...
```

As for the go command, `--tags` replaces the tags in the environment variable
`GOFLAGS`. Without `--tags`, the tags in `GOFLAGS` apply.

## Accept existing findings

A baseline file records the findings that you accept. Use it to add gotcha to a
project that already has findings.

```sh
# Record the current findings.
gotcha --write-baseline=gotcha-baseline.json ./...

# Report only the findings that are not in the baseline.
gotcha --baseline=gotcha-baseline.json ./...
```

A baseline does not use line numbers. It stays valid when code moves in a file.

### Ignore a finding inline

To suppress a specific finding in source code, add a `//gotcha:ignore` directive
on the line that the finding reports, or in the comment directly above that line:

```go
//gotcha:ignore unlocked-access-outlier read-only after startup
return s.count
```

Use a comma-separated list of rule IDs, or `all`, followed by an optional reason.

### Configuration file

gotcha automatically loads `.gotcha.json` if present in the working directory or
a parent directory (stopping at the Git repository root if inside a repository).
Command-line flags override the corresponding fields from the file; note that
`--enable` does not clear a `disable` list from `.gotcha.json` (pass `--disable=""`
to clear it). Pass `--config=path` to use another file, or `--config=""` to
disable config loading. `gotcha --serve` applies the analysis options and `color` from
`.gotcha.json`, and ignores `baseline`, `format`, and `confidence`. With `--from-json`,
no analysis runs. gotcha then ignores the config file, and rejects package patterns and
all flags other than `--port` and `--color`.

```json
{
  "enable": ["locks", "races", "unsafe"],
  "disable": ["atomic-align-32"],
  "include_tests": true,
  "tags": ["integration"],
  "min_accesses": 4,
  "dominance_ratio": 0.75,
  "confidence": "likely",
  "jobs": 4,
  "baseline": "gotcha-baseline.json",
  "format": "text",
  "color": "auto",
  "cache": true,
  "cache_dir": ".gotcha-cache"
}
```

A relative `baseline` or `cache_dir` path is resolved against the directory containing
the config file. If `cache` is `false`, or if `cache_dir` is `off`, the cache is off. See
[Incremental analysis cache](#incremental-analysis-cache). The flags and the environment
variable `GOTCHA_CACHE` have priority over `cache` and `cache_dir`. `color` has the values of the flag `--color`:
`auto`, `always`, or `never`. `tags` is the list of the build tags for the flag `--tags`; see
[Select build tags](#select-build-tags). `jobs` (or the `--jobs` command-line flag, which overrides the
config file) caps the number of packages analyzed concurrently; it must be 1 or
more and defaults to `GOMAXPROCS`.

### Check only changed files

To analyze all packages (preserving cross-package facts) while reporting only
the findings about modified files, pass `--diff-base` or `--changed-files`. gotcha
reports a finding if its reported line or one of its evidence steps is in a
modified file:

```sh
# Report only findings about files changed since the merge base with origin/main
# (including staged, unstaged, and untracked files in the working tree).
gotcha --diff-base=origin/main ./...

# Report only findings about specific files (comma- or newline-separated paths
# relative to the working directory).
gotcha --changed-files=pkg/a.go,pkg/b.go ./...
```

`--diff-base` runs `git` in the working directory. If `git` finds no merge base, for
example in a shallow clone, gotcha gives a warning and compares the files with the
revision itself. The report can then include files that changed only on the other
branch.

An edit in one file can cause a finding in another file. For example, a new
goroutine can race with code that did not change. The evidence of the finding then
names the changed file, and gotcha reports the finding. The filter looks at files, not
at lines, so the finding can also be older than the edit. To omit such findings, use a
[baseline](#accept-existing-findings). The filter omits a finding if neither its line
nor its evidence is in a changed file, also if an edit caused it.

`--write-baseline` still records all findings regardless of the filter, while
`--export-ui-data` and `--format=sarif` contain only the filtered findings.

### Apply suggested fixes

Pass `--fix` to `gotcha` to apply the mechanical fixes of these rules:
`mixed-atomic-access`, `trim-cutset`, `decimal-file-mode`, `swapped-error-target`,
`wrong-letter-case`, `error-as-json`, and `ignored-tag-option`. A finding has a fix
only if the correction is certain:

```sh
gotcha --fix ./...
```

For `mixed-atomic-access`, gotcha fixes simple addressable reads, single
assignments, and `++`/`--` on exact `int32`, `int64`, `uint32`, `uint64`,
`uintptr`, and `unsafe.Pointer` fields or package variables when `sync/atomic` is
already imported; it skips read-modify-write assignments (`x = x + 1`), and
check-then-set patterns (`if x == 0 { x = 1 }`) still need manual review for
atomicity.

gotcha applies fixes after `--baseline`, `//gotcha:ignore`, `--changed-files`, and
`--diff-base` filtering, and omits fixed findings from the output. With
`--changed-files` or `--diff-base`, `--fix` edits only the selected files. gotcha
parses and formats each changed file with `gofmt` in memory before it writes the
file. It skips generated files (`// Code generated ... DO NOT EDIT.`), cgo files,
and statements with inline comments. You cannot combine `--fix` with
`--write-baseline`.

### Incremental analysis cache

By default, gotcha caches per-package results on disk, keyed by the `gotcha` binary
hash, the effective Go toolchain and target environment (`go env`), the build tags, `go.mod` version, analysis configuration,
and transitive package source hashes. Subsequent runs skip re-analyzing
unchanged packages. Entries are stored under `os.UserCacheDir()/gotcha` (for example
`~/.cache/gotcha` on Linux). If gotcha cannot write to the directory, it does
not store results, and the report is the same.

To select another directory, pass `--cache-dir=path`, set `GOTCHA_CACHE` to the path, or
set `cache_dir` in the [configuration file](#configuration-file). To turn the cache off,
use one of these:

- the flag `--cache=false` or `--cache-dir=off`
- the environment variable `GOTCHA_CACHE=off`
- `"cache": false` in the configuration file

The flags have priority over `GOTCHA_CACHE`, which has priority over the configuration
file. `--cache` turns the cache on again if the variable or the file turns it off. The
flags `--explain` and `--explain-race` always run without the cache.

A run with different rules can use the stored facts of the dependencies again. It
must compute them again if you change the rules of the module `races`, or if a
different set of analyzers runs, for example because you disable a complete module.
gotcha removes the entries that no run used for 7 days. If the cache is then larger than
512 MiB, gotcha removes the least recently used entries until it is not. It removes only
the files that it made. In CI, keep the cache directory between the runs to use the
cache.

### Memory

gotcha collects garbage less often than other Go programs. This makes a run
faster, but it needs more memory. If the memory is not sufficient, set the
environment variable `GOGC=100`, or use a smaller number for `--jobs`.

## Output formats

The flag `--format` selects the output format. The flag `--out` writes the output
to a file.

| Format | Use |
| --- | --- |
| `auto` | The default. It is `pretty` if the output goes to a terminal, and `text` if it goes to a pipe or a file. |
| `pretty` | For a person. It shows the source lines of each evidence step, how to correct the code, and a summary. This format can change between versions. |
| `text` | For editors and scripts. It has one line for each finding, in the form of a compiler message, and one indented line for each evidence step. |
| `json` | The findings and a summary as JSON. |
| `sarif` | SARIF 2.1.0, for code hosts. It contains the suggested fixes. GitHub shows the findings of the module `security` as security alerts. |

The `pretty` format looks like this:

```text
error: data race on total [goroutine-race]
  sum.go:11:9 in Sum
  proven · wrong result in library code

   6 │ go func() {
     │ ~~ 1 goroutine starts
   7 │     for _, v := range values {
   8 │         total += v
     │         ^^^^^ 2 total written in the goroutine
     ⋮
  11 │ return total
     │        ^^^^^ 3 total read after the goroutine starts

  why  The goroutine runs sum.go:8 at the same time as, or after, its starter
       runs sum.go:11.
  fix  Hold one mutex for both accesses, send the value on a channel, or wait
       for the goroutine before the next access.

────────────────────────────────────────────────────────────────────────────────
✖ 1 error in 1 file · 1 proven · 1 package · 0.4s

  tip: "gotcha explain <rule>" describes a rule and how to ignore a finding
```

The errors come after the warnings, so that they are near the summary. Each
finding starts with the defect and its rule, the position, and the
[impact](#impact-of-a-finding). Then it shows the source lines of its evidence
steps:

- The numbers give the order of the events. The lines of one function are in the
  order of the file.
- The sign `⋮` replaces lines that have no step. If a step is a statement such
  as `return`, the output also shows the condition of its block.
- The sign `^` in the color of the severity marks a part of the defect. The sign
  `~` in blue marks a step that gives context.
- If the steps are in more than one function, each function has a heading with
  the line of its first step.
- A line that starts with `↳ through` names the calls that lead to a step.
- If three or more steps in sequence have the same label, the output shows one
  of them, and the lines of the other ones.

The notes below the code tell what to do:

| Note | Meaning |
| --- | --- |
| `why` | The trigger. If more findings of the rule have the same trigger, only the first one shows it. |
| `if` | The assumptions of a `likely` finding |
| `gap` | The first part of the proof that gotcha did not find; see [Impact of a finding](#impact-of-a-finding) |
| `fix` | How to correct the code. For an automatic fix, it shows the change that `--fix` makes. If more findings of the rule have the same general fix, only the first one shows it. |

On a terminal with colors, the file names are links.

The output fits the width of the terminal. If the findings are of more than one
rule, the summary has a table with the number of findings, the severity, and a
description of each rule. The output replaces control characters, and characters
that change the direction of the text, with `�`. Thus the analyzed code cannot
control the terminal.

`gotcha explain` lists the rules. `gotcha explain <rule>` describes one rule,
how to turn it on or off, and how to ignore one finding. This command accepts the
flags `--color` and `-h`.

In the `json` format, a finding has the short `title` that the `pretty` format
shows. An evidence step can have a `kind`: `conflict` for an operation that is
part of the defect, or `call` for a call on the way to the next step.

### Colors

On a terminal, gotcha uses colors and bold text in the `pretty` format, in its
messages, and in the help texts. The flag `--color` selects `auto` (the default),
`always`, or `never`. With `auto`, gotcha uses colors only on a terminal, and
not if the environment variable `NO_COLOR` is set. Standard output and standard
error are independent: a pipe on one of them does not remove the colors from the
other.

During the analysis, gotcha shows a status line on standard error if standard
error is a terminal.

## Browse the results

`gotcha --serve` analyzes the packages and shows the results in a browser. The UI
shows the findings. For each struct, it also shows which accesses hold a lock.

```sh
gotcha --serve ./...
```

The server listens only on `127.0.0.1`. The default port is 8080. Use `--port`
to change it.

You can also save the results and show them later without a new analysis:

```sh
gotcha --export-ui-data=report.json ./...
gotcha --serve --from-json=report.json
```

## Develop

```sh
go build ./cmd/gotcha
go test ./...
```

The tests of `cmd/gotcha` run one at a time. To run them at the same time, use
`cmd/gotcha/testdata/parallel.sh`.

The tests include a check of gotcha on its own source code.

The command has the flags and the output. The package `internal/driver` loads the
packages, runs the analyzers, and has the cache. An analyzer that reads the syntax
trees of a package must have `engine.Syntax` in its requirements, because the
driver frees the trees when no other analyzer needs them.

The rules of the modules `leaks` and `security` are in the subpackages of `internal/leaks`:
`resource`, `errcheck`, `httpserver`, `security`, and `misuse`. These packages do not depend
on each other. Code that two of them need is in `internal/leaks/inspect`. To add a rule,
describe it in `internal/report/rules.go`, and add its check to the table `checks` in
`internal/leaks/analyzer.go`.

### Measure the precision

The file `cmd/gotcha/testdata/precision.json` is a ledger. It contains a review
of each finding that the default rules report in a set of public projects and in
the standard library. The test `TestPrecision` runs gotcha on these projects. It
fails for each finding without a review, and for each reviewed finding that
gotcha does not report.

```sh
# Get some of the projects at their reviewed commits. This needs git and jq.
cmd/gotcha/testdata/corpus.sh /tmp/corpus bbolt nsq tailscale

GOTCHA_CORPUS=/tmp/corpus go test -run 'TestPrecision$' -v -timeout 2h ./cmd/gotcha
```

Without a list of names, the script gets all the projects. They need much disk
space and time.

A finding without a review is one of these:

- The code has the defect. Add the finding to the ledger, and say why.
- The code is correct. Correct the analysis, and add the code to the tests of
  the module. If you cannot correct the analysis, add the finding to the ledger
  with `"wrong": true`.

An entry with `"proven": true` has a finding with the confidence `proven`. The test fails
if this finding loses its proof. It also fails if a finding is `proven` and the ledger
says that the code is correct.

The test `TestProofsOccur` compares the proofs with real runs. It analyzes small servers,
and then runs them with the race detector. Each `proven` finding must be a race or a
deadlock that occurs. A server without one must have no proof. The test `TestPathsOccur` does
the same for defects that need only one run. It looks for a file that stays open, a goroutine
that does not end, a race, a deadlock, or a panic. The two tests have a program with the defect for
each rule that can be `proven`, and a similar program without a proof.

Two tests write more programs. `TestRewrittenPathsOccur` writes each correct program in other ways
that do the same, for example with a negated condition or with a function literal. `TestRepairedPaths`
takes programs with a defect and adds the missing step in many ways, for example in a helper
function or in a deferred call. The tests run each program. If the defect does not occur, gotcha must have no proof.

## License

gotcha is available under the [Apache License 2.0](LICENSE).
