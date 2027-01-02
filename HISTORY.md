# History of the measurements

This file has the results of earlier work, in the order of time. [STATUS.md](STATUS.md) has
the current state and the next tasks.

## First run on unseen projects

Version e690be7 ran with the default rules on 116 popular projects that no earlier version
had seen. For 20 of them, some packages did not load. Each finding of the table was read
in the source:

| Rules | Findings | In correct code |
| --- | --- | --- |
| Races and locks | 59 | 8 (14%) |
| Goroutine leaks | 12 | 0 |
| `http-body-leak` | 69 | 1 (1%) |
| `resource-leak` | 120 | 6 (5%) |

Thus the race and lock rules do not meet the target of 5% on new code, but the leak rules
almost do. Each of the 15 causes got a correction:

- A deferred call in a branch that excludes the `go` statement (lima).
- A function that waits for the end of a goroutine before it starts it again, or a use after
  such a wait (mediamtx, stolon, go2rtc).
- A function that takes the object out of a map first (docker-agent).
- A write behind a pointer, when the read lock protects only the pointer (mongo-go-driver).
- A field that has its value before the only goroutine that reads it starts (river).
- A variable that holds the resource and is compared with nil (chisel, v2rayA,
  dnscrypt-proxy).
- The same question, such as `isTar(path)`, before the resource is opened and at the return
  (cerbos).
- A counted loop that starts the goroutines that use a listener (goim).

Two findings of the kubernetes ledger are no longer reported, and the ledger does not
contain them now. One is a listener in the function `main` of a command. The other is a
file that a loop gives to its worker goroutines. The program uses both until it ends.

The corrected version does not report these findings on new copies of the projects. It
reports all their other findings.

A second first run, with that version, used 137 other projects. The analysis gave a report
for 130 of them:

| Rules | Findings | In correct code | Not certain |
| --- | --- | --- | --- |
| Races and locks | 94 | 7 (7%) | 4 |
| Goroutine leaks | 8 | 0 | 0 |
| `http-body-leak` | 61 | 4 (7%) | 0 |
| `resource-leak` | 69 | 1 (1%) | 0 |
| `missing-signal` (opt-in) | 3 | 3 | 0 |

One project, CLIProxyAPI, has 44 of the race and lock findings: request handlers read the
configuration while other requests replace it. Without that project, 6 of 50 race and lock
findings are in correct code (12%). Thus the race and lock rules do not meet the target yet.
Each cause got a correction:

- An error that more than one call can set, when its value tells whether the resource is
  open (ARTEX, pansou, posting).
- A `sync.Once` of another package that already ran (hey).
- An object that only a local map holds (infracost).
- A method that changes its copy of the receiver (gastown).
- The read side of a connection, when the lock protects only the writes (CLIProxyAPI).
- A goroutine that signals only if there is a channel or a group to signal, or only if the
  starter called `Add` (crush, esbuild, fscan).

`atomic-align-32` gave 99 findings, and 67 of them were in gh-ost for 14 fields. The rule
now gives one finding for each struct, because the layout of the struct is the defect. The
finding names the other fields.

A third first run, with the version after those corrections, used 120 other projects. The
analysis gave a report for 116 of them:

| Rules | Findings | In correct code | Not certain |
| --- | --- | --- | --- |
| Races and locks | 19 | 0 | 1 |
| Goroutine leaks | 1 | 0 | 0 |
| `http-body-leak` | 28 | 0 | 0 |
| `resource-leak` | 63 | 3 (5%) | 0 |
| `atomic-align-32` | 17 | 0 | 0 |
| `append-to-package-slice` (opt-in) | 6 | 3 | 0 |
| `lazy-init-race` (opt-in) | 1 | 0 | 0 |
| `missing-signal` (opt-in) | 1 | 0 | 0 |
| `shutdown-without-wait` (opt-in) | 1 | 0 | 0 |

Thus the race and lock rules meet the target of 5% on this set, but 19 findings are few.
Each cause got a correction:

- A function that closes the complete database, which also closes its prepared statements
  (indicator).
- An append to a package slice that has no spare capacity, or that the function sets
  first (goka, easeprobe, eks-anywhere).

A fourth first run, with the version after those corrections, used 130 other projects. The
analysis gave a report for 129 of them:

| Rules | Findings | In correct code | Not certain |
| --- | --- | --- | --- |
| `request-race` | 63 | 18 (29%) | 0 |
| Other races and locks | 34 | 5 (15%) | 1 |
| Goroutine leaks | 7 | 0 | 0 |
| `http-body-leak` | 38 | 1 (3%) | 0 |
| `resource-leak` | 73 | 0 | 0 |
| `atomic-align-32` | 11 | 0 | 0 |
| `defer-in-loop` | 6 | 0 | 1 |
| Pools and other `unsafe` rules | 6 | 3 | 0 |
| `lazy-init-race` (opt-in) | 8 | 1 | 0 |
| `shutdown-without-wait` (opt-in) | 2 | 0 | 0 |
| `lock-order-inversion`, `missing-signal`, `wait-with-lock` (opt-in) | 3 | 1 | 0 |

Thus the race and lock rules do not meet the target of 5% on this set. One project
(govmomi) has 16 of the 23 wrong findings, and they have one cause. Each cause got a
correction. After them, the affected projects do not have the wrong findings, but only a
new first run can show the new rate. The causes are:

- A function of the package that calls the request handlers with a lock held (govmomi,
  OpenFlux).
- An `io.Writer` that also has a method `ServeHTTP` (monibuca).
- A lock of an object that the data only points to, and a function whose callers hold the
  lock (avalanchego, gcsfuse, UniClipboard).
- A second `RLock` before the second `RUnlock` (go-interview-practice).
- A `select` that sends the pooled object in one case and puts it back in another case (td).
- Memory from `Mmap`, which the garbage collector does not move or free (emp3r0r).
- A helper that gets the method `HEAD` as an argument (overseer).
- A `WaitGroup` that a pointer field holds (kube-router).

A fifth first run, with the version after those corrections, used 130 other projects. The
analysis gave a report for 122 of them:

| Rules | Findings | In correct code | Not certain |
| --- | --- | --- | --- |
| `request-race` | 25 | 4 (16%) | 1 |
| Other races and locks | 27 | 2 (7%) | 1 |
| Goroutine leaks | 5 | 0 | 0 |
| `http-body-leak` | 28 | 0 | 0 |
| `resource-leak` | 59 | 4 (7%) | 1 |
| `atomic-align-32` | 77 | 0 | 0 |
| `defer-in-loop`, `legacy-header` | 2 | 0 | 0 |
| `shutdown-without-wait` (opt-in) | 3 | 1 | 0 |
| `missing-signal`, `write-through-shallow-copy` (opt-in) | 4 | 4 | 0 |
| `lazy-init-race`, `lock-order-inversion` (opt-in) | 2 | 2 | 0 |

The rate of the race and lock rules fell from 24% (23 of 97) to 12% (6 of 52). This is
still more than the target of 5%. One project (gopkg) has 47 of the `atomic-align-32`
findings, in copies of one type. These causes got a correction:

- A response object that is a request handler, and that the code makes for one request.
  The code calls the function that makes it through a table (snapd).
- A goroutine that closes the channel in its own field. The other code changes the field
  only after it receives from the channel (scion).
- A variable that a function literal captures, and that is nil only if no file is open
  (b4, agentmesh, scion).
- A setup function that gives a value to the field that a request sets only if it has no
  value (scion).
- A `WaitGroup` that the code puts in a struct for another function (aistore).
- A context that the code cancels directly after it makes it, to stop a server immediately
  (trickster).

These wrong findings stay:

- `request-race` reports a new object if other requests can later get the same type from a
  map (aistore, 2 findings).
- `unlocked-access-outlier` reports a read in an assertion that always fails (aistore).
- `write-through-shallow-copy` does not know that the original is a private copy (fluid, 2
  findings).
- `lock-order-inversion` does not know that a process has only one of two roles (aistore).

A sixth first run, with the version after those corrections, used 120 other projects. The
analysis gave a report for 114 of them:

| Rules | Findings | In correct code | Not certain |
| --- | --- | --- | --- |
| `request-race` | 11 | 0 | 1 |
| `goroutine-race` | 15 | 12 | 0 |
| Other races and locks | 68 | 10 (15%) | 1 |
| Goroutine leaks | 13 | 0 | 0 |
| `http-body-leak` | 49 | 0 | 0 |
| `resource-leak` | 66 | 0 | 1 |
| `atomic-align-32` | 34 | 0 | 0 |
| `legacy-header` | 3 | 0 | 0 |
| `shutdown-without-wait` (opt-in) | 3 | 0 | 0 |
| `append-to-package-slice` (opt-in) | 3 | 0 | 0 |
| `missing-signal` (opt-in) | 2 | 0 | 0 |
| `lazy-init-race`, `lock-order-inversion` (opt-in) | 2 | 0 | 0 |

The rate of the race and lock rules is 23% (22 of 94). One cause gave 12 of the 22
findings, all in one project (gnark). These causes got a correction:

- A goroutine that waits, and then starts another goroutine that makes the access. The
  check did not see the wait before the inner start (gnark).
- A goroutine that reads a field without the lock, if other code writes the field only
  before the start or after the end of the goroutine (reconya).

These wrong findings stay. They are 9 of the other 81 findings (11%):

- `unlocked-access-outlier` and `unlocked-field-access` do not know that a count of users
  shows that a goroutine has ended (mygo-music, 4 findings).
- `close-send-race` does not know that no goroutine starts if a map is empty (fleet, 2
  findings).
- `write-under-rlock` reports a copy of `database/sql.Rows`. A comment tells that its
  callers do not call it at the same time (seata, 2 findings).
- `map-use-after-unlock` does not know that a flag stops all changes of the map (any-sync).

One project (batt) has 35 findings of one mistake: each method tests a field before it
takes the lock.

A seventh first run, with the version after those corrections, used 130 other projects. The
analysis gave a report for 126 of them:

| Rules | Findings | In correct code | Not certain |
| --- | --- | --- | --- |
| `request-race` | 18 | 1 (6%) | 0 |
| `goroutine-race` | 6 | 1 | 0 |
| Other races and locks | 22 | 1 (5%) | 0 |
| Goroutine leaks | 14 | 0 | 0 |
| `http-body-leak` | 26 | 0 | 0 |
| `resource-leak` | 66 | 2 (3%) | 2 |
| `atomic-align-32`, `readonly-mutation`, `defer-in-loop` | 8 | 0 | 0 |
| `shutdown-without-wait` (opt-in) | 5 | 0 | 0 |
| `missing-signal` (opt-in) | 4 | 0 | 0 |
| `lazy-init-race`, `lock-order-inversion`, `wait-with-lock` (opt-in) | 4 | 0 | 0 |
| `write-through-shallow-copy` (opt-in) | 1 | 0 | 1 |

The rate of the race and lock rules is 7% (3 of 46). These causes got a correction:

- A write that can only occur before the start of the goroutine, because the start sets
  the field that the function tests first (casvisor).
- Two tests of the same field of a local struct. The field does not change, and thus both
  tests have the same result (chihaya, 2 `resource-leak` findings).

These wrong findings stay:

- `request-race` does not know that a status text permits only one run at a time
  (awg-manager).
- `unlocked-field-access` does not know that only the registration of the plugins changes a
  map (k8m).

An eighth first run, with the version after those corrections, used 130 other projects. The
analysis gave a report for 126 of them:

| Rules | Findings | In correct code | Not certain |
| --- | --- | --- | --- |
| `request-race` | 23 | 0 | 0 |
| `goroutine-race` | 8 | 0 | 0 |
| Other races and locks | 27 | 4 (15%) | 0 |
| Goroutine leaks | 1 | 0 | 0 |
| `http-body-leak` | 16 | 1 (6%) | 0 |
| `resource-leak` | 70 | 0 | 0 |
| `atomic-align-32`, `defer-in-loop`, `test-fatal-in-goroutine` | 15 | 0 | 0 |
| `shutdown-without-wait` (opt-in) | 1 | 0 | 0 |
| `lazy-init-race`, `wait-with-lock` (opt-in) | 2 | 0 | 0 |
| `missing-signal` (opt-in) | 1 | 1 | 0 |

The rate of the race and lock rules is 7% (4 of 58). These causes got a correction:

- An object that uses the mutex of another object. The code stores the address of that
  mutex in the object (btcwallet, 2 `write-under-rlock` findings).
- A connection that one goroutine receives from without the lock. The lock is only for the
  goroutines that send (iron-proxy).
- A nil test of a receiver that is always a new object (tegola, `missing-signal`).

These wrong findings stay:

- `unlocked-access-outlier` does not know that a flag stops all changes of a slice
  (btcwallet).
- `http-body-leak` does not know that a transport only makes a response in memory
  (apimachinery).

A ninth first run, with the version after those corrections, used 130 other projects. The
analysis gave a report for 126 of them:

| Rules | Findings | In correct code | Not certain |
| --- | --- | --- | --- |
| `request-race` | 27 | 3 (11%) | 1 |
| `goroutine-race` | 10 | 0 | 0 |
| Other races and locks | 14 | 0 | 1 |
| Goroutine leaks | 2 | 0 | 0 |
| `http-body-leak` | 9 | 0 | 0 |
| `resource-leak` | 35 | 0 | 0 |
| `atomic-align-32`, `defer-in-loop` | 12 | 0 | 0 |
| `shutdown-without-wait` (opt-in) | 2 | 0 | 0 |
| `lazy-init-race`, `lock-order-inversion` (opt-in) | 2 | 0 | 0 |
| `lost-map-entry` (opt-in) | 3 | 1 | 1 |

The rate of the race and lock rules is 6% (3 of 51). The 3 findings have one cause, and it
got a correction: a request starts a goroutine only if a flag shows that no other such
goroutine runs, and only the goroutine clears the flag (LitePan). The writes of such a
goroutine do not race with themselves. They can race with other requests, and
`request-race` still reports this.

This wrong finding stays:

- `lost-map-entry` does not know that only one goroutine calls an exported method
  (ralphex).

A tenth first run, with the version after those corrections, used 140 other projects. The
analysis gave a report for 135 of them:

| Rules | Findings | In correct code | Not certain |
| --- | --- | --- | --- |
| `request-race` | 15 | 0 | 0 |
| `goroutine-race` | 11 | 0 | 0 |
| Other races and locks | 27 | 2 | 1 |
| Goroutine leaks | 5 | 0 | 0 |
| `http-body-leak` | 22 | 0 | 0 |
| `resource-leak` | 56 | 0 | 0 |
| `atomic-align-32`, `defer-in-loop` | 16 | 0 | 0 |
| `pool-put-after-failed-request` (opt-in) | 1 | 0 | 0 |
| `missing-signal` (opt-in) | 1 | 1 | 0 |
| `lost-map-entry` (opt-in) | 4 | 0 | 4 |

The rate of the race and lock rules is 4% (2 of 53). One project gives 13 of the
`request-race` findings (manifold), and one gives 12 of the other findings
(certificate-transparency-go). These correct patterns got a correction:

- The name `sealLocked` refers to the mutex of a parameter, and not to the mutex of the
  receiver (ch-ui). A name also does not show that the callers hold no other lock.
- A `sync.WaitGroup` is in a field that can be nil, and the goroutine calls `Done` only if
  the field is not nil (frostdb).

The run also found a crash. For a slice that is made from itself, such as
`s = append([]int{1}, s...)` in a goroutine, the analysis used all of the stack (go-base,
vigolium). It now stops the search. The table includes the 2 findings from these two
projects.

This wrong finding stays:

- `unlocked-access-outlier` does not know that a flag makes a field constant in a
  demonstration mode (bield).

An eleventh first run, with the version after those corrections and with the resources from
helper functions, used 71 other projects. The analysis gave a report for 63 of them:

| Rules | Findings | In correct code | Not certain |
| --- | --- | --- | --- |
| `request-race` | 4 | 0 | 0 |
| `goroutine-race` | 3 | 0 | 0 |
| Other races and locks | 11 | 1 | 1 |
| `http-body-leak` | 43 | 0 | 0 |
| `resource-leak` | 30 | 2 | 0 |
| `atomic-align-32` | 2 | 0 | 0 |
| `lazy-init-race` (opt-in) | 1 | 0 | 0 |
| `wait-with-lock` (opt-in) | 1 | 0 | 0 |

One project gives 35 of the `http-body-leak` findings (swiftwave). These correct patterns got
a correction:

- A function gets the length of a slice without the lock. No code replaces the slice, and the
  lock protects its elements (tunnel-client).
- A loop gives a file to other code. The loop is over a map literal, and thus always has an
  iteration (uniqush-push).

This wrong finding stays:

- `resource-leak` does not know that a test of a setting and a later test of a field that
  depends on it always agree (tunnel-client).

A twelfth first run, with the version after those corrections and with the helper functions of
other packages, used 190 other projects. The analysis gave a report for 179 of them:

| Rules | Findings | In correct code | Not certain |
| --- | --- | --- | --- |
| `request-race` | 9 | 1 | 0 |
| `goroutine-race` | 6 | 1 | 0 |
| `goroutine-leak` | 8 | 0 | 1 |
| Other races and locks | 16 | 6 | 0 |
| `http-body-leak` | 78 | 2 | 0 |
| `resource-leak` | 80 | 3 | 0 |
| `atomic-align-32` | 12 | 0 | 0 |
| `defer-in-loop` | 2 | 0 | 0 |
| `missing-signal` (opt-in) | 3 | 0 | 0 |
| `lost-map-entry` (opt-in) | 3 | 3 | 0 |
| `lazy-init-race` (opt-in) | 1 | 0 | 0 |
| `shutdown-without-wait` (opt-in) | 1 | 0 | 0 |
| `pool-put-after-failed-request` (opt-in) | 1 | 0 | 0 |
| `lock-order-inversion` (opt-in) | 1 | 1 | 0 |

Three projects give 30 of the `http-body-leak` findings (packwiz, shield, ebpfmanager). These
correct patterns got a correction:

- A type writes to an `io.Writer` with a lock held. The writer is of a different package, and
  thus it does not call the type again (OpenAgentCore).
- A function gets the length of a slice before it takes the lock. No code replaces the slice
  (paho.golang).
- A loop is over an array with atomic elements. It uses only the length of the array, and
  does not copy it (tsubasa, 2 findings).
- One request makes the result of an object, and then closes a channel of the object. A
  second close panics, so no other request makes the result (mnemon).
- A function looks for the entry of a `sync.Map` again under the lock of the store (done-hub,
  queqiao).
- An assertion of the package testify stops a test if a call gave no error (goshs).
- Each iteration of a loop gives a goroutine the address of another element (mobilecli).

These wrong findings stay:

- `protected-data` does not know that a function sets a field only once, before it starts the
  goroutines (EasySNI, 2 findings).
- `resource-leak` does not know that a function refused some values of a setting before it
  opened the file (goshs, 3 findings).
- `lock-order-inversion` reports a copy of `crypto/tls` (howsmyssl). A flag separates the two
  orders, as in mosn.

A thirteenth first run, with the version that also knows the elements of a loop, used 200
other projects. The analysis gave a report for 195 of them:

| Rules | Findings | In correct code | Not certain |
| --- | --- | --- | --- |
| `request-race` | 16 | 0 | 0 |
| `goroutine-race` | 6 | 0 | 0 |
| `goroutine-leak` | 4 | 0 | 0 |
| Other races and locks | 25 | 2 | 0 |
| `http-body-leak` | 19 | 0 | 0 |
| `resource-leak` | 71 | 3 | 0 |
| `atomic-align-32` | 22 | 0 | 0 |
| `defer-in-loop` | 7 | 0 | 0 |
| `shutdown-without-wait` | 1 | 0 | 0 |
| `request-use-after-return` (opt-in) | 2 | 0 | 0 |
| `lost-map-entry` (opt-in) | 2 | 2 | 0 |
| `missing-signal` (opt-in) | 1 | 1 | 0 |
| `wait-with-lock` (opt-in) | 1 | 0 | 0 |
| `use-before-error-check` (opt-in) | 1 | 0 | 0 |

Each wrong finding got a correction:

- A failed `Scan` of the package pgx closes the rows (pg_tileserv).
- A WebSocket library gives the response of the handshake. It has the status 101, and thus
  no body to close (aiwechat-vercel).
- A function opens a file only if its name is not empty, and later tests the name again
  (ccLoad).
- A method of an embedded struct reads only fields that do not change (neru).
- A goroutine reads a map without the lock, and then starts the goroutine that changes it
  (addon-controller).
- The key of a map is a random name, so two goroutines do not use the same key (nodepass, 2
  findings).
- A goroutine calls `Add` for itself, and its starter does not (SimpleBase).

A fourteenth first run, with the three new opt-in rules, used 200 other projects. The analysis
gave a report for 190 of them:

| Rules | Findings | In correct code | Not certain |
| --- | --- | --- | --- |
| `request-race` | 9 | 3 | 1 |
| `goroutine-race` | 3 | 0 | 1 |
| `goroutine-leak` | 5 | 0 | 0 |
| Other races and locks | 30 | 6 | 0 |
| `http-body-leak` | 20 | 0 | 0 |
| `resource-leak` | 120 | 5 | 0 |
| `atomic-align-32` | 11 | 0 | 0 |
| `defer-in-loop` | 5 | 0 | 0 |
| `legacy-header` | 1 | 0 | 0 |
| `use-after-cancel` (opt-in) | 3 | 0 | 0 |
| `use-before-error-check` (opt-in) | 3 | 0 | 0 |
| `lock-order-inversion` (opt-in) | 2 | 0 | 0 |
| `lazy-init-race` (opt-in) | 2 | 2 | 0 |
| `wait-with-lock` (opt-in) | 1 | 0 | 0 |
| `pool-put-after-failed-request` (opt-in) | 1 | 0 | 0 |
| `ended-context` (opt-in) | 1 | 1 | 0 |
| `missing-signal` (opt-in) | 1 | 1 | 0 |

Each wrong finding got a correction, except that of `missing-signal`:

- A method writes only if a parameter is true, and the caller with the read lock gives
  false (eliasdb, 5 findings).
- A function gives an object to one request only. It takes the object from a queue
  (smokedmeat), or sets a flag in the object (prusa-connect, 2 findings).
- The `New` function of a `sync.Pool` returns one shared object (kubectl-explore).
- A check for nil is always false, because the code that makes the object always sets the
  field (sandboxd, smokedmeat).
- A variable that `errors.As` sets has a value only if the open failed (BackPack, 2 findings).
- A flag that only tests set gives an early return (edwood).
- A helper function returns no file, no error, and false (caddy-defender).
- The code stores the address of a variable that holds a listener (mirrorbits).
- A function gets a context that ended, but it only waits for a goroutine a short time more
  (hypeman).
- `missing-signal` does not know a function that stops the program if its argument is an
  error (mongo-tools).

A fifteenth first run used 200 other projects. The analysis gave a report for 194 of them. It
also tested `use-before-error-check` and `reply-after-error` before they became defaults:

| Rules | Findings | In correct code | Not certain |
| --- | --- | --- | --- |
| `request-race` | 13 | 1 | 0 |
| `goroutine-race` | 10 | 1 | 0 |
| `goroutine-leak` | 6 | 0 | 0 |
| Other races and locks | 15 | 3 | 1 |
| `http-body-leak` | 30 | 0 | 0 |
| `resource-leak` | 55 | 2 | 0 |
| `atomic-align-32` | 23 | 0 | 0 |
| `defer-in-loop` | 4 | 0 | 0 |
| `use-before-error-check` | 25 | 0 | 0 |
| `reply-after-error` | 4 | 0 | 0 |
| `shutdown-without-wait` | 1 | 0 | 0 |
| `request-use-after-return` (opt-in) | 4 | 0 | 0 |
| `lost-map-entry` (opt-in) | 3 | 2 | 0 |
| `use-after-cancel`, `missing-signal`, `lazy-init-race` (opt-in) | 3 | 0 | 0 |
| `lock-order-inversion` (opt-in) | 1 | 0 | 1 |

These correct patterns got a correction:

- A method merges a second object into its object. It holds its own lock, and
  `map-use-after-unlock` took this lock for that of the second object (cupdate, 3 findings).
- A method calculates a value only if a number is not larger than zero, and the start of the
  program already did this (resticprofile).
- The close of an AMQP connection in a closure also closes its channels (wait4x).
- The method `Panic` of an entry of logrus does not return (dendrite).

These wrong findings stay:

- `goroutine-race` does not know that a condition holds only in the first iteration of a loop,
  before the start of the first goroutine (virter).
- `lost-map-entry` does not know that a second entry has the same value as the first one, as in
  a cache of clients (fs, terralist).

A sixteenth first run used the next 200 projects. The analysis gave a report for 193 of them:

| Rules | Findings | In correct code | Not certain |
| --- | --- | --- | --- |
| `request-race` | 5 | 0 | 0 |
| `goroutine-race` | 8 | 3 | 0 |
| `goroutine-leak` | 4 | 0 | 0 |
| Other races and locks | 10 | 2 | 0 |
| `http-body-leak` | 29 | 1 | 0 |
| `resource-leak` | 61 | 3 | 0 |
| `atomic-align-32` | 20 | 0 | 0 |
| `defer-in-loop` | 1 | 0 | 0 |
| `use-before-error-check` | 3 | 0 | 0 |
| `reply-after-error` | 6 | 0 | 0 |
| `shutdown-without-wait` | 3 | 0 | 0 |
| `spin-after-done` (opt-in) | 6 | 3 | 1 |
| `write-through-shallow-copy` (opt-in) | 3 | 2 | 0 |
| `lost-map-entry` (opt-in), `busy-wait` | 2 | 2 | 0 |
| `ended-context`, `lock-order-inversion`, `pool-put-after-failed-request` (opt-in) | 3 | 0 | 0 |

These correct patterns got a correction:

- The code stops a timer directly after `time.AfterFunc`, and starts it later with `Reset`
  (nextcloud-spreed-signaling, 2 findings).
- The code gives a local variable a new object only if the variable is nil. It is not nil after
  the start of the goroutines (prebid-server).
- A field that only one event loop writes. The loop never returns, so only one goroutine runs
  it for each object (fail2ban-ui).
- The lock of a connection is only for the writers, and a goroutine closes the connection
  without it (wings).
- No code closes the channel of a ticker or of a timer, so a loop cannot see its close (ro, 3
  findings). The same is true for a channel in a field that only the package can use (readline).
- An empty loop after a read through a constant nil pointer does not run (hyperpb-go).
- The method `CloseDeadline` closes an AMQP connection (wuzapi).
- A test expects an error with package `assert` of testify (n42-gateway, 2 findings).

These wrong findings stay:

- `resource-leak` does not know that a different function closes the connection that owns a
  channel of AMQP (wuzapi).
- `lost-map-entry` does not know that only one goroutine adds entries to the map (gtun).
- `write-through-shallow-copy` does not know that the caller gives each function its own copy of
  a slice (prebid-server, 2 findings).

A seventeenth first run used the next 200 projects. The analysis gave a report for 187 of
them. This table counts the findings of the first version:

| Rules | Findings | In correct code |
| --- | --- | --- |
| `request-race` | 7 | 0 |
| `goroutine-race` | 11 | 1 |
| `goroutine-leak` | 6 | 1 |
| `unlocked-field-access`, `self-deadlock`, `missing-unlock` | 8 | 0 |
| `http-body-leak` | 21 | 1 |
| `resource-leak` | 49 | 0 |
| `atomic-align-32` | 8 | 0 |
| `defer-in-loop` | 3 | 0 |
| `use-before-error-check` | 15 | 0 |
| `reply-after-error` | 3 | 0 |
| `shutdown-without-wait` | 3 | 2 |
| `header-after-reply` | 1 | 0 |
| `mixed-atomic-access` (opt-in) | 4 | 1 |
| `lock-order-inversion`, `wait-with-lock`, `ended-context`, `lost-map-entry`, `missing-signal` (opt-in) | 7 | 0 |

These correct patterns got a correction:

- The function of a timer reads the field that gets the timer. The timer fires after a second or
  more, and the assignment ends long before that (GoModel).
- A function returns early only if a variable holds an error, and this path did not set the
  error (taskq).
- A function writes a field, and then calls the only functions that use the field with atomic
  operations (simdjson-go).
- A method `Shutdown` without a result cannot tell its caller that the wait was not complete. It
  uses the context for something else, such as the logger (llm-d-router, 2 findings).
- A transport in a test runs a function literal, which supplies the response (pinniped).
- A method such as `SetCallback` stores a function before the start of an object, and a
  condition on a started server protects a read (agentsh, nightshift, go-doudou: 8 findings of
  `unlocked-access-outlier`, which reports them only if the user asks for the rule).

With all the rules, `unlocked-access-outlier` has 8 more findings in correct code (GoModel,
llm-d-router, scenarigo, rdpgw, rush). A default run does not report them, because
the whole program does not support them.

An eighteenth first run used 200 other projects, with all the present default rules. The analysis gave a
report for 185 of them. The default rules have 527 findings in 94 projects. The review covered the
findings of the rare rules, and samples of the frequent ones. One example is `unchecked-iteration-error`: it
has 139 findings in 23 projects, and the sample has one finding of each project. The review found
2 findings in correct code:

- `overwritten-element`: a loop stores the same object again under the same key (go-crypto). The rule now
  examines if the key can change. This pattern got a correction.
- `goroutine-race`: a flag and a channel order two accesses (apm-agent-go).

Of the opt-in rules, `atomic-check-then-set` had 3 findings, and all were in correct code: a loop that is
the only user of the flag (yagpdb, 2 findings), and a flag that the code sets because of the result of
the goroutine (prismx). Both patterns got a correction. `lost-field-write` had 7 findings: 4 are real
defects, 1 is not certain (sage-wiki), and 2 had no effect (coca, scoot) and got a correction.

One project (vitess-operator) needed more than 400 seconds and 12 GB. The race analysis examined each
function of a parser for every combination of callbacks. It now examines a function for at most 128
combinations, and the analysis of the project needs 44 seconds. No function of the corpus gets to this
limit.

A nineteenth first run used 200 other projects. The analysis gave a report for 181 of them. The default rules
have 220 findings in 65 projects. The review covered all findings of the rare rules, and samples of the frequent
ones. It found 5 findings in correct code, and all 4 patterns got a correction:

- `header-after-reply`: a proxy restores the headers after a status code of the class 1xx (kamal-proxy).
- `missing-signal`: a `WaitGroup` counts the resources of a pool, and not the goroutines (puddle, 2 findings).
- `missing-signal`: a goroutine gives its signal only after an error, but `http.ListenAndServe` always returns an
  error (think).
- `nil-error-return`: a successful write calls `Flush` only if the writer has this method (grpchan).

1 more finding of `goroutine-race` is not certain: a window that the user closes early (cpak).

A twentieth first run used 200 other projects. The analysis gave a report for 182 of them. The default rules
have 201 findings in 57 projects. The review covered all findings of the rare rules, and samples of the frequent
ones. It found 13 findings in correct code, in 2 projects, and both patterns got a correction:

- `request-race`: 12 findings in one project (show-me-the-story). A function examines a flag and sets it under one
  lock, and only the handler that gets the flag continues. The other 10 findings in this project are real defects:
  these handlers only read the flag.
- `spin-after-done`: a loop does something only for a received `struct{}` value, so the other goroutine sends its
  signal and does not close the channel (zdns).

Of the opt-in rules, `typed-nil-error` had 70 findings in correct code of one project (yarpc-go): the function
`Newf` gives nil only for one code, and the callers give a different constant. `append-after-zeros` had 1 (caddyui):
the empty elements belong to a different list. Both patterns got a correction.

A twenty-first first run used 84 other projects with few dependencies, and only the rules whose findings can be
`proven`. 10 of the projects have packages that do not compile. The review covered all 133 `proven` findings, in 38
projects. 7 were in correct code, all in tests that expect an error. These are 3 patterns, and each got a correction:

- `resource-leak`: an assertion of the package `check`, such as `c.Assert(err, Equals, ErrMiss)`, shows that the call
  failed (chisel, 5 findings).
- `resource-leak`: an SSH login never succeeds if its `HostKeyCallback` always gives an error (sake).
- `resource-leak`: the test continues only if a function such as `isAddrInUse` accepts the error (gonc). The finding is
  now `likely`.

`resource-leak` also knows the connections, clients, and cursors of common packages, such as
gRPC, WebSocket, SSH, AMQP, etcd, and MongoDB. On 24 local projects and 84 projects of the
earlier first runs, these resources gave 31 findings. The rule now knows the correct code of
6 of them: an error that a closure captures (kubernetes, koordinator), the `Close` method of
an embedded interface (nocalhost, rack), and a function that always returns nil (loxilb). Of
the other findings, 1 is in correct code: plik ignores the connection of a call of `Dial`
that always fails.

`resource-leak` also knows the readers that other code opens: a call of a function of a
different package, or of an interface method, that returns an `io.ReadCloser` and an error.
Examples are the log of a container and an object in a store. On 11 local projects and
about 100 projects of the earlier first runs, this gave 28 findings, and none is in correct
code.

`resource-leak` and `http-body-leak` also know a helper function that opens something or
sends a request, and gives the result to its caller. On 15 local projects and 177 projects
of the earlier first runs, this gave 42 findings in 25 projects. 3 were in correct code,
and each got a correction:

- A loop closes each response that does not have the status 200, and the code after the loop
  tests the status again (db-backup, 2 findings). `http-body-leak` now knows that the status
  does not change.
- A loop over a private channel does not end, because no code of the package closes
  the channel (casvisor).

The two rules also know such a function in a different package. On 12 local projects, this
gave 2 more findings, and both are real: a connection in VictoriaMetrics and a response in
tailscale. They also know the objects of S3 and MinIO. On 36 projects of the earlier first
runs that use these stores, this gave 2 findings, and both are real (go-getter, rack).

`resource-leak` also knows the transactions of gorm. The usual defect is `return err` after a failed query, without
`tx.Rollback()`. The rule also knows now that a deferred function with `if r := recover(); r != nil { tx.Rollback() }`
does not end the transaction at a normal return. On 85 projects of code searches, the transactions of gorm gave 22 findings
in 12 projects, and none is in correct code. In one project, each login of an existing user keeps a transaction open.

A rule for a semaphore slot or a `WaitGroup` count that one path does not give back had 1
finding on about 180 local and unseen projects, and it was in correct code. Thus gotcha
does not have this rule.

`shutdown-without-wait` now runs by default. The rule finds a call of `Shutdown` that does
not wait for the active requests or for other work: the context of the call is already done,
or the main function returns first. It has 23 reviewed findings from more than 14 projects: 21 in the
first runs on unseen projects, and 2 in the local corpus (prometheus and tailscale). 1 of
the 23 was in correct code (4%), and that pattern got a correction.

The rules that follow a text of a request, such as `request-in-sql` and `request-in-path`, now know the order of the code. A
check that runs only after the text gets to the statement or to the path cannot refuse the text, so it does not make these
rules silent.

One hundred and nine more rules now also run by default:

- `unchecked-update`: the code ignores the number of changed rows of an UPDATE that takes an amount only if the row has it, as in
  `UPDATE items SET free = free - $1 WHERE id = $2 AND free >= $1`. If the row has less, the statement changes no row and gives
  no error, so the code continues as if it had the amount. The rule uses no names of columns. It compares the arguments: the
  change and the condition must have the same value for the same column. It is thus silent for
  `SET unread = unread - 1 WHERE unread > 0`. It knows the statements of `database/sql`, sqlx, and pgx, and the calls of gorm.
  On 110 projects of code searches, it has 49 findings in 40 projects, all correct. In many of them, the text of the error for
  this call is "insufficient stock", although the call never gives an error for this reason. On 272 ordinary projects with a
  database or a server, it has 1 finding. This finding is wrong: the condition only keeps a counter above 0.
- `request-part-panic`: a handler uses a part of a header or a parameter that the request possibly does not have, as in
  `strings.Split(r.Header.Get("Authorization"), " ")[1]`, `header[7:]`, or `r.URL.Query()["id"][0]`. It also reports
  `body["name"].(string)` for a map that the request fills, and `total / limit` for a number of the request that can be 0. The
  handler then panics, and the client gets no answer instead of a status such as 401. The rule is silent if the code possibly
  examines the text, its length, the number of parts, or the number, and in a function that calls `recover`. It reports the
  header `Authorization` only in a middleware or in a function whose name tells that it examines the login, because a
  middleware normally runs before the other handlers. For a header or a parameter, it is also silent if a function such as
  `CheckJWT(w, r)` gets the request first and the code examines its result.
  On the projects of code searches, the rule has 93 findings in 74 projects, without those for a division. One of them is in
  correct code: the program gives the request to a middleware with a different package first (gogo-garage-opener). The
  division has 88 findings in 37 projects. In none of them does the code compare the number first.
- `missing-secret`: the code compares a login header, or the password of a basic login, with a variable of the environment, as
  in `if r.Header.Get("X-API-Key") != os.Getenv("API_KEY")`, or uses it as the key of a token, as in
  `token.SignedString([]byte(os.Getenv("JWT_SECRET")))`. If the variable is missing, both texts or the key are empty, and each
  client passes. A test showed that golang-jwt v5.4.0 accepts a token with an empty key. The rule is silent if the package
  possibly examines the variable, or if the code refuses an empty text of the request. On the projects of code searches, it
  has 38 findings for a comparison in 27 projects, and 70 findings for a key in 52 projects. A search in the complete projects
  found two of them in correct code: a different package stops the program or refuses each request if the variable is missing.
  The first version selected the variable by its name, such as `API_KEY`. The rule now uses no such names, but only the
  standard headers for a login and the password of a basic login. A scan of 101 projects of a code search then gave 22
  findings for a comparison in 22 projects, and a review of the complete projects showed that all are correct.
- `unchecked-download`: the code saves the body of an HTTP response in a file, but does not examine its status. The file then
  contains the error page of the server. The rule is silent if the function or its callers in the package possibly find an
  incorrect file, for example with a hash or because they extract an archive. On the projects of code searches, it has 57
  findings in 46 projects, and none of the code examines the status.
- `readable-private-key`: the code writes a private key to a file that all users of the computer can read, as in
  `os.WriteFile("key.pem", pem.EncodeToMemory(block), 0o644)`. The rule is silent if the function limits the access in a
  different way, and for a key with a password. On the projects of code searches, it has 41 findings in 36 projects. One of them
  is doubtful, because a database in a container of a test library must read the key.
- `unverified-webhook`: a handler believes a webhook of GitHub, GitLab, or Slack without an examination of the sender, as in
  `payload, _ := io.ReadAll(r.Body); event, err := github.ParseWebHook(github.WebHookType(r), payload)`. Each client can
  then send an event that it made itself. The rule also reports `github.ValidatePayload(r, nil)`, which does not examine the
  signature, and `slackevents.OptionNoVerifyToken()`. It is silent if a name in the package tells about a signature, a
  secret, or a different examination, for a program that forwards the message, and if the code only writes a log message.
  On 144 candidate projects of code searches, it has 26 findings in 25 projects. A manual review found that one of them is
  in correct code: a middleware in a different package examines the signature.
- `constant-oauth-state`: a handler starts an OAuth login with a constant or empty state, as in
  `http.Redirect(w, r, conf.AuthCodeURL("state"), http.StatusFound)`. The callback then cannot know if the same browser
  started the login. An attacker gives a person the address of the callback with a code for the account of the attacker, and
  the person logs in to this account or connects it to their own account. The rule is silent if an option such as
  `oauth2.S256ChallengeOption` connects the login to the browser, for a login that does not start in a handler, and for a
  program that opens a port only for this computer. A scan of public projects that use such a state gave 73 findings in 58
  projects. A review of the code found that at most two of them are in a program for one person.
- `unlimited-image-size`: code decodes an image of a request, and does not read its size first, as in
  `file, _, err := r.FormFile("avatar"); img, _, err := image.Decode(file)`. The decoders of Go get the memory for the
  width and the height in the header before they read the pixels. In a test, a GIF file with 35 bytes, a PNG file with 80
  bytes, and a JPEG file with 132 bytes stopped a server that has 3 GB of memory. A limit for the length of the file does
  not help, and a test of the size after `image.Decode` is too late. The rule is silent if the package calls a function
  `DecodeConfig`, if an unknown function can refuse the file, or if the code reads a number from the bytes. On 46
  candidate projects of code searches and 35 projects with findings of `unlimited-decompression`, it has 39 findings in
  29 projects. A manual review found that all are correct.
- `unlimited-decompression` also knows the files of an upload and the files in a ZIP archive, as in
  `for _, f := range archive.File { rc, _ := f.Open(); data, _ := io.ReadAll(rc) }`. It is silent if the package reads the size
  of the decompressed files. On 75 candidate projects of code searches, it has 36 more findings in 21 projects. A manual
  review found that all are correct.
- `unlimited-decompression`: code decompresses the body of a request and keeps all data in memory, as in
  `zr, err := gzip.NewReader(r.Body); data, err := io.ReadAll(zr)`. In a test, a request with 3 MB became 3 GB and stopped
  the server, also with `http.MaxBytesReader(w, r.Body, 10<<20)`. The rule is silent if the code limits the decompressed
  data, or if the compressed data is possibly shorter than 4 MiB. It also knows the functions that decompress a
  parameter. On 50 candidate projects of code searches, it has 62 findings in 35 projects, for example in telegraf and
  nightingale. A manual review found that all are correct. 28 of them are in nightingale and 3 copies of it.
- `request-sized-memory`: a number of a request is the size of new memory, as in
  `limit, _ := strconv.Atoi(r.URL.Query().Get("limit")); items := make([]Item, 0, limit)`. In a test, a server with this
  code stopped after one request with `limit=4000000000`: the error `runtime: out of memory` is not a panic, so
  `net/http` cannot recover from it. The rule also follows the number into functions of other packages, and it knows
  functions that read the number from the request. It is silent if code before the memory possibly limits the number, also
  with a list of permitted numbers, a map, a tag of a validator, or an unknown function that can refuse it. A test such
  as `if limit <= 0` is not a limit. On 142 candidate projects of code searches, the rule has 61 findings in 19 projects.
  A manual review found that all are in code without a limit. 27 of them are in one project, and 7 are in servers for
  tests. In the reviewed projects, it has 4 more findings: 2 in syncthing are correct, and 2 in minio are in correct code,
  because only a different node of the cluster can send the number. The reviews of the first version found 4 other
  findings that were wrong: 2 with a list of permitted numbers, such as `days != 7 && days != 30`, 1 with a limit
  outside the closure that gets the memory, and 1 with a number from the address of a database. The rule is now silent
  for these.
- `request-as-option`: a text of a request is an argument of `git` or `ssh`, and the program can interpret it as an
  option, as in `exec.Command("git", "show", r.FormValue("commit"))`. Tests with git show that `log`, `show`, `diff`,
  `diff-tree`, `rev-list`, `shortlog`, `reflog`, `format-patch`, `blame`, and `archive` write to the file in
  `--output=<file>`, also if the command then fails. A test with ssh shows that `-oProxyCommand=<program>` as the host
  starts this program. Other commands of git, such as `clone` with a new folder or `fetch` from an HTTPS address, did not
  run a program in the tests, so the rule does not report them. The rule evaluates the list of the arguments, also with
  `append` and through functions such as `git(dir string, args ...string)`. It is silent after `--` and
  `--end-of-options`. On the candidate projects of code searches, it has 20 findings in 9 projects. A manual review found
  that 19 are in code with the defect. 1 finding (5%) is on a line that such a text does not reach, because a different
  command comes first. No finding was about ssh.
- `weak-redirect-check`: the code examines the address of a redirect, but accepts a different website. The usual check
  `strings.HasPrefix(next, "/") && !strings.HasPrefix(next, "//")` accepts `/\evil.example`, and a browser reads the
  backslash as a slash. gotcha runs the code with some addresses, so a correct check gives no finding, also if it looks
  different. The rule follows the address into other functions and packages, and into a field or a cookie that a later
  request reads, as in a login with OAuth. It also examines a check of the host, as in
  `strings.Contains(next, "example.com")`. On the projects of code searches, it has 34 findings in 31 projects, and all
  are correct.
- `weak-origin-check`: a check of the header `Origin` that the website of an attacker can pass.
  `strings.HasPrefix(origin, "http://localhost")` accepts `http://localhost.evil.example`, and
  `strings.HasSuffix(origin, "qq.com")` accepts `https://evilqq.com`. A suffix such as `.vercel.app` accepts the website
  of each person. gotcha makes such an origin from the text in the check, and runs the code with it. On the projects of
  code searches, it has 29 findings in 29 projects, and the origin passes the check in all of them. Some of these
  servers do not permit credentials, so a different website can then read only their public data. The two rules used the
  same 358 projects. 40 of them could not be loaded, and 50 others only in part.
- `client-stops-server`: a goroutine of a server for WebSockets or TCP connections with which one client can stop the
  server for all clients. The goroutine calls `log.Fatal`, `os.Exit`, or `panic` if the connection fails or if a message
  is not correct JSON. Or it panics if a message does not have the expected form, as in `message["room"].(string)` or
  `strings.Split(line, " ")[1]`. The server `net/http` recovers from a panic of a handler, but not from a panic of a
  goroutine that a handler starts. The rule is silent if a function of the goroutine recovers from a panic, if the
  program accepts only one connection, and if the package is also a client of WebSockets. Scans of 405 projects that
  code searches found give 42 findings in 33 projects. gotcha could not load 92 of these projects, and could load 92
  others only in part. Many of the projects are small or are exercises. In 40 findings, one client stops the server for
  the other clients. 2 findings, both in the control program of a benchmark, are not clear, because the author possibly
  wants to stop there. The scans also gave 1 finding in a server for tests. The security rules are now silent for a
  package such as `redistest` that uses `net/http/httptest`.
- `unlimited-message-length`: a server reads a length of 32 or 64 bits from a client and makes a buffer of this size
  without a limit. In a test program, 8 short connections that each send 4 bytes increase the memory of the server to
  2.3 GB. A length of 64 bits causes a panic, which stops the process. The rule examines the direction of each
  comparison, so a minimum length is not a limit. A scan of 117 projects that a code search found gives 28 findings in
  21 projects. gotcha could load 40 of the 117 projects only in part. 27 findings are real defects. Many of these
  projects are exercises, for example a small Kafka server. 1 finding is wrong: a server in a virtual machine that only
  its host can reach through a vsock. The rule is now silent for a vsock. A later step also finds a server that gives
  the connection to a function of a different package in the module, such as `protocol.ReadFrame(conn)`. For a
  constructor, such as `codec.New(conn)`, the server must also call a method that makes the buffer. A scan of 53 other
  projects gives 13 findings in 10 projects, and all are real defects. 11 of them need this step. gotcha could load 9 of
  the 53 projects only in part.
- `reused-request-text`: a handler of fiber keeps a text of the request, as in `users[c.Params("id")] = user`, or uses
  it in a goroutine that can run after the handler returns. fiber uses the memory of the text again for the next
  request. A test with fiber 2.52 shows a map that has the same key two times, and a goroutine with the header of a
  different client. The scans of 59 projects, and later of 62 other projects with fiber, gave 74 findings in 36
  projects. 3 of them were wrong (4%), because two projects set `Immutable` in a different package. For this, a finding
  can now name a setting with which the code is correct (`claim.Setting`), and package reach removes the finding if any
  package of the program makes this setting. The 3 findings are now silent.
- `request-stops-server`: a handler of fiber panics if a request has no correct value, as in
  `strings.Split(c.Get("Authorization"), " ")[1]`, `body["name"].(string)`, or `uuid.MustParse(c.Params("id"))`. fiber
  does not recover from a panic, so one request without the header stops the server. The rule is silent if the program
  has a middleware that recovers. The scans gave 59 findings in 58 projects. 5 of them, in 4 projects, were wrong,
  because a helper or an earlier middleware examines the value. After the corrections, a scan of 42 new projects gave
  22 findings, and none of them is wrong. Approximately 10 of these projects have code from the same tutorial. The rule
  also examines servers of gRPC, which do not recover from a panic either. A handler panics if it uses
  `md["tenant"][0]` without a check, or `req.User.Name` for a message without the field `user`. A scan of 81 projects
  with gRPC gave 36 findings in 28 projects, and none of them is wrong. gotcha
  could not load some packages of 26 of these projects.
- `lost-query-error`: the code ignores the result of a query of gorm, and then examines `db.Error` or `db.RowsAffected`.
  gorm does not change a shared connection, so the error is always nil and the number of rows is always 0. The program thus
  sees each query as successful, for example when it creates a user with a name that exists. The rule is silent if `db` is
  the result of a method such as `Where`, because gorm changes such a value. Candidates of a code search gave 39 different
  findings in 13 projects. 1 finding (2.6%) is wrong: the field of a type `Paginator` holds a query. The rule is now silent
  for such types.
- `ignored-request-error`: a handler ignores the error of a call that reads the request, such as
  `json.NewDecoder(r.Body).Decode(&user)` or `c.Bind(&user)`, and then stores the data. For wrong JSON, the program stores a
  row with empty fields and replies with a success. The rule is silent if the function examines the data, if the struct has
  data before the call, or if the code first finds a different entry with a field of the request. A scan of 117 projects of
  code searches gave 120 findings in 70 projects. 4 findings (3.3%) were in correct code: in 3 of them, a search in the
  database refuses the empty data. The rule is now silent for these 3.
- `lost-update`: a function reads a row with gorm, changes its balance or its stock in the program, and saves the row. Two
  requests at the same time read the same amount, and one change is lost. A scan of 67 projects of code searches gave 114
  findings in 51 projects. 5 findings (4.4%) are wrong: 4 are in transactions of SQLite, where the second write fails, but
  the package does not show the driver, and 1 is in a program that handles one message at a time. A package fact tells
  the rule about the SQLite drivers that a package needs, and the rule is then silent for transactions.
  The rule now also knows the statements of `database/sql`, sqlx, and pgx, as in `SELECT balance FROM accounts WHERE id = $1`
  and `UPDATE accounts SET balance = $1 WHERE id = $2`. It is silent for a transaction with the placeholder `?`, because the
  database is possibly SQLite, and for CockroachDB. For these statements, it has 62 findings in 38 projects. One of them is in
  correct code: a protocol between servers locks the row (2pc-demo).
  The rule first knew only fields with a name such as `Balance` or `Stock`. It now uses no list of names, and reports each number
  that the function reads, changes, and writes. This gave 44 more findings in 16 projects, all correct, such as the number of
  used coupons, the paid amount of an invoice, and the number of failed logins. On 272 ordinary projects, the rule has 1
  finding, which is correct.
- `loose-or`: a query of gorm has a condition and then two alternatives with `Or`. gorm writes no parentheses, so the
  condition does not limit the second alternative. Scans of 31 projects of code searches gave 33 findings in 13 projects,
  all correct. 2 of the projects are copies of each other. In at least 7 projects, a search gives the rows of other companies,
  organizations, or users. The other candidates have a group, as in `Where(db.Where(...).Or(...))`, or no other
  condition, and the rule is silent for them.
- `kept-condition`: two queries of gorm v2 add conditions to one shared query, so the second query also has the condition
  of the first one. Scans of 34 projects of code searches gave 25 findings in 19 projects, all correct. Most of them are
  statistics: a function counts the rows with one status and then the rows with a different status, and the second count
  is always 0. The rule is silent if the two conditions are equal, and for a loop that reads pages with `id > ?`.
- `request-token-in-log`: a server writes the header `Authorization` of a request to its log. A scan of 36 projects of a
  code search gave 21 findings in 16 projects, all correct. Most of them are a `fmt.Println(tokenString)` in the function
  that checks the token. The rule is silent after an error or a check that failed, because the token is then possibly not
  valid. The rule also finds a message with all the headers, if the package reads a login from a request. A scan of 54
  other projects gave 12 findings in 10 projects, all correct.
- `public-profiler`: a package imports `net/http/pprof` and has handlers for clients on `http.DefaultServeMux`, so each
  client can use the profiler. A scan of 113 projects of a code search gave 36 findings in 33 projects, for example in
  the agent of argo-cd and in kube-dns, which starts the profiler on localhost on purpose. All these servers have the
  profiler at a public address. 5 projects have the same file of argo-cd, and approximately 7 are lessons.
- `ignored-hash-error`: the code ignores the error of `bcrypt.GenerateFromPassword`, so a password with more than 72
  bytes gets an empty hash. A scan of 103 projects of a code search gave 31 findings in 22 projects. 1 was wrong: the
  password was a constant default value. This pattern got a correction. The rule now also knows the functions that give
  the hash with the error, such as `utils.HashPassword`, also in other packages. A scan of 81 projects with such
  functions gave 28 findings in 18 projects. 4 were wrong: code that fills a new database with constants, and code that
  compares the hash with an empty text. These patterns got a correction.
- `token-in-log`: a function signs a JSON web token, gives it to its caller or to the client, and also prints it. A scan
  of 75 projects of a code search gave 44 findings in 40 projects. 1 of them is a small demonstration. The rule is silent
  for a command that only prints the token, and after an error, because the token is then empty.
- `timing-mac-compare`: the code compares a message authentication code with `==` or `bytes.Equal`, and not with
  `hmac.Equal`. The first scan gave 37 findings in 23 projects, but about 5 of 33 reviewed statements were in code whose
  time an attacker cannot measure, for example in a tool that searches a key offline. The rule now needs a function
  whose name shows the check of a client, such as `VerifySignature`, a header of a request, a field with a name such as
  `Signature`, or a parameter with a name such as `header`. Before the last two were added, a scan of 130 unseen
  projects then gave 74 findings in 69 projects. 2 of them were in copies of one server for tests, and the rule is now
  silent there. In 2 others, it is doubtful that an attacker can use the time. The rule is also silent if the code
  calculated both values, and if the key has the name of a salt.
- `served-env-file`: a server gives all files of its working folder to its clients, and the program reads its secrets
  from the file `.env` there. Two code searches and scans gave findings in 174 projects, and in each of them a client
  can get the file. 147 of these projects are solutions of one course, so only 27 are independent. The first versions
  also had wrong findings. The standard library sees no wildcard in `/app/*` (13 projects of the course), chi serves
  only one path for the route `/` (go-ccvalidator), and some servers get requests only from the same computer. All
  three patterns got a correction.
- `unchecked-token`: a middleware, or a function such as `ValidateToken`, ignores the error of `jwt.Parse`. The parser
  gives the claims also if the signature is wrong, so the function accepts a forged token. Three code searches and
  scans gave 20 findings in 20 projects, and each of them accepts a forged token. Two of the projects have the same
  code. The first version also reported a middleware that refuses no request, because a gateway checked the token
  (morgans), and code that read an expired token again after a check. Both patterns got a correction. The rule ignores
  other functions, because a handler can read a token that a middleware checked before.
- `target-without-pointer`: a call such as `rows.Scan(id)` or `db.First(user, id)` gets a value and not a pointer, so
  it always fails. In all scans of unseen projects, the rule had 17 findings in 14 projects. A code search for this
  mistake gave 34 more findings in 27 projects. All of them are real. The rule now also knows the MongoDB driver,
  `sqlx`, the old GORM, and version 5 of Echo.
- `wrong-token-time`: the end of a JSON web token is not a number of seconds, as in `"exp":
  time.Now().Add(d).UnixMilli()`. Such a token is valid for thousands of years. A code search gave 26 findings in 23
  projects. 4 of them were in correct code, because the API of Zhipu AI needs milliseconds, and that pattern got a
  correction. The other 22 are real. The rule is silent if the package also reads the end of a token.
- `mixed-time-units`: two times have different units. The rule now also examines the age of a cookie, which is a
  number of seconds: `MaxAge: int(24 * time.Hour)` is a number of nanoseconds. A code search gave 35 findings in 24
  projects, and the reviewed ones were all real. All of them are ages of cookies. The other forms, such as a sum of
  `Unix` and `UnixMilli`, gave no findings in the scans so far, thus also no wrong ones.
- `insecure-none-cookie`: a cookie has `SameSite=None`, but not `Secure`, so a browser discards it. A code search gave
  30 findings in 20 projects, and the reviewed ones were all real. Most of them use two calls of gin:
  `c.SetSameSite(http.SameSiteNoneMode)`, and `c.SetCookie` with `false` for `Secure`. The rule does not examine the
  cookies of fiber, because fasthttp makes such a cookie secure.
- `archive-path-escape`: the code extracts a file of a zip or tar archive to a path with the name from the archive.
  The rule is silent if the code possibly examines the name or the path. On the candidate projects of a code search,
  it has 106 findings in 92 projects. A review of one finding for each project found no examination of the name in any
  of them. Two projects tell in a comment that their archive comes from a trusted source.
  The rule also reports a link whose target comes from the archive, as in `os.Symlink(header.Linkname, path)`. A later file of
  the archive can then have a path through this link. This part has 21 findings in 18 projects, and none of them examines the
  target.
  The rule is opt-in since 2026-12-29. In 200 unseen projects, a default run gave 6 findings of this rule in 4 projects, and 5 of them are
  wrong: the archive comes from a trusted source, such as the vendor of a tool. gotcha cannot know this. The reviewed projects have no finding
  of the rule.
- `constant-token-key`: the key that signs or examines a token or a session cookie is a constant in the source code.
  The rule is silent if other code can change the variable of the key, and in code for tests. On the candidate
  projects of code searches, it has 109 findings in 91 projects, and in each one the source code contains the key.
  Some of these projects are examples. Two earlier findings were in code for tests, and the rule got a correction.
- `request-in-command`: a text of a request becomes a part of a command for a shell, as in `exec.Command("sh", "-c",
  "ping -c 1 "+host)`. The rule is silent if the code possibly examines the text, and if the client selects the
  program on purpose, as in a web shell. On the candidate projects of a code search, it has 24 findings in 12
  projects, and in each one a client can add a command. 5 of these projects contain the defect on purpose, as an
  example. The three rules about a text of a request (SQL, path, and command) also know the fields of a struct that a
  request fills. In the same scan this gave 8 new findings for paths and 6 for SQL, and all are correct. The rule
  later learned to follow a text into other functions, also into a function that runs each command, as in `run("ping "
  + host)`. The same scan as for `request-in-path` gave 1 finding of this type, a correct one, where the text goes
  through three functions.
  The rule later also learned the shells on a different computer and in a container: a session of
  `golang.org/x/crypto/ssh`, `exec.Command("ssh", host, "ls "+dir)`, and `docker exec web sh -c`. It also evaluates a
  list of arguments that the code makes with `append`. In 173 candidate projects of code searches (158 loaded), this
  gives 18 new findings in 7 projects, and in each one a client can add a command.
- `count-after-offset`: a count of gorm keeps the offset of a page, as in
  `db.Offset(offset).Limit(10).Find(&users).Count(&total)`. A test with SQLite shows two results from the second page
  on. The total is 0 in gorm v2 (`gorm.io/gorm`), and the count gives an error in gorm v1 (`github.com/jinzhu/gorm`).
  In v2, two statements that use one query variable can also have this defect. The rule is silent after `Offset(-1)`,
  for a query from `Session`, for a query with a group, and if nothing reads the total before a later statement
  replaces it. On the candidate projects of a code search, it has 202 findings in 34 projects. A review of 135
  findings from all 34 projects found a wrong total in each one. The other 67 findings are in generated code of one
  project (goshop), and the code has the same pattern.
- `request-in-path`: a text of a request becomes a part of the path of a file after a folder, as in
  `os.Open(filepath.Join(dir, r.FormValue("name")))`. The rule is silent if the code possibly examines the text or the
  path. It is also silent for a path without a folder, because a file manager can open each file on purpose. The first
  version reported a server whose client also selects the folder (LimulusGraph), so the rule is now silent for this
  pattern. On the candidate projects of a code search, the corrected rule has 29 findings in 22 projects, and in each
  one a client can leave the folder. 3 of these projects contain the defect on purpose, as an example for security
  tools. The rule later learned to follow a text into other functions, as in `files.Open(c.Query("name"))`. A scan of
  110 projects gave 5 findings of this type in 2 projects, and all are correct.
  The rule later also learned the parameters of a route that can contain `../`. A test with real servers shows that
  `GET /f/..%2F..%2Fetc%2Fpasswd` gives `r.PathValue("name")` the text `../../etc/passwd`, and that a wildcard route of
  chi, echo, fiber, gin, and httprouter gives `../` to the handler. `http.ServeFile` refuses such a request, so the rule
  is silent for it. In 809 projects of code searches (117 could not be loaded), the rule has 30 findings in 20 projects,
  most of them with a parameter of a route, and all are correct.
- `request-in-sql`: a text of a request becomes a part of an SQL statement, as in `db.First(&user, c.Param("id"))`. A
  test with gorm v1.31.2 shows that the text `1 OR 1=1` gives `WHERE 1 OR 1=1`, and that a UUID gives incorrect SQL.
  The rule is silent if the code gives the text to a function that it does not know, or compares it with a different
  text. It does not know the packages gorilla/mux and chi, because their routes can limit the form of the text. On 45
  candidate projects of a code search, the rule has 246 findings in 31 projects. A script compared the code before
  each finding with the usual forms of a check, and 28 findings with such a form or an unusual call got a manual
  review. In no case does the code examine the text. The rule later learned to follow a text into other functions, as
  in `store.Find(c.Param("id"))`, also in other packages. A scan of 90 projects gave 54 findings of this type in 9
  projects, with 49 different statements. A review of the statements found no wrong report.
- `ignored-zero-field`: an update or a condition of gorm gets a struct with an explicit zero value, such as
  `db.Model(&user).Updates(User{Active: false})`. gorm ignores this field. A test with gorm v1.31.2 shows that the
  update then sends no SQL, and that a query has no condition. The rule is silent if `Select` names the fields, if a
  different function gets the struct first, and if the value is not a constant. On the candidate projects of a code
  search, without projects whose name shows that they are tutorials, the rule has 46 findings in 27 projects. 2 of
  them (4%) are in code that shows this behavior of gorm on purpose. In the others, a condition or an update is lost.
  For example, a login service accepts expired sessions, and a public search also finds private lists.
- `wrong-address`: a call gets an address that it always refuses, such as `http.Get("localhost:8080")` without a
  scheme, `net.Dial("udp", "8.8.8.8")` without a port, or `http.ListenAndServe("8080", nil)` without a colon. In
  tailscale, the first version reported an `http.Server` whose field `Addr` has a URL, but the server gets its
  listener from a different function. The rule now examines this field only if the code calls `ListenAndServe` on the
  server. On the candidate projects of a code search, the rule has 23 findings in 22 projects, and all are real
  defects.
- `use-before-error-check`: the code uses a response, a connection, or a similar value before
  it examines the error, or ignores the error. The rule also knows a function that gives nil
  with each error. It has 55 reviewed findings from 21 projects, and all are real defects: 25 in
  the first runs before the promotion, 25 in the fifteenth first run, 3 in the sixteenth one,
  and 1 each in consul and tailscale.
- `reply-after-error`: a handler sends an error, and then continues, because a return
  statement is missing. On 362 projects of the earlier first runs that contain a handler or a
  similar pattern, 302 gave a complete report. With the finding in tailscale and
  10 findings in the fifteenth and sixteenth first runs, the rule has 31 reviewed findings from
  20 projects, and all are real defects. Examples are a handler of
  tailscale that changes the preferences after it sends the status 501, and a handler of
  dst-admin-go that completes the first setup after it refuses the request.
- `header-after-reply`: a handler sets a header, a cookie, or the status code after it sent
  the response. On 152 projects of the earlier first runs that contain a similar pattern, on the
  local corpus, and in the seventeenth first run, the present version has more than 30
  findings from more than 20 projects, and all are real defects. Examples are a handler of
  consul and two of VictoriaMetrics that set the content type after the call of `WriteHeader`.
- `unchecked-iteration-error`: a loop such as `for rows.Next()` has no check of `rows.Err()` after
  it, so a failure looks like the end of the data. In the earlier first runs, 1 of 4 such loops
  has no check. On 37 of these projects, the rule has about 580 findings. All of a sample of about 40
  findings from 12 projects are real defects. The local corpus has 14 findings, and 1 is in correct
  code (prometheus). Examples are 4 storage backends of vault, whose method `List` can return a
  part of the keys as if it was the complete list. The rule also knows a `bufio.Scanner` that reads the
  output of a command, or the body of a response. It does not report other scanners, such
  as those of files, because the lines of many files, such as those in `/proc`, are always short.
- `unchecked-commit-error`: the code ignores the error of the commit of a transaction. On 124
  projects of the earlier first runs, it has 24 findings from 8 projects, and all ignore a real
  error. One of them is harmless, because the transaction changed no data. Examples are the
  handlers of done-hub and clickvisual, which report a success after a lost commit. A type is a
  transaction only if it also has the method `Rollback` or `Discard`. A writer with
  `Commit` and `Abort`, such as that of a cache (stargz-snapshotter), is not a transaction. The
  local corpus has no finding.
- `stale-error-check`: the code ignores the error of a call, and then examines an older error,
  which is always nil. On 134 projects of the earlier first runs that contain a similar pattern, and on
  the local corpus, it has 27 findings from 13 projects, and all are real defects. Examples are the
  reload of the configuration of consul, and 5 reads of grafeas that ignore the error of
  `json.Unmarshal`.
- `nil-error-return`: a function finds a failure and returns an error that is always nil. On the
  same projects, it has 51 findings from 26 projects, and all are real defects. 18 of them
  have the same cause in updatecli. The generated code of old versions of go-bindata has this
  defect too. Examples are the credentials file of a leaf node of nats-server and the DNS server
  of consul. The rule also knows functions such as `errors.Wrap` of `github.com/pkg/errors`, which
  give nil for a nil error. It now also reports one condition that examines both, as in
  `if err != nil || resp.StatusCode != 200 { return nil, err }`. With this form, the rule has 80
  more findings from 42 projects of a code search, and 2 in kubernetes. 1 is in correct code: a
  function of astonish returns nil if it finds no entry. Some of these projects are forks and have
  the same defect.
- `nil-error-use`: the code describes a failure with an error that is nil. A call of `err.Error()`
  then panics, and a message contains `%!w(<nil>)` or `<nil>` in place of the cause. The rule has
  22 findings from 21 projects of a code search, and 19 in 9 of the reviewed projects. All are
  true, but the condition of one (userstyles.world) cannot occur in practice. In 17 of the 41, only
  the text of the message is wrong. Two calls in consul and the
  authentication of radius and michman can panic. In tailscale, bbolt, syncthing, and vault, the
  log gets the wrong variable, and the real cause is lost. The first version also reported
  conditions that are only a second check for the same failure, such as
  `if err != nil || !token.Valid`. A JWT library always gives an error for a token that is not
  valid. A code search gave 47 such findings, all in correct code. The rule now ignores
  the check of such a token. If one `if` examines the error and a second condition, the second
  condition must be one that can be true with a nil error: a wrong status, a different error, or a
  failed type assertion. For a call of `err.Error()`, an empty result is sufficient too. The rules
  `nil-error-use` and `nil-error-return` ignore the status of a client that examines the status
  itself, such as `github.Response`.
- `use-after-error`: the code examines the error of a call and still uses the nil result. It logs
  the error and continues, or it examines only one error, as in
  `if os.IsNotExist(err) { return false }` and then `return !info.IsDir()`. `os.Stat` can also fail
  because a permission is missing, and the call of `IsDir` then panics. The rule has 138 findings
  from 111 of the first 131 projects of a code search, and 14 in 8 of the reviewed projects. All
  are true, but the failure in one of them (`NewClient` of minio) is not probable. Most findings
  of the code search are copies of one function, `fileExists`. The
  first version also had 4 findings in correct code (kubernetes, moby 2, vault): a helper of a
  test that stops for the error, and a second check of the same error. Both patterns got a
  correction. Examples of real defects are the kubelet, the pipe of the test program of tailscale,
  and the notification of nsqadmin.
- `missing-truncate`: `os.OpenFile` opens a file with `O_CREATE` and without `O_TRUNC`, and the
  function writes it from the start. If the old content is longer, its end stays in the file. The
  rule has 10 findings in 6 projects of the earlier first runs (indigo, apko, yo, mq-container,
  kubegems, onex), and 21 in 19 projects of a code search. Copies of one project count one time.
  All are real defects. The first version also reported files that are always new: a name from the
  time, from random data, or from the content (duffett, Sound, gylib), and a new folder in a field
  (vault, coreos-assembler). Both patterns got a correction. The reviewed projects have no finding.
- `deferred-nil-error`: a defer statement gives an error variable to the call before the code assigns
  the error, so the call always gets nil. On 126 projects of a code search, the rule has 206 findings in 55
  projects. The review covered up to 3 findings of each project, and all are real defects. Examples are:
  a span that never records the failure (datadog-agent, highlight, pocket-id, go-mysql-server), a
  transaction that commits after an error (ufa_shared), a rollback that never runs (OCR), a cancel cause
  that is lost (tidb), and a `CloseWithError` that tells the reader that the data is complete
  (clickhouse-go, honeytrap). The reviewed projects have 12 more findings, and all are real defects: the
  trace of minio shows each failed FTP and SFTP request as a success, a compaction of badger does not see that
  it could not build a table, and vault does not give the error of a rollback to the code that waits. 3 of the projects are lessons that show this behavior on purpose. The projects
  are the result of a search for this pattern, so their number says nothing about how often it occurs.
- `lost-field-write`: code writes a field of a copy, and no code reads the field after that. The copy is the
  variable of a range loop, the result of a map lookup, or a receiver that is not a pointer. The rule has 26
  findings in 18 projects: 7 in the reviewed projects, and 19 in unseen projects. 25 are real defects, and 1 is
  not certain (sage-wiki). In casdoor (and a copy of it), YardPass, KubeFATE, and ChefConnect, a loop hides the
  passwords or their hashes in copies only, so the server returns them. In SamoeKrNaz, 6 loops remove unsafe
  HTML from copies only. The kubelet does not record that it relabeled a volume, minio does not
  change the tag of a request, and `InternStrings` of VictoriaMetrics has no effect. The first version also
  reported a write of the same value (coca) and a write of an empty slice (scoot). Both patterns got a
  correction.
- `trim-cutset`: code gives a prefix or a suffix to `strings.TrimRight` or `strings.TrimLeft`, but these
  functions remove a set of characters. The rule has 25 findings in 18 projects of a code search, and all give a
  wrong result for some names: `strings.TrimRight(name, ".git")` changes `digit.git` to `d`. The reviewed
  projects have no finding.
- `lost-result`: code calls a function that only makes a new value, and drops the value. A code search gave 28
  projects with a similar pattern, and the rule has 18 real defects in 6 of them. All are logs that the
  code never writes: `WithError` of logrus without a level, or an event of zerolog without `Msg`. Later runs
  gave 7 more real defects in 2 projects: infra does not write the errors of a commit to its log, and focalboard
  drops conditions and a limit of its database queries, because a query of squirrel does not change. The rule also finds
  a change of the map that `URL.Query` gives, which has no effect on the URL (a test helper of vault). A search of
  public code for this pattern gave 139 findings in 85 projects, all real (telegraf, golang/build, yig). Some projects contain copies of the same
  code. The first
  version also reported code that only keeps imports in use, and a parameter that no code reads
  (noitastats). Both patterns got a correction, and also a method that changes an event which the code writes later
  (traefik), and a list that is only unused code (vault). The compiler or `go vet` finds most of the
  other examples, such as a dropped result of `append` or `fmt.Errorf`.
- `time-layout`: a layout of the package `time` has a wrong element. On candidates of a code search, the rule has
  49 findings in 34 projects. 48 are real defects: most use `03` for the hour without `PM`, so 15:00 becomes 03:00.
  Examples are doctl, avd-generator, and the data that terraform-provider-ucloud gives to its user. 1 is an
  example of a book that shows the result on purpose. The reviewed projects have no finding.
- `swapped-error-target`: code calls `errors.Is` with its arguments in the wrong order. On candidates of a code
  search, the rule has 268 findings in 56 projects, and all that the review covered (2 of each project) are real
  defects. Most of them are `errors.Is(sql.ErrNoRows, err)`. The call is correct only while no code adds a text to
  the error. The reviewed projects have no finding.
- `random-misses-last`: code gets a random index with `rand.Intn(len(list)-1)`. On candidates of a code search, the
  rule has 41 findings in 33 projects, and all are real defects: the code never selects the last element. For a
  list with one element the call panics, for example for a pool with one connection (stellar-gateway). The rule
  ignores a list that comes from `strings.Split`, because its last element is often empty.
- `unitless-duration`: code gives a number without a unit, or in a different unit, to a function or a field of
  the standard library that needs a duration. On candidates of code searches, the rule has 136 findings in
  116 projects. 1 is deliberate and has a comment that says so (rancher), and all others are real defects. Most of them are an HTTP client whose requests always fail
  (`http.Client{Timeout: 30}`), or a server that does not wait at its shutdown
  (`context.WithTimeout(ctx, 5)`). The reviewed projects have 1 finding: a test of kubernetes waits 5
  nanoseconds and not 5 seconds. The first version also reported a number with its own type (traefik). This
  pattern got a correction.
- `removal-in-loop`: a loop removes the current element from the slice that it reads, and continues with
  the next index. It then does not examine the next element, and a later removal can panic. The rule has 21
  reviewed findings from about 15 projects of two code searches and the local corpus, and all are real defects. Examples
  are `sortImports` of golang.org/x/tools, convox, rack, and moby: for a plugin with two mounts below `/dev/`, the
  loop can keep a mount twice, or panic. The first version also reported a loop that looks for one fixed name
  (excelize, tiup). This pattern got a correction.
- `index-past-check`: a constant index is not less than the length that the code examined, as in `args[2]` after
  `if len(args) < 2 { return }`, or an index can be equal to the length. The rule has 50 reviewed findings from 24
  projects of the first runs, a code search, and the local corpus, and all are real defects. Most of them are the check
  `if i > len(list) { return }` before `list[i]`, for example in gosnowflake, qri-io/jsonschema, dedis/onet, and
  powerpipe. The reviewed projects have 2, in a test helper of pebble and in a test program of moby. The first version also reported groups of a
  regular expression, lists that a loop shortens, and checks that exclude one length at a time. These patterns got a
  correction.
  The rule also knows the constant limits of a slice expression, as in `key[:10]`, and the numbers that `encoding/binary`
  reads. In 288 projects (271 loaded, 83 of them only in part), this gives 5 new findings: 3 are real, 2 are minor, and none
  is wrong. The first version also reported 6 places after a check that some bytes are not empty, for example a counter in a
  store of the program. Such a check only asks if there is a value, so it does not count. Two other forms have no finding in
  these projects, and the rule does not know them: a function that reads more bytes than its caller examined, and an
  examination that comes after the use.
- `append-after-zeros`: a loop appends to a slice that `make` filled with empty elements. The rule has 21 reviewed
  findings, and all are real defects. They are in the first runs and in a code search, for example in bitfinex-api-go,
  go-ycsb, src-cli, datadog-api-client-go, KAI-Scheduler, pbf, and teledock. The reviewed projects have 1: kubernetes
  compares each topology of a storage class with empty ones first.
- `closed-result`: a function returns a file, a connection, the rows of a database, or a reader of one of them, and a
  deferred call closes this object. A code search has about 100 projects with a similar text. The rule has 21 findings in 20
  of them, and all are real defects. 7 of them come from one template of the OpenAPI generator. The first version also
  reported functions that make a file and return it, although the callers need only its name. The rule now needs
  a caller that uses the content of such a file. The reviewed projects and about 500 unseen projects have no finding.
- `unchecked-walk-error`: a function for `filepath.Walk` uses the file information before it examines the error. It
  panics if the directory does not exist, or if a different program removes a file during the walk. The rule has 22
  reviewed findings in 17 projects, and all are real defects, for example in hugo, go-dockerclient, licensei, php-parser,
  and Suno-API. Most of them are from the first runs. The reviewed projects have 3, in badger and hugo.
- `nil-result-use`: a function gives nil and no error if it finds nothing, and the caller examines only the error. The
  caller then panics. The rule knows the functions of other packages too. The local corpus has 17 findings, and all are
  real defects. For example, `RecoveryConfig` of vault finds an old configuration, but keeps it in an inner variable, and
  then uses the outer one, which is nil. The operator of tailscale panics while a ProxyClass is not ready. More findings were
  in correct code: for example, vault calls `PhysicalSealConfigs` only if there is a configuration. The rule now ignores a function that
  gives two results of the same type. The first version also reported
  results that depend only on the arguments, and test helpers. These patterns got a correction. The 200 projects of the
  twentieth first run and some candidates of a code search have 6 findings. 2 are real defects, in go-bigip and in
  go-fsimpl, which reads a missing key of consul. 4 were in correct code (tyk, outrig, and go-fsimpl). A function with two
  errors, and a check of a copied configuration, got a correction. The later first runs
  have about 12 more real defects. 1 finding in correct code stays (go-fsimpl). In crypto/tls, the called function
  sets a field of its argument if it gives a value, and the caller examines this field. This pattern got a correction.
- `fresh-error-compare`: a comparison with a new error, such as `err == errors.New("not found")`, gives
  the same result for each error. The corpus has no finding. On 100 candidate projects of a code search, the rule has 109
  findings in 52 projects. 107 are real defects: for example, a server gives the status 500 and not 404. 2 are in an
  experiment that prints the result of the comparison (go_noodling), and this pattern got a correction.
- `swapped-arguments`: a call such as `strings.Split(",", text)` with its two text arguments in the
  wrong order. The corpus has no finding. On 63 candidate projects of a code search, the rule has 22 real defects in more
  than 20 projects, not including copies. For example, apm-server searches in an index with the name `,`, and gogrok
  loses a header. 1 linter (go-critic) and its copies have examples of this defect on purpose. The rule also reports
  `bcrypt.CompareHashAndPassword(password, hash)` if the names of the variables show the wrong order (Inventory-Management).
  It also reports `strconv.ParseInt(text, 64, 10)`, which always fails.
- `decimal-file-mode`: code gives a decimal number as a file mode, as in `os.WriteFile(name, data, 644)`. On
  candidates of a code search, the rule has 16 findings in 15 projects, and 2 more in the twentieth first run (TeamsACS). All are real
  defects. Later first runs gave 2 more (kobowriter and anki-helper).
- `busy-wait`: a loop waits for a different goroutine and does not pause, for example because
  the `default` case of a `select` statement is empty. On about 270 projects of the earlier first
  runs, it has 7 findings in 3 projects, and all are real defects: 5 in murex, and 1 each in lark
  and vcfanno. A code search gave 1 more real defect (mediabrowser), and 1 finding in correct
  code (colab-fleet): a loop that stops when no channel has a value. Later searches gave 2 more real defects
  (sana, artifactsmmo). Two more patterns got a correction: a loop that takes the values which the channel has
  (go-docappender), and a loop that makes space in a channel before it sends again (nats-server). The
  twenty-fifth first run gave 4 real defects in 3 projects (elide, neptune, and a course of ruang-guru). It also had 2
  functions with only `for {}`: an exercise, and a CPU load on purpose (grenade). This pattern got a correction.
- `wait-before-receive`: `Wait` waits for goroutines that send to a channel without room for all their
  values, and the code receives only after `Wait`. On about 220 projects of a code search, the first
  version had 20 findings, and 15 are real defects (for example kiali, gun, and machine). 5 were in correct code,
  and each pattern got a correction: a loop that closes a channel before the send (bed), two goroutines
  that depend on the same value, `role` (agent-marketplace), a loop over a map literal (go-gin-project), a loop variable
  that the goroutine captures (DengueSense), and a slice with a constant length (cortex). A second run found
  4 more: 2 can wait forever, and 2 (mirage-ecs and a copy) need more than 10 failures at the same time,
  which is not probable. The rule now ignores such a channel. A later code search gave 4 real defects in 2 projects
  (billion-rows and wasm-web-ide-server).
- `transport-per-call`: a function makes an `http.Transport` for its own requests, without a limit
  for the idle connections. The first version reported each such function. Many of them send only a few
  requests before the program ends. The rule now needs a loop or a request handler that leads to the
  function. The loop or the handler can be in a different package. The rule also ignores a request with `Close: true` (tyk), a response whose body the code closes
  but does not read, and a loop with a small constant number of iterations. The corpus had 9 findings, and 4 of them
  were in correct code. It now has 4, and all are real defects. In 25 other projects, the findings
  went from 67 to 20. A search of public code
  then gave 76 findings in 44 projects that the development did not use, such as lxd, eve, netmaker, and godns. The
  review examined at least one finding in each project. One was in correct code: cookieproxy reads only the
  cookies of the response, so the transport closes the connection. This pattern got a correction.
- `lost-fraction`: code divides two integers, and then needs the fraction, or it changes a random fraction to an
  integer. In the reviewed projects it has 1 real defect: minio gives 0 as the utilization of a disk that is not
  full. A search of public code for `int(rand.Float64())` gave 43 findings in 32 projects, all real, such as faktory
  and the SDK of the Oracle cloud, of which about 10 projects have a copy. A search for `math.Ceil(float64(a / b))`
  gave 84 findings in 68 projects. Most of them lose the last page of a list. 5 were in correct code: code
  that rounds a part of a time, such as `t.Nanosecond() / 1000`, and code that also uses the remainder. Both patterns
  got a correction.
  The rule also finds `time.Duration(timeout) * time.Second` for a floating-point `timeout`: a timeout of half a
  second becomes 0, which often means that there is no limit. On the first 47 projects of a code search, this pattern
  has 46 findings in 18 projects. 1 was in correct code: a function that shows whole seconds (docker-agent). This
  pattern got a correction. nats-server has 1 real defect of this kind.
- `unhashed-data`: code gives the data to `Sum`, and no code writes data to the hash: `sha256.New().Sum(data)`. The
  result is the data and then the hash of nothing. In a code search of 435 files, the rule has 105 findings in 58
  projects, and all are real defects. For example, faroe keeps a secret as plain text, and the function
  `sha256DiffSuppress` of the Google provider for terraform never finds two equal values. The reviewed projects have
  1 real defect: the ID of a synthetic policy of consul contains the complete text of its rules.
- `copy-to-empty`: code copies to a slice without elements, so it copies nothing. The rule has 22 real defects in 18
  projects, for example in gluon, go-sensor, flogo, and consul: `AllowedLogLevels` always returns nil. 5 more findings
  are in examples and tests that show this mistake. The first version also reported 2 loops that append all elements
  after the copy, so the copy is only not necessary. This pattern got a correction.
- `failed-retry`: a loop uses an `exec.Cmd` again, or sends an HTTP request with a body again. Each later try fails.
  In several code searches, the rule has 90 findings in 70 projects, such as litmus, firecrawl-go, blueking-dbm, and
  the HCX provider for terraform. 87 are real defects. 3 were in correct code: a function that tries again only for GET
  and HEAD (zhihu-tui), an empty body (teams-cli), and a loop that examines the error of the connection (minijob).
  These patterns got a correction. The reviewed projects have no finding.
- `useless-recover`: no deferred function calls `recover` directly, as in `defer recover()`, so the panic ends the
  program. On unseen projects it has 61 findings in 30 projects, and none is in correct code. Examples are rpcx, gitpod,
  and werft. The first version also reported `defer recover()` at the end of a deferred function, which stops the panic.
  This pattern got a correction.
- `unparsed-flag`: code reads a flag before `flag.Parse`, as in `addr := *flag.String("addr", ":80", "")`, and always
  gets the default value. On unseen projects it has 104 findings in 41 projects, and none is in correct code. Examples
  are kyma, flashbots, and av of ausocean. moby has 2 findings, both real. The first version also reported the body of a
  loop over a function (VictoriaMetrics). This pattern got a correction.
- `endless-marshal`: a method such as `MarshalJSON` gives its own receiver to the encoder again, until the stack
  overflows. On unseen projects it has 96 findings in 26 projects, and none is in correct code. 7 of the projects are
  copies of one program. Examples are mender-server, phishingclub, and openweathermap.
  The rule also finds a method that calls itself directly, as in a published vulnerability of rancher, and `String`,
  `Error`, `Is`, and `As` that call themselves through `fmt`, `log`, or `errors`. In 288 projects (271 loaded, 83 of them
  only in part), these new forms have no finding. Three patterns got a correction: a function without parameters and results that
  only calls itself, because its address is a mark in a profile (`runtime._GC`), a method `Error` that does not give a
  string, and a call whose text goes to a `panic` that no known value reaches.
  A function that always calls itself does not always run without end: `use(n.val); walk(n.next)` ends at the last node with
  a panic. An independent review found four causes of such wrong proofs. The rule now has a list of the code that it permits
  before the call, and is silent for all other code.
- `impossible-not-found`: code compares an error with `sql.ErrNoRows` or a similar value after a call that never gives
  this error, for example `db.Query` or `Find` of gorm. The failure for a missing record then never occurs. The first
  version also reported branches that do no damage: `return nil, nil` in a function with a deferred call, and a branch
  that only writes a log. Both patterns got a correction. On unseen projects the rule then has 33 findings in 16
  projects. 32 are real defects, and 1 is doubtful, because the branch returns the same error (dcrdata).
  The rule now also finds the status 404 for each error of a call that changes or removes an entry, as in
  `if err := db.Delete(&Book{}, id).Error; err != nil { c.JSON(404, ...) }`. A missing entry is no error for `Delete`, so the
  client gets "deleted" for a wrong ID. The rule is silent if the function reads the entry before, or examines
  `RowsAffected`. A scan of 93 projects of code searches gave 33 findings of this form in 23 projects, and all are correct.
- `joined-url`: `path.Join` or `filepath.Join` gets a URL and removes one of the two slashes after its scheme. On unseen
  projects it has 37 findings in 26 projects, and none is in correct code. Examples are parca, drone-docker, eve-libs,
  and volt.
- `useless-count`: `strings.SplitN` has a limit of 1, or `strings.Replace` has a limit of 0, so the call has no effect. On
  unseen projects it has 49 findings in 46 projects. Some of the projects are copies of others. 1 is in correct code,
  which uses the limit on purpose. Examples are mautrix, dendrite, k0s, and pulumi-lsp. Four lessons print the list to
  show the effect of the limit, and the rule no longer reports this.
- `local-time-as-utc`: a text says that a local time is in UTC, as in `time.Now().Format("2006-01-02T15:04:05Z")`, or
  `time.Parse` reads a local time as UTC. A code search found 599 candidate files in 485 projects. On 85 of these
  projects the rule has 125 findings in 47 projects. 5 are harmless: the text is only a part of a name or a label, or
  the code corrects the time zone itself. Examples are vcluster, cloudpods, and OpenSCA-cli. The first version also
  reported the difference of two dates (QQBot_go), and this pattern got a correction. The reviewed projects have 1
  finding, in a file name of a performance test (kubernetes).
- `shell-syntax`: a call without a shell gets `~/x`, `$HOME/x`, or an operator such as `|`. On unseen projects it has 72
  findings in 45 projects, and none is in correct code. 32 are paths such as `~/.ssh/id_rsa`, and 40 are mostly operators.
  Examples are goskills, gnetcli, and stereoscope.
- `command-with-arguments`: the name of a program contains its arguments, as in `exec.Command("sudo make install")`, so
  the command never starts. In 53 projects of a code search, the rule has 22 findings in 12 projects, and all are real
  defects. An older run found one more defect (meteor). The first version also reported a program whose name has a space
  (music-caster). This pattern got a correction. The reviewed projects have no finding.
- `fatal-in-handler`: a request handler, or a function that it calls, ends the process with a function such as `log.Fatal`.
  In small projects of a repository search, the rule has 84 findings in 30 projects. The reviewed findings are real
  defects: a request with a wrong number, a failed query, or a client that closes its connection stops the server for all
  clients. In kubernetes, the first version reported `log.Fatal` after an error of `os.Hostname`, which almost never
  fails. It also had 8 findings after an error of `json.Marshal`. The rule now ignores both functions.
- `error-as-json`: a handler or an encoder writes an error value as JSON, which gives `{}`. In the same projects, the rule
  has 192 findings in 14 projects, and 165 of them are in one project. The reviewed findings are real defects: the client
  sees `{"error":{}}` and not the reason. The rule is silent if the module, or a package that it imports, has an error
  type with a JSON form. The reviewed projects have no finding.
- `write-to-read-only-file`: the code writes to a file that it opened only for reading, as in
  `os.OpenFile(name, os.O_CREATE|os.O_APPEND, 0o644)`. On unseen projects it has 28 findings in 9 projects, and 14 of
  them are in one project. The reviewed findings are real defects: each write fails. The reviewed projects have no finding.
- `ignored-tag-option`: a struct tag has an option that the encoder does not know, such as `" omitempty"` with a space, or
  the tag has no comma before the option. On unseen projects it has 29 findings in 17 projects, and all are real defects.
  Two of the projects are minio and smallstep/certificates. In one more project (EAuctionBackend), the author writes the
  type of a text field after the name, as in `json:"user_id, string"`. The rule now ignores such a tag. The reviewed
  projects have no finding.
- `sql-count`: a constant SQL statement gets a wrong number of arguments, values, or `Scan` variables. On unseen projects
  it has 20 findings in 13 projects, and all are real defects. Two wrong patterns got a correction: a `RETURNING` part
  inside a `WITH` query (nakama), and the name of a prepared statement of pgx (seer). The reviewed projects have 1
  finding, a real defect in vault: the placeholder is between quotes, as in `N'$1'`, so the check for an existing login
  never finds one.
- `no-content-body`: a response with the status 204 or 304 has a body, which the client never gets. On unseen projects it
  has 40 findings in 17 projects, and all are real defects. In consul, the first version reported a handler that writes
  only `{}`. The client loses nothing there, so the rule ignores such a body.
- `wrong-token-key`: a program signs a JWT with a key of a type that the signing method always refuses, such as a
  `[]byte` for ES256 or a string for HS256. The parameter of `SignedString` has the type `any`, so the compiler reports
  nothing. On 96 candidate projects of a repository search and a code search, the rule has 44 findings in 30 projects,
  and all are real defects: the libraries always give an error for these types.
- `early-env-read`: a package variable reads the environment in its initializer, but the program loads the file with the
  values later, in `main` or in a function `init`. The variable then keeps an empty value or a default value. On 170
  candidate projects of a repository search, the rule has 64 findings in 60 projects, and all are real defects. In
  almost all of them, the variable is the key that signs the tokens of the users, so anyone can make a valid token.
  Three of the findings are in a second program of the same project, such as a seeder, which possibly does not use the
  variable.
  The first version also reported `os.Getenv("")`. The rule is silent if a package can load the file during the
  initialization, because the order is then uncertain. It is also silent if a function can give the variable a new value.
- `middleware-without-abort`: a middleware of gin answers a request, for example with the status 401, and returns without
  `c.Abort()`. A return statement does not stop gin, so the next handlers still run. On 107 projects of a repository
  search, the rule has 71 findings in 34 projects, and all are real defects. In many of them, a request without a valid
  token gets to the protected handlers (livechat-api, blog-api, and url_shortener). The rule is silent for an answer after
  `c.Next()`, and for an answer to a request with the method OPTIONS.
- `reply-after-bind`: a handler of gin calls `c.JSON(422, ...)` after `c.BindJSON` failed. BindJSON already sent the
  status 400 and the headers, so the client gets the status 400 with the content type `text/plain`. On 61 projects of a
  repository search, the rule has 53 findings in 27 projects, and all are real defects. For example, exchange-diary must
  answer Google Cloud Tasks with a status 2xx, but sends 400, so the task runs again. The rule ignores a reply with the
  status 400, and a reply whose status it does not know.
- `wrong-letter-case`: a text from `strings.ToLower` is compared with a text that has upper-case letters, or the code
  looks for a header with a key that is not canonical. The reviewed projects have 1 finding, a real defect in minio: the
  lookup of `x-amz-write-offset-bytes` never finds the header, so the request does not get the right error. Unseen
  projects have 24 real defects in 5 projects, and 16 of them are in one list of protocol names. 1 finding was in correct
  code (rclone): a different package writes the header of an outgoing request with the same key. The rule now examines
  only the requests of a handler, and responses.
- `overwritten-element`: a loop keeps a pointer to one variable, or a part of one buffer, for each
  iteration, and the next iteration overwrites it. The rule has 38 findings in 32 projects of a code
  search, and 2 in the reviewed projects. Some of the 32 projects are copies of others. All are real
  defects: 13 keep the buffer of a `bufio.Scanner`, which it fills again if the input is larger than the
  buffer, 22 send a buffer on a channel and then read into it again, 2 add such a buffer to a slice, and
  1 adds a pointer to one variable to a slice. In the corpus,
  `TailFile` of moby keeps the buffer of a scanner, and a page of hugo that is in more than one menu gets
  the name of the last menu in all of them. The first version also reported a pointer to a shared parent
  (caddy) and a list that belongs to a different object in each iteration (tailscale). Both patterns got
  a correction.
  Later, the check of the read buffers became more exact. It also finds a send in a `select` statement, a goroutine
  that gets the slice, and a slice in a struct or after `bytes.TrimSpace`. A second search of public code then gave
  85 findings in 74 projects, all real, such as dubbo-go, conduit, mittnite, circonus-agent, and httpdump. The rule
  ignores a scanner whose split function copies each token.
- `ended-context`: a call gets a context that already ended, so it fails at once. An example is the last
  `Save` after `<-ctx.Done()`, or a call that gets the context of an errgroup after `Wait`. The rule has
  27 findings in 23 projects of several code searches, and 1 in kubernetes. 26 of the 27 are real defects.
  Each multipart upload of clickhouse-backup to COS fails at its last step. The cleanup of the database of
  Soundcheck never works. mayu, gg-scale, and ktms do not store that their work stopped. In holster, the
  removal of old election candidates always fails. In some findings, such as an `Unsubscribe` before the
  end of the connection, the effect is small. 1 finding is probably in correct code: the called function
  uses only local files (a copy of buildkit). Earlier versions reported more correct code, and each
  pattern got a correction: a function that only reads values from the context (p2plab), a signal to a
  process (buildx), a method that reads the configuration (a copy of kratos), a loop that waits for the
  end of a subscription (go-ds-crdt), a function that examines the context itself (vtafarm), and a forced
  end of a server (saga-orchestration). The rule examines the code of all functions of the module and
  the implementations of an interface. The same analysis finds more calls for `shutdown-without-wait`.
- `outside-transaction`: code writes through the database while its transaction is open. A code
  search gave 81 findings in 27 projects, and all are real defects: the author opened a
  transaction, and then used the database variable and not the transaction. A smaller, earlier
  search had 14 real defects and 1 intentional write; some projects are possibly in both.
  The reviewed projects have no finding, because few of them use a SQL database.
- `short-read`: the code ignores the number of bytes that `Read` gives, and uses the complete
  buffer. A network connection, a decompressor, and a `bufio.Reader` can give only a part of the
  data. On 124 projects of the earlier first runs that contain such a call, the first version had 64 findings
  in 22 projects, and 3 were in correct code: a key generator that reads random data
  (go-cryptobin), the first read of a file (sift), and a read of the data that is already in the buffer
  (markdown-ninja). The standard library had one more, a random source of tests in package `drbg`.
  Each pattern got a correction. Examples of real defects are the health check of
  traefik, the DNS proxy of rospo, and the handshake of capstan.
- `wait-before-read`: the code calls `Wait` of an `exec.Cmd` before it has read all the output
  from the pipe. `Wait` closes the pipe, and the last part of the output is lost. It has 23
  findings from 21 projects: the local corpus, projects of the earlier first runs that use such
  a pipe, and projects from a code search. All are real defects, but in one of them
  (docker-phobia) the lost output has little effect. Examples are cockroach, tailscale,
  VictoriaMetrics, stolon, and chart-testing of Helm.
- `lost-once-error`: only the first caller gets the error of a `sync.Once`, and a later caller
  gets a value that is not ready. The first version also reported code that only registers metrics
  or starts a logger, and whose first caller handles the error. The rule no longer reports this. The
  present version ran again on 162 projects that had a finding of an opt-in rule in earlier runs. It
  has 19 findings from 17 of these projects. The corpus has 5 more: 3 in kubernetes and 2 in hugo. All 24 lose a real error.
  Examples are kubeadm, kpt, symfony-cli, and azure-storage-azcopy.
- `missing-signal`: a goroutine can return without the send, the close, or the call of
  `Done` that other code waits for. On the same 162 projects, it has 23 findings from 12
  projects. 1 is in correct code (4%): a function of mongo-tools that stops the program if its
  argument is an error, and this pattern got a correction. A later code search also found a
  goroutine that calls `Done` only if a flag is true, and the code that starts it always sets this
  flag (NeuraTrade). The rule no longer reports this. Examples of real defects are the terminal
  handler of k8m, which waits forever after a failed write, and the monitor command of container-device-interface. A goroutine that calls `Add` in a method such as `begin()`, and then `Done`, is
  also correct code (sailry-harness), and the rule knows it now.
- `use-after-cancel`: the code cancels a context, and then uses or returns a response, a
  result set, or a stream that needs it, as in `defer cancel()` and then `return resp, err`. The
  caller then cannot read the complete body. A code search gave 442 projects with similar code
  that gotcha could analyze. The rule has 62 findings in 52 of them, 12 findings in 10 projects
  of the earlier first runs, and 3 in the local corpus. All 77 are real defects. 2 more findings were in correct code:
  the interoperability tests of grpc-go cancel a stream and then expect the error. The rule no
  longer reports code that compares the error with the one of a canceled context.
  It also reported a test of Kubernetes that cancels a stream and then has `require.Error(t, err)`. Now the rule
  also knows that the code wants the failure if the run ends without an error, by hand or in a helper.
- `request-use-after-return`: a handler starts a goroutine and does not wait for it, and the
  goroutine uses the context, the body, or the response of the request. The server ends the
  request when the handler returns. On the same projects, the rule has 50 findings in 32
  projects, and all are real defects. Some of these projects are forks of netbird and have the
  same defect. minio has 1 more: a goroutine writes an error to the response of a restore request
  after the handler returned. A second finding in minio was in correct code: a function gives the
  handler a closure that waits for the goroutine. The rule no longer reports this pattern.
- `wait-with-lock`: a function holds a mutex while it waits for a goroutine that needs the
  same mutex, as in a method `Stop` that calls `wg.Wait()` between `Lock` and `Unlock`. Code
  searches and the earlier first runs gave 26 different findings, and one more is in the local
  corpus: `(*connPool).Close` of consul. All are real deadlocks.
- `spin-after-done`: a loop sees the end of its context, the close of its channel, or a signal on
  a channel with a name such as `stopCh`, and does not stop. The usual cause is a `break` that
  stops only the `select` statement. The loop then uses a complete CPU, or the goroutine never
  ends. The local corpus, the earlier first runs, and a code search gave 27 findings in
  19 projects, and all are real defects. Examples are azure-storage-azcopy, tinkerbell, dataplaneapi,
  and cello. In dataplaneapi and dcrd, the loop can close a channel two times, and the second close
  panics. The 2 loops of tinkerbell spin only if other code closes the watcher. The first versions
  also had 8 findings in correct code, and each pattern got a correction: a call that makes
  a new stream (kubeskoop, 2), a different case that stops the loop a short time later (moby,
  VictoriaMetrics, aidea-server), and a channel that the package makes and never closes (Valhalla
  and servicecomb-service-center, 3). A local channel `done` to which a goroutine sends one value is an
  event and not a signal to stop.
- `unflushed-writer`: the code reads a buffer before the writer that fills it is complete, as in
  `defer zw.Close()` and then `return buf.Bytes()`. On 57 projects of a code search, it has 54 findings
  in 49 projects, and none is in correct code. 26 of them lose data of a gzip, zip, CSV, zlib, or
  multipart writer. Examples are the diagnostics archive of pyroscope, ais-etl of NVIDIA, and 1120x of
  moov-io. The other 28 give a tar archive without its end. Many programs accept such an archive, so the
  effect is often small. The first versions also reported correct code, and each pattern got
  a correction: `return &buf` after `defer zw.Close()`, where the deferred call runs before the caller
  reads the buffer (about 25 findings), code that writes the last boundary of a multipart message
  itself (suno2api-go), and a function such as `closeq(w)` that gets any value (resty).

  The rule now also finds a writer for a file, a connection, or a different writer that no code flushes or closes. The
  reviewed projects have no finding of this pattern. A scan of more unseen projects found two more wrong patterns:
  `xml.NewEncoder` uses a `bufio.Writer` directly and flushes it (miniflux), and a loop without an end fills the buffer
  again and again (no of luisnquin). Both patterns got a correction.
  In 200 unseen projects, 1 of its 3 findings is wrong (keirouter): each step runs only if the error of the step before is nil, and the
  code returns if the last error is not nil. Now the rule asks for a run that writes, does not end the writer, and then reads the buffer.
  The conditions of such a run must agree.
- `drained-reader`: code reads a stream again after its end, as in `json.NewDecoder(r.Body).Decode(&x)`
  and then `io.ReadAll(r.Body)`. A code search gave about 85 real defects in 46 projects. In most of them, the
  code reads the body again after a failed decode, and its message or its result then has no body
  (for example mantium, customeros, and lnproxy-relay). In others, a log of the body removes the
  data that the handler needs, so each request fails (gopay). An OpenAPI handler of zadig examines an
  empty body. 2 findings were in correct code, and both patterns got a correction: the first read failed, and
  only then the code did not store the data again (octojoin), and code that does not use the result of
  the second read (kafka-and-security-lab).
- `lost-deferred-error`: a deferred function assigns an error to a local variable, and not to a named
  result, so the caller does not get it. The usual case is an error that the code makes after `recover`:
  the function then returns nil after a panic. On 41 projects of a code search, it has 19 findings in 11
  projects. 4 of the projects are k0s and its copies, so these are 16 different defects. The reviewed
  projects have 8 more: `Import` of the package `gcimporter` in the Go standard library, `WriteTo` of bbolt, `SwitchRoot` of moby, 3 in promtool of prometheus, and 2
  helpers of the storage tests of kubernetes. All are real defects. The first version also had 1
  finding in correct code (vault): `multierror.Append` changes the object that the function already
  returned, so the caller gets the error if this object is not nil. This pattern got a correction.

`self-deadlock` now also reports a lock that the next iteration of a loop acquires while it is
held: a deferred `Unlock` in the loop, or a `continue` before `Unlock`. A syntax scan of the
sources of about 700 projects found two such defects: `ZoneTicker` of loxilb, and a test network
of go-capnp. The analysis of locks now also names a lock that a function reaches through a copy of
a struct, such as a value receiver, and a pointer field that only constructors set does not
count as changed. Without this, no rule could find the defect of go-capnp. The new names also
show a real defect in vault: `KnownServers` of the raft autopilot holds a read lock, and calls
two functions that take the same read lock again.

`nil-error-use` no longer reports a message that contains all the errors of the condition, if these
errors come directly from calls (go-toolkit). `lazy-init-race` no longer reports a field that
the setup code sets on each path (flynn-plugin-postgres), that all constructors in other packages
set (fuse), or that the code sets in the function that registers the handler (Lola). On all packages of 24
projects from code searches and the earlier first runs, it now has 16 findings: 14 are real defects, and
2 are in correct code (AntigravitySwissKnife, and codex2api, which also makes an empty object for one call). An earlier review counted three findings as real defects by
mistake, although the constructor sets the field (Kocoro, Rebecca, iptvtunerr). The rule no longer reports
them. It stays opt-in. `use-before-error-check` now also knows
the file information of `os.Stat`, but it does not report code that ignores the error: such code often
knows that the file exists.

Two default rules find more defects:

- `goroutine-leak` reports a goroutine that waits for a ticker or a timer that other code stops.
  `Stop` does not close the channel, so the goroutine stays blocked. The corpus has 2 such
  defects, both in vault: the locks of the cockroachdb and postgresql storage leave a goroutine
  after each `Unlock`.
- `shutdown-without-wait` reports code that ends the program after each error of
  `ListenAndServe`, as in `log.Fatal(srv.ListenAndServe())`, if other code calls `Shutdown`. The
  server returns `http.ErrServerClosed` when the shutdown starts, and not when it is complete. The
  corpus has no such defect.

`goroutine-race` now knows three objects that only one goroutine at a time can write to: a
connection of `gorilla/websocket`, a gRPC stream, and an `http.ResponseWriter`. The locks in these
libraries do not order the calls of the program. The corpus has no such defect. About 110 unseen projects
that use these objects with goroutines gave no finding. A code search then found about 290 projects with
similar code. They have 6 findings in 6 projects, and all are real defects: a goroutine sends a ping
with `WriteMessage` while the handler sends a message, and the library then panics
(for example, riva-proxy-go). The two other objects have no finding in unseen projects yet.

`short-read` no longer reports a UDP connection in a field, or a reader parameter that gets only
files or data in memory from the package. A run on unseen projects found these 3 wrong patterns
(disgo, gophertunnel, and time of meta).

These rules of this work are opt-in. Some of them use the names that people give to their fields, functions, and settings,
such as `otp` or `IsAdmin`, to find out what the data is. A default security rule finds the data from the flow of the code, or from a name in a
standard, such as the header `Authorization`:

- `one-time-code-in-reply`: a handler makes a one-time code or a token for a new password, and also sends it in its
  reply. Scans of 188 projects of code searches gave 37 findings in 35 projects. 3 of them were wrong: the
  code of an error, a reply for an administrator, and a field that the code clears before the reply. These patterns got
  a correction, and the last 95 projects then gave 13 findings, all correct. Many handlers have a comment such as
  "remove in production".
- `request-sets-role`: a function for new accounts, such as `Register`, saves a record that the request fills, and the
  record has a field such as `Role` or `IsAdmin`. A client can thus make an account with the rights of an
  administrator. Two code searches gave 43 findings in 42 projects. In 1 of them, the program does not use the field.
  In the others, the program examines the role, puts it in a token, or has a role for administrators. Approximately 14
  projects are copies of one tutorial. The rule is silent if the code sets or examines the field after it reads the
  request. It cannot know if only an administrator can use the function. The rule later learned that a person can also
  change the own account, as in `UpdateProfile` with `c.BindJSON(&changes)` and `db.Model(&user).Updates(changes)`. A
  scan of 81 unseen projects gave 12 findings of this type in 12 projects. All of them permit a person to select the
  role, but 2 of the projects are deliberate examples, and 2 pairs of projects share code. The rule is silent if the
  function uses a role or a permission before it saves the account.
- `unsigned-login-cookie`: the server identifies a person by a cookie such as `user_id`, or gives rights with a cookie such as
  `role`, and nothing proves that the value is correct. A client changes the cookie and uses the account of a different person.
  The rule is silent if the package uses a session, a token, or a signature, and if the same function also makes the cookie,
  because it then normally counts visitors. In 157 projects, it gave 82 findings in 32 projects, and all are correct.
- `host-in-secret-link`: a message has a link that resets a password, confirms an address, or logs a person in, and the host
  of the link comes from the request. An attacker asks for the link of a victim with the host of an own server, and a click
  gives the token to this server. Scans of 97 projects of code searches gave 46 findings in 37 projects. 2 findings (4.3%)
  are wrong: only an administrator uses one function, and one link goes to the person who sent the request. The rule does
  not know links that the code makes with `url.URL`, or that it sends through a channel. The analysis of the texts of a
  request now also ends quickly for code that adds a text to itself many times.
- `token-without-end`: the JSON web token for the login of a person has no claim `exp`, so a stolen token is valid until
  the server gets a new key. Two scans of code searches gave 89 findings in 77 projects, for example in Crawlab. In 2 of
  them, the code was correct, and both patterns got a correction: a credential for one request to a different service
  (blueking-dbm), and a server that compares the token with the last token of the user (FullStack---Shopping-Cart).
  Approximately 15 projects are solutions of one course. In 3 projects, it is possible that no code uses the function.
  The rule is silent if the code can add the end later, if a claim such as `session_id` lets the server refuse the
  token, or if the package requires an end or reads `iat`.
  The rule later learned structs that embed `jwt.RegisteredClaims` or `jwt.StandardClaims`. A scan of 120 other files
  gave 37 findings in 35 projects. 1 of them was wrong, because the server keeps an identifier for each token
  (evolvia), and 1 was a token for an address, not for a login (starter). Both patterns got a correction. In 1 project
  (openreader), only tests use the function.
  The rule then learned tokens that the code makes with `jwt.New` and that get their claims later. A scan of 181 other
  projects gave 74 findings in 68 projects, for example a claim with the misspelled name `ekp`. 7 of them were wrong:
  tokens that a function `main` prints for the operator (rest-layer), the state of a login that is not complete
  (rancher), and a client of a different service (CoffeeChat). These patterns got a correction. In 1 more
  (standardfile), an old protocol has tokens without an end on purpose.
- `predictable-secret`: a password, a one-time code, a session ID, or a similar secret has random numbers of `math/rand`,
  and the code selects the seed, normally from the time. An attacker who guesses the seed can calculate the secret. The
  first version was opt-in, because it reported each function such as `newToken`, and in about 8 of 45 findings the token
  protected nothing: it was for example a part of a short link, or the name of a lock. Now the name of the function must
  be clear, as in `GenerateOTP`, or a use must tell that the text is a secret: a field such as `ResetToken`, a parameter
  such as `password`, or a text such as `"Your OTP is %s"`. A fact tells which functions of other packages have such a
  result. The rule knows that Go 1.24 ignores `rand.Seed`. It is silent for tools that make test data, and for the
  session numbers of a network protocol. On 201 projects that code searches found, it has 72 findings in 62 projects. 32 of
  the 201 projects could not be loaded, and 33 others only in part. In 70 findings, the text is a secret. The
  other 2 are not clear: one is the session ID of a game, and one is a key that hides a program.
- `password-in-reply`: a handler reads a user from the database, and sends the full struct as JSON with the password
  or its hash. Scans of 150 projects of code searches gave 76 findings in 33 projects, and all of them send the
  password. But 3 findings, in 1 project, were in the panel of a proxy server, which must show the password. The rule
  is now silent for an account that counts its traffic. It is also silent if the code possibly removes the password,
  or does not read it. The rule later learned that a different function can read the user, such as a method of a
  repository, or send the reply, as in `success(c, user)`. Two scans of 228 unseen projects gave 51 findings in 27
  projects. 1 of them was wrong, because the code sends only an empty user there, and the rule is now silent for this
  pattern.
- `password-in-log`: a handler prints the password of a request, or a full struct with this password. A scan of 85
  projects of a code search gave 67 findings in 43 projects, and all print a password. Approximately 9 of these projects
  are copies of one chat program, and 2 show security mistakes on purpose. The rule is silent if the code changes the
  password before, and if the type selects its own text for a log.
- `plain-password`: a query or a condition compares the stored password with the password of a request, so the
  database has the passwords without a hash. The rule is silent if the statement or the code calculates a hash. On the
  candidate projects of two code searches, it had 60 findings in 49 projects, and all are real defects. Some of these
  projects are examples. The rule now gives one finding for each function.
- `weak-password-hash`: a password in a database has a fast hash, such as MD5 or SHA-256. The rule knows a password by
  the name of a field or a column, and a hash by the function that calculates it, or by its name, such as `Md5Hex`. On
  the candidate projects of a code search, it has 58 findings in 25 projects, and all are real defects.
- `constant-login-password`: a login compares the user name and the password with constants in the source code. Scans of
  280 projects of code searches for this rule and for `readable-login-cookie` gave 67 findings in 59 projects. We found
  no correct code, but approximately half of the projects in the first scan are lessons or demos. The rule needs the two
  comparisons as parts of one decision. It is silent for code that refuses a weak password and for packages with a word
  such as `example` in their path. With these corrections, 62 findings in 56 projects remain.
- `default-token-key`: a constant from the source code becomes the key of the tokens if a setting such as `JWT_SECRET`
  is missing. Scans of 132 projects of code searches gave 78 findings in 71 projects. We found no code that refuses the
  constant, also not in a different package. go-mall wants to refuse it in production, but compares the key with a
  different constant. The rule is silent if the package compares the key or its length, if it reads the setting a second
  time, or if the function examines whether the program is in production.
  The rule also reads struct tags such as `envDefault:"my-secret"`. A scan of 18 projects gave 10 such findings
  in 10 projects, and no code refuses the constant.
- `skipped-login`: a middleware does not examine the login if the full address contains a text, as in
  `if strings.Contains(r.RequestURI, "/login") { next.ServeHTTP(w, r); return }`. This address includes the query, so
  `/admin?x=/login` needs no login. The rule is silent if the code can refuse the request before this test, or if it
  examines such a request in a different way. It is also silent for a function that does not read the login. On the projects of
  code searches, it has 17 findings in 15 projects, and all of them are correct. A default rule needs 20 reviewed findings.
- `unescaped-ldap-filter`: the filter of `ldap.NewSearchRequest` contains the name of a person without `ldap.EscapeFilter`,
  as in `fmt.Sprintf("(uid=%s)", username)`. A client can then match other entries of the directory with `*`, or add
  conditions. The rule is silent if the code possibly examines the name, for a login with the name before the search, and
  for a function that reads the groups of a person. On 150 candidate projects of code searches, it has about 35 findings in
  about 28 projects. In at least 3 of them, a login or an identity provider already confirmed the name, so the rule is
  opt-in.
- `request-in-mail-header`: a text of a request is in a header line of an email, as in `"Subject: " + subject`. A test
  with a local SMTP server shows that `smtp.SendMail` refuses a line break in the addresses, but not in the header lines.
  In 177 candidate projects of code searches (142 loaded), the rule has 15 findings in 14 projects, and all are correct.
  But in about 11 of these projects the client also writes the complete text of the email, so a different header line
  gives it little. For this reason, the rule is opt-in.
- `weak-path-check`: code examines or changes a path from a request or from an archive, but a different path passes.
  `strings.ReplaceAll(name, "../", "")` changes `....//` to `../`, and `strings.HasPrefix(name, "..")` accepts
  `a/../../etc/passwd`. gotcha runs the code with some paths, as for a redirect. In the same 809 projects, it has 17
  findings in 15 projects, and all are correct. But about ten of these projects contain the defect on purpose, as a task
  for security training, and two others use the same code. This is not sufficient evidence for a default rule.
  The rule also finds `strings.HasPrefix(filepath.Join(dir, name), dir)`, which accepts `../data-evil/file` for the folder
  `data`. In 288 projects, 66 compare a path with a folder and 61 of these could be loaded. There is one such finding, and
  it is correct. Most other projects refuse `..` first, or the path does not come from a request or from an archive.
- `weak-host-check`: a server fetches an address of a request after a check of its host that a different host can pass, as
  in `strings.Contains(link, "youtube.com")` or `strings.HasSuffix(host, "doubanio.com")`. gotcha runs the check with some
  addresses, as for a redirect. In 419 projects of code searches, it has 6 findings in 6 projects, and all are correct.
  This is not sufficient evidence for a default rule.
- `token-for-wrong-host`: code adds a token to a request only if the address contains a known host, as in
  `strings.Contains(url, "github.com")`. In the same projects, it has 21 findings in 21 projects. The check is incorrect in
  all of them. But in many of these programs, the address comes from the program, from its configuration, or from an
  answer of GitHub, so an attacker must control this source first. gotcha is silent only if all callers give a constant
  host. The rule is thus not a default rule.
- `token-follows-redirect`: a function for `CheckRedirect` adds the header `Authorization` to the request of each redirect,
  or copies all headers of the first request. The client of `net/http` removes the token for a different host, but the
  function adds it again. In 105 projects of a code search (31 could not be loaded), the rule has 28 findings in 25
  projects. In about ten of them, the server is a part of a cluster (LXD and its copies, Couchbase, Pelican), or the
  different host needs the token (Apps Script). The developer then possibly wants this. The rule is thus opt-in.
- `websocket-from-any-site`: a server identifies a person with a cookie and opens a WebSocket that accepts the pages of all
  sites, as in `CheckOrigin: func(r *http.Request) bool { return true }`. The page of an attacker can then use the WebSocket
  with the login of the person. In one project (overthewire), it can open a terminal in the container of the person. The
  first version also reported cookies without `SameSite`, but current browsers do not send them with the requests of other
  sites. The rule thus reports only a program that uses `SameSiteNoneMode`, or that has the default options of
  `gorilla/sessions` 1.4, and no `Lax` or `Strict`. Scans of 170 projects of code searches gave 7 findings in 7 projects,
  and all are correct. gotcha could load 51 of the projects only in part. The 20 findings that a default rule needs are not
  available. Many servers read the cookie in a middleware, which the rule does not follow.
- `readable-login-cookie`: a cookie for a login does not have `HttpOnly`, but the server itself reads it. Scans of 280
  projects gave 37 findings in 36 projects. In 2 projects (ccwt and go-traffic-forward), a script of the page reads the
  cookie, which is more than the limit of 5%. The rule cannot see the scripts, and some projects do not have them in the
  same repository.
- `nil-map-write`: code writes to a map that no code makes. The rule has 2 real defects (MemTable and an example
  project). The first version also reported a map that only tests set (badger). This pattern got a correction.
- `unreleased-slot`: a return path keeps the slot of a semaphore after a failure, so at last each caller waits forever.
  The local corpus has 1 finding: `Commit` of pebble keeps the slot after an error, and a comment tells this. The first
  versions also reported a semaphore that ends with its function (minio, nats-server), and a method that gets the slot
  for its caller (easyp, go-guerrilla). These patterns got a correction.
- `stuck-flag`: a function clears its busy flag after a success, but not after a failure. The reviewed projects have
  no such finding.
- `wrapped-error-test`: `os.IsNotExist`, `==`, or a type assertion examines an error from a function that always
  makes a new error. The test is then never true. The reviewed projects have 1 real defect: `cleanSubPath` of
  kubernetes wants to ignore a directory that does not exist, but the cleanup fails.
- `unchecked-search`: code cuts a text from outside of the program at the result of `strings.Index`, without a check
  that the search found something. The reviewed projects have no such finding.
- `duration-product`, `always-true-check`, and `inverted-guard`: code multiplies a complete duration by a unit, or a
  condition uses the wrong one of `&&` and `||`. A code search gave 1 real defect of `always-true-check`: gonder
  compares an error with two values, and `||` makes the condition always true. The reviewed projects have no
  finding of these three rules.
- `other-slice-sort`: the function argument of `sort.Slice` compares the elements of a different slice. The rule has
  12 findings in 11 projects. 9 are real defects, for example in metallb, goa, and matrixcube, and in go-nfsd,
  which sorts numbers to lock them in one order. 3 sort by random bytes to mix a text. This pattern got a
  correction.
- `lost-map-entry`: a function finds no entry for a key, releases the lock, and then stores
  a new entry without a second lookup. The entry of another goroutine, with its changes, is
  then lost. On 18 mature projects it has 1 finding, a real defect in syncthing
  (`(*deviceDownloadState).Update`). It needs more findings before it can become a default.
- `shadowed-error`: a function returns an error variable that is always nil, and an inner variable
  with the same name keeps the failure. The corpus has no such finding. On the first unseen
  projects it has 2 findings that are real defects (cloudsword, admiral). 2 findings in oneshot
  were in correct code, and the pattern got a correction. A loop that stops at the end of the data (WeatherInfos) was also correct code. The
  rule no longer reports an error from a function that reads the next part of some data.
- `lost-buffer`: a loop makes a new `bufio.Reader` for each read of one stream, and loses the data in the old buffer.
  The first version also reported a loop that sends one line to a command and reads one answer (etcd). On 90 unseen
  projects it had 32 findings in 26 projects, and almost all were questions on a terminal, which gives one line for each
  read. Both patterns got a correction, so the rule now has few findings.
- `wildcard-credentials`: a CORS configuration allows each origin and also credentials. In gin projects of a code
  search it has 56 findings in 55 projects, and all are correct. The rule stays opt-in, because most of these projects
  send a token in the `Authorization` header. For them, the credentials header has no effect, and no request fails.
- `request-in-redirect`: the address of a redirect is a text of the request, as in `http.Redirect(w, r,
  r.FormValue("next"), 302)`. The rule is silent if the code possibly examines the text. On the candidate projects of
  code searches, it has 15 findings in 14 projects. This is not sufficient for a default rule, and 3 of the projects
  are copies of one program.
  A later scan gave 54 findings in 37 projects, but 11 of them are copies of one program, and many are servers for
  tests. The rules for texts of a request now ignore the targets for tests of security tools.
- `request-in-html`: a text of a request becomes a part of an HTML page. The rule is silent if the code possibly
  examines the text, and if the response is possibly not an HTML page. It is also silent if the code stores the HTML,
  because the author of a page can write HTML on purpose. On the candidate projects of a code search, it has 20
  findings in 17 projects, and all are correct. The rule stays opt-in, because 7 of them are copies of one exercise
  from a book, and others are deliberate examples.
- `reflected-origin`: a CORS answer permits credentials for the origin of each request. The rule is silent if the code
  possibly examines the origin. On the candidate projects of a code search, it had 12 findings in 12 projects. 2 of
  them were in correct code, where a function gets the full request and examines the origin, and the rule got a
  correction. Many servers know their users by a header such as `Authorization`, and not by a cookie. The rule thus now
  reports only a program that sends a cookie with `SameSite=None`, because current browsers do not send other cookies with
  the requests of other sites. A scan of 344 projects of code searches then gave 21 findings in 19 projects. gotcha could
  load 87 of the projects only in part. 16 findings are correct. 1 finding is not sure. 2 findings are wrong: skia-buildbot
  gives public data to other sites on purpose, and soundwave sends such a cookie only during development. For 2 more
  findings, the cookie does not have `Secure`, so browsers refuse it. Thus 4 of 21 findings are not useful, which is more
  than the limit of 5%, and the rule stays opt-in.
- `constant-iv`: an encryption uses the same initialization vector or nonce for each message. The first scan gave 13
  findings in 13 projects. In approximately 5 of them, a different system needs this constant, such as the server of a
  car manufacturer, so the author cannot change it. The rule cannot see this difference.
- `request-in-url`: the server sends a request to an address that a client selects. A code search gave 51 findings in
  37 projects, and the client selects the address in all of them. But approximately 10 projects are examples for
  security tools or courses, and approximately 7 are programs that do this on purpose, such as a proxy. The rule
  cannot see this difference.
- `refused-command`: an `exec.Cmd` runs a second time, or `Output` runs after the code set `Stdout`. The reviewed
  projects have no finding. On 84 projects of a code search it has 1 finding, a real defect (dce-go).
- `untrimmed-line`: the code compares a line from `ReadString('\n')` with a text without a newline, or converts it to a
  number. The rule is silent if a test for `io.EOF` can lead to the use, because the last line can have no newline. The
  reviewed projects have no finding.
- `recursive-glob`: a pattern for `filepath.Glob` has `**`, which Go treats as `*`. The reviewed projects have no finding.
- `empty-json`: the code writes or reads JSON with a struct that has no exported field.
- `chained-context`: a loop makes the context of each iteration from the context of the previous one:
  `ctx, cancel = context.WithTimeout(ctx, d)`. The first deadline then applies to all iterations, and the first
  `cancel` stops all of them. The rule also finds a function
  literal that does this, if a loop or a retry helper runs it again. Two code searches gave only 2 findings in 1
  project (go_proxy2), so the rule needs more evidence.
- `range-variable-change`: a change of the variable of a `range` loop that no code reads. For example, `i++`
  does not skip the next element. The corpus has no finding. On 200 unseen projects, the first version had 2
  findings in caswaf, and both were in correct code: the called function changes the object behind the pointer. This
  pattern got a correction.

The twenty-first first run has about 250 new projects. `range-variable-change` has 3 findings in fizz, and all are real
defects: `escapeIdentifier` never adds the quotes. `nil-result-use` has 8 real defects in 2 projects (tabi and
go-apple-music). `stuck-flag` has 1 real defect, in a copy of go-ethereum: the writer of the log cannot start
again after a failure. It had 2 findings in correct code (readline), because the function also works with the
flag. `unreleased-slot` had 2 findings in correct code (go-ethereum): the code receives a value to get the lock, and sends
it back. Both patterns got a correction.

The twenty-second first run has about 400 new projects. The opt-in rules have about 20 findings, and almost all are
real defects. `unchecked-walk-error` has 5 in 4 projects (zgok, fileserver, icp-tool, and xixi-kv), `unlocked-conn-write`
has 3 in 2 projects (eosws-go and lighthouse), and `lost-fraction` has 2 (cloudig and wallet-SDK). These rules have 1
each: `other-slice-sort` (track), `nil-map-write` (arishem, whose `StringSet` always panics), `wrapped-error-test`
(minicontainer), `busy-wait` (RLscan), `decimal-file-mode` (kobowriter), `append-after-zeros` (manssh), and `failed-retry`
(nvim-go, which runs one command two times). `nil-result-use` has no finding.

The twenty-third and the twenty-fourth first run have about 900 new projects. Their results for the opt-in rules are:

| Rule | Real defects | In correct code |
| --- | --- | --- |
| `unchecked-walk-error` | 10 | 0 |
| `busy-wait` | 6 | 0 |
| `nil-result-use` | 4 | 1 |
| `failed-retry` | 3 | 0 |
| `other-slice-sort` | 2 | 0 |
| `shadowed-error` | 2 | 0 |
| `typed-nil-error` | 2 | 0 |
| `fresh-error-compare`, `wrapped-error-test`, `copy-to-empty`, `nil-map-write`, `append-after-zeros` | 1 each | 0 |
| `range-variable-change` | 0 | 2 |

The finding of `nil-result-use` in correct code is in athena: the return statement that gives nil never runs. The findings
of `range-variable-change` are in etcdtool, which counts each iteration again, and in nomad-firehose, which only
releases memory. These patterns got a correction.

The twenty-fifth and the twenty-sixth first run have 640 new projects. They examine the new default rules and the
opt-in rules:

| Rule | Real defects | In correct code |
| --- | --- | --- |
| `lost-result` | 46 in 10 projects | 0 |
| `unchecked-walk-error` | 7 in 6 projects | 0 |
| `self-deadlock` | 5 in 2 projects | 0 |
| `nil-map-write` | 5 in 3 projects | 0 |
| `append-after-zeros` | 4 | 1 |
| `index-past-check` | 3 | 1 |
| `busy-wait` | 4 in 3 projects | 2 |
| `copy-to-empty` | 4 in 1 project | 0 |
| `lost-fraction` | 3 in 1 project | 0 |
| `time-layout`, `nil-result-use` | 2 each | 0 |
| `decimal-file-mode`, `duration-product`, `always-true-check`, `reused-buffer` (now `overwritten-element`) | 1 each | 0 |

For example, an oracle (oracle-price-feeder) never writes 34 of its errors to the log, `SafeSum` of goal-web always gives
0, and `SetSession` of vncproxy always panics. `append-after-zeros` reported a slice with the length of a new, empty map
(tfvars-annotations), and this pattern got a correction. `index-past-check` reported generated parser code (aql), whose
list always has two elements.

- `unlocked-conn-write`: other writes to a websocket connection, a gRPC stream, or a response hold
  a mutex, and one write does not. In a code search of 1673 files, it has 4 findings, and all are
  real defects in 2 projects and their copies (livekit, smart-home). The first version also
  reported a goroutine that does all the writes (flash-event-war-room), and the handshake before
  other code gets the connection (packer-plugin-vcd). Both patterns got a correction.
- `unclosed-pipe`: a goroutine can end and not close the writer of its `io.Pipe`. The reader then
  waits forever. On about 100 projects of a code search it has 4 findings, and all are real
  defects in 3 projects and one copy (maria-back-me-up, sturdy, wanix). The first version also
  reported a goroutine that starts the reader only after its last early return (go-algorand). This
  pattern got a correction.
- `typed-nil-error`: a function returns a nil pointer of a type such as `*ValidationError` as an
  `error`. This error is not equal to nil. The first version also reported a function that converts an
  error, and gives nil only for a nil error (dagger). On 29 projects of a code search, the rule had 15
  findings. 8 are real defects in 3 projects (fogg, k8s-pipeliner, and otus_go_hw), 3 are in examples
  that show this mistake, and 4 were in correct code: a list with one element for each part of a
  failure (whento, virtus), and a converter that gets a value of the concrete type (crimson-ledger,
  supercargo-sdk-go). These patterns got a correction too. The reviewed projects have 1 real defect, in
  the login of vault. A later search gave 1 more (httpapi_exporter).
  A second run on 78 projects gave 7 wrong reports of three patterns: a list that the code makes only after a
  different failure (simple-mpesa and 2 related projects, nomad-driver-virt), a loop over the names of the failed
  nodes (talos), and a method that the code calls only after a test such as `HasErrs` (volt). Each pattern got a
  correction.
  A later run on 3 groups of projects gave 2 new real defects (octocov and ruffname), 6 examples that show this
  mistake, and wrong or harmless reports of 2 patterns: a pointer that the code already read (shell-operator and a
  copy), and a comparison before `multierror.Append`, which ignores the nil pointer (didserver). Both patterns got a
  correction. The rule has 16 real defects, so it stays opt-in.
  A later scan of approximately 200 unseen projects gave 11 findings in 7 projects, and at least 5 were in correct
  code, because a different condition makes the pointer always non-nil. The rule thus stays opt-in.
- `atomic-check-then-set`: code loads an atomic flag, and then sets it with a separate store, around work
  that must run only one time. A code search gave 24 candidate files, and the rule has 13 findings in 11
  projects. In each of them, two goroutines can both pass the check, but it is often not certain that
  two goroutines call the function at the same time. The comment of one method (blast) forbids this. The first
  version also reported a method whose callers hold the lock (bigbluebutton), and a flag that does not
  protect the goroutine (grpc-go). Both patterns got a correction.

`use-after-error` no longer reports a check for an error that the call never gives, such as
`sql.ErrNoRows` from `Query` (ThinLineRadio), or `os.IsExist` for `os.Stat` (goSearch).
`wait-before-receive` ignores a channel with room for 10 or more values if the number of values is not
known (mirage-ecs, go2rust).

## Changes that found more races

The analysis changed in these ways:

- gotcha trusts the callers of an interface method that it can see, unless other code
  can call the method while a lock is held.
- If gotcha does not see all the callers of a method named `...Locked`, it assumes
  that they hold the main mutex of the receiver.
- `request-race` also reports data that a background goroutine changes again and
  again while requests use it.
- `request-race` also knows the goroutine that a TCP server starts for each connection, as in
  `conn, err := listener.Accept()` and `go s.handle(conn)`. Two clients can connect at the same time, so
  such a function is similar to a request handler. The rule is silent if the loop permits only one client at
  a time. In 209 TCP servers that gotcha had not seen before, this gives 20 more findings in 12 projects. All
  20 are races: most of them are a map or a slice of clients without a lock.
- gotcha reads the source of the libraries to see how they run the functions that the program gives to them.
  Thus a handler of `miekg/dns`, a service of `thejerf/suture`, or a probe of tailscale is a known run. In tailscale,
  syncthing, moby, caddy, prometheus, VictoriaMetrics, pebble, and etcd, this gives 3 more default findings. All
  three are real. A first version also used the interfaces of the program itself, and supported a wrong finding in
  VictoriaMetrics: two methods of one interface that the program calls in different modes.
- gotcha removes a finding about two runs if the whole program shows that the accesses are never at the same time: only
  `init` functions change the data, one goroutine makes all the accesses, or the program never runs one of them. In
  tailscale, syncthing, moby, caddy, prometheus, VictoriaMetrics, pebble, and etcd, this removes 1 finding, which is in
  correct code. A first version removed 3 more, but it also removed real races in tests: it did not see that a function can
  give a new object to a goroutine and then use it, or that a library can call an exported method with reflection.
- gotcha gives one name to all the paths to an object if the program makes only one object of the type. Before, a program
  that uses `reflect.New` in any package had no such type. Now the program must give a value of the type to code with an
  empty interface, also as a part of another value. In the same eight projects, this changes 2 findings from `likely` to `proven`.
  Both are real. A first version also took the function of a command of cobra as code that runs one time. This changed no
  finding, and it is not always true, so gotcha does not do this.
- gotcha compares the names of the locks that the callers of the two accesses hold. Before, any lock of a caller of the
  use prevented a proof. A function of the standard library does not return with a lock, and a method `Unlock` that does nothing if
  the lock is disabled leaves no lock. In the same eight projects, this gives 2 more default findings of `request-race`. Both
  are real: two requests that enable or disable one plugin of moby.
- A finding of `self-deadlock` about two read locks has a claim: the calls of `Lock` for the same lock. The whole program can
  prove that one of them comes between the two read locks.
- `use-after-error`, `use-before-error-check`, and `http-body-leak` can be `proven`. In minio, tailscale, nsq, and badger, this
  is true for 7 findings about a nil result and 1 about a response. For the other responses, the assumptions tell which condition is open.
- `http-body-leak` is silent if the function cancels the context of the request when it returns, and for the statuses 204 and 304. A
  measurement with a real server shows that no connection stays open then. This removes 3 findings in tailscale, 3 in minio, and 1
  in syncthing, which had no effect.
- gotcha knows which functions never return an error: each return that can run gives nil. This includes `crypto/rand.Read`
  and the methods of `bytes.Buffer`. A path that needs such an error is no leak. `goroutine-race` also ignores the code that a
  constant condition excludes. In tailscale, syncthing, moby, caddy, prometheus, VictoriaMetrics, etcd, and proxy, this
  removes 1 finding, which is in correct code.
- After these changes, the complete corpus has 98 proven default findings (before: 76), and 1 of them is in correct code (before: 2).
  The ledger lost 6 entries: 5 responses whose connection the function closes when it returns, and `NewFileServer` in tailscale.
  It has 3 new entries, which are real races between requests: 2 in moby and 1 in vault.
- A finding of `resource-leak`, `goroutine-leak`, or `goroutine-race` is `proven` only if a run surely gets to the defect. Before,
  a branch that the program possibly never takes was also a proof. In the complete corpus, 13 findings changed from `proven` to
  `likely`: the 12 real ones depend on a setting, a flag, or an argument, and the other one was the last proof in correct code. A
  first version examined the phi values of an error again for each way to them. It needed more than 10 minutes for minio, and now
  needs 5 seconds.
- The same is true for the rules about locks, closed channels, pools, wait groups, string memory, and `unsafe` casts. In the
  complete corpus, 2 real findings changed to `likely`. A test runs a program with the defect for each rule that can be
  `proven`, and a similar correct program. It showed that `readonly-mutation` took a string from `unsafe.String` as memory
  that is always read-only, and that a late `t.Log` does not always panic.
- `nil-error-use` and `nil-result-use` can be `proven`. In the complete corpus, this gives 3 proofs, and all are real defects
  (bbolt, grpc-go, syncthing). The other findings of `nil-error-use` now name the condition that is not certain. One of them
  never occurs (consul): `fmt.Fprint` gives an error for each short write.
- Tests now write variants of the programs for the proofs, run them, and compare the result with gotcha. The first run showed 78
  false proofs. The main causes: a function that ends the program under a condition, a lock that an alias of the owner releases,
  and a repair through a stored address. All of them are corrected. In the complete corpus, 2 findings of `resource-leak` changed
  to `likely` (kubernetes, traefik), because the program possibly ends before the leak.
- A name that the author of the code selected is no longer evidence for a default finding. The tests analyze each test program again
  with names that have no meaning. This showed more than ten rules that needed a name. Some of them now read what the code does,
  for example if a function repeats a call after an error. The other findings are `unsupported`. In the complete corpus, 1
  real finding of `lost-fraction` changed to `unsupported` (nats-server): only the names tell that the number has a fraction of a second.
- `deferred-nil-error` can be `proven` if a run surely gets from the defer statement to a return statement with an error.
  `unchecked-iteration-error` can be `proven` for `database/sql` and pgx if the function surely returns no error after `Next` fails. In
  the complete corpus, this gives 5 proofs, and all are real defects (minio, vault).
- `lost-deferred-error` can be `proven` if the deferred function has the only copy of a failure, and the function surely gives a nil
  error before. In the complete corpus, this gives 1 proof, which is a real defect (moby).
- `self-deadlock` also finds a `continue` that keeps the lock in a loop with a counter, such as `for i := 0; i < n; i++` or `for range n`.
  Before, the statement `i++` joined the iterations with the lock and those without it. gotcha now calculates the condition of the
  second iteration, so a loop with only one iteration has no finding, in each form of the condition.
- The proofs of data races know more about locks. A deferred `Unlock` in a condition releases the lock that the caller cannot
  name. A boolean parameter can decide if a function gets a lock, as in `db.Txn(write bool)`. In the complete corpus, 8 more
  findings are `proven`, and all are real defects (minio, vault). A race is not `proven` if a middleware possibly holds a lock
  around the handler, also if the middleware is a method of an interface, keeps the handler in a field, or gets a list of routes.
- `map-use-after-unlock` can be `proven` if a method returns the map, as in `for k := range s.store.All()`. gotcha now knows which
  object has the map. `protected-data` gives no second finding for the same map.
- gotcha does not stop with a stack overflow if a loop makes an error from the error of the iteration before (gitea).
- A run on 30 projects that gotcha did not know gave 93 `proven` findings. One was false: hydra makes a tracer at its start, and a
  request replaces it only if it is not usable. `request-race` now names this condition, and is then only `likely`. The same is
  true for a finding in consul, so the corpus has 97 `proven` findings. These causes of false `likely` findings are also corrected:
  - `ended-context`: a function literal makes a new context in each run (dgraph, loki).
  - `nil-result-use`: a function literal puts the result in a variable of the outer function, and then examines it (seaweedfs).
  - `busy-wait`: the loop starts again only if a different goroutine changed the value between two reads (frp).
  - `missing-signal`: the wait group is an optional argument, as in `wg[0].Done()` (pocketbase).
  `goroutine-race` also took it that a field is nil in the first request, although a different function gives it a value. It now names
  this condition.
- `request-race` and `lock-order-inversion` could be `proven` although a request first waits for its turn. The code had the wait in a
  different function: a helper, a method value, a generic function, `once.Do`, an interface, a function in a field, or a different
  package of the module. gotcha now looks for such waits, and names the assumption that nothing puts the two accesses in an order.
  Not every wait gives a turn: a function can release its lock again, or wait only for its own goroutines. The tests also run small
  servers with 475 forms of a changed value, and 5 programs in which a request waits or takes a lock in many hidden forms. The
  corpus has the same 97 `proven` findings.
- The lock sets had an error for a function that releases the lock of its caller on only one path and then takes it, as in
  `if again { mu.Unlock() }; mu.Lock()`. They did not show the lock after the call, so `goroutine-race` gave a false proof.
- An experiment with `request-race` made a finding `proven` only if the program explains each condition on the way to the write. All 6
  proofs of this rule in the corpus changed to `likely`, and all 6 are real defects. Their conditions are about other data, such as
  the role of a user. Thus only a condition on the changed variable, or a possible wait, prevents a proof.
- A call returns in some run if the code compares the error that it gives. Thus more `deferred-nil-error` findings can be `proven`: 4 more in the
  corpus, and all are real defects (minio). A function that stops for one value of a parameter still prevents a proof.
- `unchecked-iteration-error` can be `proven` if the function keeps the error of a later step in a variable, as in the mssql plugin of
  vault. It gives no proof if a deferred function can change the error result. For a scanner, the assumption tells what can stop it: a
  line of more than 64 KB, or the connection.
- `unchecked-iteration-error` can also be `proven` for a function without an error result, such as `func (db *DB) Names() []string` or a
  handler, if the values go to its result or to the client. The same is true for a function that puts the values into a map or a slice of its
  caller, and then gives no error.
- `unchecked-walk-error` can be `proven` for `filepath.Walk`: it gives no file information for a file that it cannot examine, so it is
  not important if the top directory exists. The rule ignores a function for `WalkDir` that returns for the top directory first, and a
  function that first returns the error of a read of the same file.
- `use-after-cancel`, `unflushed-writer`, and `unchecked-walk-error` for `filepath.WalkDir` can be `proven`. Their assumptions excluded no run:
  the server can send the end of a body late, the data can be larger, and the caller of an exported function can give a directory that does
  not exist. The code must show the client, the use of the response, and a way without a failed write.
- Three rules assumed the intention of the author. They can now give `proven` if the language or the library documents the effect, and if the
  lost operation has no other purpose: `header-after-reply` for a different status code or for a header with a constant name, if other
  modules can give the writer of `net/http`; `wait-before-read` if a goroutine reads the pipe to its end and uses the data; and
  `drained-reader` if the code uses the data of a second read after a complete read. `defer-in-loop`, `removal-in-loop`, and
  `transport-per-call` stay `likely`: correct programs have the same code.
- `lost-deferred-error` can be `proven` for a panic of a function that the caller supplies, if a nil error is the only thing that the
  caller gets. A lost failure has no proof if other code can have the object, or if the function already examined an earlier call of the
  same method. With the two rules above, 4 more findings in the corpus are `proven`, and all are real defects (vault, kubernetes, hugo).
- `lost-deferred-error` ignores an error that only comes from the end of reads: `Close` of a file from `os.Open` or from an `fs.FS`, or of the
  body of a response. The function already has the data. Of the 7 such findings in the last two tests, none was important, and 4 were wrong.
- The lock sets know a lock that a deferred call takes, and the locks of functions that call each other. Before, a race or a deadlock
  could get a false proof if a request waits for its turn in such a function.
- `http-body-leak` examines each value and each use of the client in a local variable, an unexported field, or an unexported package
  variable. A client with a constant `Timeout` closes the connection later, so its finding now has a true assumption. A helper tells
  which parameter is its request: the caller shows the method and the context, and a caller that defers `cancel` has no finding. More
  forms of false proofs are gone, such as `req.Cancel`, and a package that changes `http.DefaultClient` or `http.DefaultTransport`
  through a different variable or function.
  Later, the search also follows parameters, choices between two clients, and exported names. Another package can give a plain client to
  an exported function, so one run has the leak. A helper also tells which parameter is the method of its request.
- `http-body-leak` gives no finding if each path reads the body to its end, as `io.ReadAll` and `io.Copy(io.Discard, ...)` do: net/http
  then releases the connection, also after a read error. Real servers show this. A copy to a writer that can fail is complete only after
  a success, and a JSON decoder, `bufio`, or `io.LimitReader` can leave data unread. This removed 2 false findings in tailscale. The
  rule does not report the one exception, corrupt gzip data. One call of `Decode` for JSON or XML leaves a part of a
  long response, so such a finding can be `proven`. The code must not ask which error it got, because `io.EOF` tells the end of the body.
- The end of a context closes the rows of `database/sql` and rolls back its transactions, but it does not release a connection or a
  statement. `resource-leak` and `http-body-leak` now use one search for this end. They give no finding if the function always causes the
  end, and a proof if the context surely never ends. A test with a counting driver compares about 50 functions with what really occurs.
- A call with a context that already ended gives only an error, so these two rules no longer report it. This includes a time limit in the
  past. An unrelated `defer cancel()` does not hide a leak.
- `resource-leak` also finds a `QueryRow` without `Scan`, a transaction that the code uses with `tx.Stmt`, a statement that stays open
  after the close of its `sql.Conn`, and values that only a slice of the function keeps.
- A call as a statement, such as `db.Query("x")` or `http.Get(url)`, now has a finding. Before, only the form with blank variables had
  one. A garbage collection closes an ignored file, but not a result set, a transaction, a statement, or a response.
- The client of a method value, as in `get := client.Get`, is now unknown. Before, the rule could prove a leak for a client with a time
  limit. The findings of the corpus did not change.
- `nil-result-use` gives no proof if a caller already knows that the value exists.
- `deferred-nil-error` is `proven` only if the deferred code surely uses the error for an effect. `lost-deferred-error` has no proof if an
  earlier call possibly released the same object and the deferred code selects some errors. The corpus did not change.
- One search now makes each proof. A finding is `proven` only if one run can take its complete way. The search keeps what each way
  knows: nil checks, bools, numbers, lengths, the status of a response, `errors.Is`, and variables. It does not take a step that these
  facts exclude. If it cannot express an earlier condition about a value, a later condition about this value gives `likely`.
- The same search examines the functions that a call runs. A call can fail only if a run of the function gets to the failure and returns
  the error with these arguments. A package variable, a deferred function, a wrapped error, or a loop counts only if the code shows it.
- A call can succeed, or fail with a different error, only if a run of its function shows this for the arguments. The results of one call
  are related to its error. The search knows the object in a package variable that no code replaces, such as `io.Discard`.
- Each form that the search does not know gives `likely`. The 309 findings of the corpus stay, but only 85 of them are `proven`, and not
  106: 22 proofs had no sure run, and one proof is new. Some of the 22 are real defects that the search cannot show yet.
- The search does less work that no rule uses, with the same findings. In comparison with the older proofs, it needs about 6 % more CPU
  time on badger, 3 % more on pebble, and 37 % less on sqlite.
- The search knows a function or an object that the code keeps in a field of a local struct, also for a method value. This removes three
  forms of false proofs.
- `json.Unmarshal` and similar functions can fail for a text from a file, a server, or a command, because this text can be wrong. The
  function must not change or examine the text before. One finding of the corpus is `proven` again (syncthing).
- The search sees which function a field or a variable has after a helper, a function literal, or a copy of the pointer changes it. If
  this function always fails, the call cannot succeed.
- The search also follows an object from a constructor of the package that returns a pointer.
- `use-after-error` knows a function of the package that returns the response of a request, as it knows `http.Get`. This gives one new
  finding in the corpus, a real defect in tailscale: 310 findings.
- The meaning of `proven` is now the same for all rules: the code allows at least one real run in which the bug happens, and gotcha can
  describe this run. A finding is `likely` if gotcha sees a specific reason that possibly excludes the run, or cannot follow a part of
  the code.
- The race rules now examine the complete way to both accesses: from the start of the handler or the function, through the calls and the
  `go` statement. Before, a request that never gets to the write could have a proof. For each condition on the way, gotcha looks for a
  source that gives the necessary value: a store, a request, a file, the environment, or a result of a different package. If there is a
  source, the condition does not prevent a proof. If the code excludes the value, there is no finding.
- gotcha asks about a condition only if it is on the way of a possible finding, or on the way from a handler that a different package can
  register. First, a brief search looks for a short way. The complete search follows only if the brief one does not find a way. In
  comparison with the version before this change, the analysis needs 11 % less work on nats-server, about the same on badger, consul,
  moby, and vault, 2 % more on gotcha, and 2 to 5 % more on sqlite and prometheus.
- The conditions of one way must agree. A value from a branch, a store, or an argument also needs the conditions of its source. If the two
  sides of a race examine the same variable, and gotcha cannot show that their conditions agree, the race is `likely`.
- gotcha also sees a store in a function that the code calls through a method value, a callback, or an interface of the package. A loop over
  a list that no code sets has no iterations.
- A way to a race can go through more than one package. The complete program then shows which conditions matter for its findings. gotcha
  analyzes the packages of these conditions again, and decides them. Thus no finding depends on a condition that gotcha did not examine.
- Four races of the corpus had a proof before, and are now `likely`. All four are real defects. In three of them (minio), gotcha cannot
  follow the check of the signature of a request. In nats-server, the way compares two values from a map. gotcha also does not follow a
  pointer to a package variable that the code gives to a helper.
- The leak and error rules use this definition too. Before, a condition on the way prevented a proof unless something outside of the program
  decided it. Now, gotcha looks for a source of each value that the way needs, also in the functions that the way calls. It follows the one
  object of the run, through the callers and the stores, and compares the conditions that depend on each other: two results of one call,
  the parts of one response, or the length of one list.
- A way that cannot occur does not count: a loop over a list that is always empty, a step for which the results of one call exclude each
  other, or a function that never succeeds for these values. A leak of a response that needs a rare status names this status.
- If other code cannot call a function, one of its known calls must permit the way: gotcha compares the conditions around the call with the
  conditions in the function. What a caller knows about a name does not tell if a file or a server gives an error, or which data it gives.
  Two copies of a struct have the same fields, and a loop over a list has no iterations directly after the code
  removes all elements from it.
- With these changes, the corpus has the same findings, and 86 of them are `proven`. Five proofs are new: three `deferred-nil-error` findings
  in minio, and two `resource-leak` findings in syncthing. Two proofs of real leaks in prometheus (`tsdb/repair.go`) are lost: gotcha does
  not show that the list from `blockDirs` can have an element. The analysis executes 1.4% more instructions for badger, 3.8% more for
  prometheus, and 0.9% fewer for gotcha.
- A race needs two runs that one run of the program can start. gotcha gives no proof if the two starts are in different branches of one
  `if` statement, or in different commands. If their conditions possibly exclude each other, the finding is `likely`.
- gotcha knows that a flag puts two accesses in an order if code sets it while it holds the lock, and that only the first run gets to some
  code. A flag does not count if a call between its check and the access can release the lock, or if gotcha does not know the call.
- gotcha knows that a program makes only one object of a type if one call that runs once makes it.
- The gap of a finding names the side for which gotcha knows no run.
- gotcha knows that the list from a function of the package can have an element: it looks for a run of the function that gives one. The two
  leaks in prometheus stay `likely`, because the list needs a text that the function `ulid.ParseStrict` accepts, and gotcha cannot name one.
- Two conditions about the length of one list fit together if one length fulfills both, such as `len(items) > 10` before a loop over `items`.
  gotcha also knows the length of a list such as `[]string{a, b}`, and the lists that the callers of a function give it.
- A function such as `strconv.Atoi` can fail for each text with some constant part, such as `"x" + name`. The code after it has no proof
  then: gotcha calls the function with sample texts for the parts that it does not know.
- `write-under-rlock` also reports a function that reads a field and then writes it
  under only a read lock.
- A write that completes a new object does not hide the lock that protects the data.

The benchmark is also more exact. It had missed three races
that gotcha already found, so the real gain of that work was 29 to 31 races. The
benchmark expected 32 after that work.

## Removed rules

These rules are no longer in gotcha:

- `uintptr-safepoint`, `legacy-header`, and `cgo-nested-ptr`. They had no finding in the 25 projects of the corpus and in 24 other projects,
  but they needed an analysis of the origin of each pointer, with facts of other packages. `readonly-mutation` stays, and now follows a
  string only in one package.
- `always-true-check`, `chained-context`, `cond-wait-unlocked`, `duration-product`, `empty-json`, `inverted-guard`, `lost-buffer`,
  `range-variable-change`, `recursive-glob`, `refused-command`, `stuck-flag`, `unchecked-search`, and `untrimmed-line`. They had no finding
  in the 25 projects of the corpus and in 24 other projects, but each one needed its own code. All of them were opt-in rules, except
  `cond-wait-unlocked`.

`write-through-shallow-copy` also has no finding in these projects. It stays, because only this rule finds the race kubernetes `317c96a062`
of the benchmark.

## Removed parts of the proof search

A study of 2026-12-28 looked for code of `internal/outcome` that changes no result. Switches turned off 55 parts, alone and together, for
all proof tests and for 49 projects with 769 findings, of which 131 are proven.

- 30 parts are no longer in gotcha. Without them, all proof tests pass, and no finding of the 49 projects changes. Each part only accepted
  one more run, or one more source of a value, as possible.
- Three more parts also changed no result. They stay, because they can also tell that a run is impossible, and thus prevent a false proof.
- One part had no effect on the proof tests and on the projects, but it prevents a false proof in a test of `internal/integration`: a
  different place of the program possibly reads the same environment variable, and ends the program for some values.
- The other parts stay, with one exception below. Tests of the package or of the proofs need them, also if no project does.
- The exception is the search for the named errors that a call can give, such as `io.EOF` or `os.ErrNotExist`. It is also removed. It
  only accepted more runs as possible, and no finding of the 49 projects needs it. The loss: gotcha cannot prove a defect that occurs only
  after a test finds one given error. Examples are a leak after `err == io.EOF`, and a caller that uses the `nil` of `return nil, nil` for
  a missing file. gotcha still reports these defects, as `likely`.
- No group of parts saves CPU time. The total was 1688 to 1743 seconds without the groups, and 1723 seconds with all parts.
- Lower limits of the search are not possible: one correct proof is lost.

The study also found two searches that did not end, and a function that can fail as a proof for a function that can succeed. Both are
corrected.

## New race rules and corrected proofs

The work of 2026-12-28 follows a study of 57 real races. The rule for it: a new race rule is off by default until at least half of its
findings in a new sample are real.

- `request-race`: a call that the search cannot follow, such as a function field, a `sync.Locker`, or a `context.CancelFunc`, is now a
  possible signal or a possible wait. Six correct programs lose a false `proven` finding. In 25 projects, no proof changes.
- `contract-race` finds a `net.Conn` or an `http.RoundTripper` whose methods change a field without a lock. It finds 2 of the 57 races. In
  145 packages of 10 new projects and their dependencies, all 8 findings break the contract, but only 2 are clearly a race in real use. One
  more is not clear. It is off by default.
- `possible-write-under-rlock` finds a write with only a read lock if the callers are not known, or if the write changes an element. It
  finds 2 of the 57 races. The 3 findings in 13 projects are real, but the forms of the rule come from these projects. In 12 other projects
  and 366 packages of dependencies, 1 of 2 defects is real. It is off by default.
- `unrelated-wait-race` finds a race that `goroutine-race` hides because a wait is between the two accesses. It compares the names of the
  channels, locks, groups, and atomic values: only a wait for the same object is an order.
  - The first version was silent at each call that the search cannot follow. It had 2 findings in 25 projects and none in 40 new ones.
  - The second version names such a call as an assumption, so a finding is `likely` and never `proven`. In the same 40 projects, 23 of 26
    findings are real, and they come from 16 different defects. 8 of the 23 have one cause. 6 of the 26 are in test code, an example, or a
    load test. In the 25 projects that the work used before, 11 of 13 are real.
  - The 5 wrong findings have an order in a different package: a wait group of a library, and an `io.Pipe`.
  - In a second sample of 60 new projects, 19 of 21 findings are real. The list of projects, the versions of gotcha, and the meaning of
    "real" were fixed before the first scan, and the reader did not see the assumptions. One project did not load, and 9 loaded in part.
    The findings are in 11 projects, and the 19 real ones are 15 different defects in 10 of them. 6 of the real findings are in test or
    load test code. No finding is `proven`. One real race is improbable: a change of the configuration must come at one exact moment.
  - The 2 wrong findings of this sample have one cause, in elvish. A library call starts goroutines that call two functions of the caller,
    and returns a function that waits for them. gotcha does not follow a wait in a function that a call returns.
  - In the two samples together, 42 of 47 findings are real. The limit for a default is 1 wrong finding in 20.
  - A larger sample has 300 new projects in two parts. The rules for a verdict were fixed before the first scan. A finding is wrong if each
    run without an order needs a different race first. A less strict count accepts any run without an order.
  - The first part has 200 projects, and 194 loaded. 10 of 77 findings are wrong (13%), or 8 in the less strict count. Two corrections came
    from this part: gotcha now sees that each run waits for the goroutine, and it sees a `sync.Once` of a different package. With them, 4 of
    71 findings are wrong. This figure is too good, because the corrections came from the same projects.
  - The second part has 100 projects, and gotcha had the corrections before the scan. 99 loaded, 29 of them only in part. 7 of 40 findings
    are wrong (18%, 95% interval 7% to 33%), or 5 in the less strict count (13%, interval 4% to 27%). The 33 real findings are 26
    different defects. This is above the limit for a default.
  - 11 wrong findings stay in the two parts. Each line gives a fact that gotcha does not know, with the projects of all samples. In the two
    parts, no fact removes more than 2 wrong findings, so none is worth its code now.
    - The result of a function tells the caller that the wait occurred (nextdns).
    - The end of the data of an `io.Pipe` comes after the last write (incus, minio).
    - A type of a library contains a wait group (minio, interactsh, naabu).
    - A function that a call returns waits for the goroutines (elvish).
    - A library result is not nil if its error is nil, so a write runs only one time, before the `go` statement (hysteria).
    - The goroutine uses the object only after a message, and the sender gets the object after the write (TarsGo).
    - The condition of the access is always false (tendermint, versitygw).
    - `singleflight.DoChan` sends its result only after the function returned (kyverno).
  - Known gap: the rule does not report the race on the data if a wait without a condition is between the two accesses, but the signal does
    not come from this goroutine after its access. Eight small programs show it. The signal can come from the starter, a second goroutine,
    the caller, or a context. It can come before the access, or the channel can already contain a value. The variable can get a new channel
    after the start. In a loop with a time limit, the goroutine of an earlier attempt can give the signal.
  - A first form for a default reports only the findings that assume nothing about a condition or a value. The 111 findings left in the 300
    projects suggested it, because 23 of them pass and all 23 are real. The filter, the list, the rules for a verdict, and the limit of 5%
    were then fixed for 300 unseen projects. 290 loaded, 79 of them only in part, and two readers judged each finding. 38 of 104 findings
    pass, and 3 of the 38 are wrong (8%, 95% interval 2% to 21%). Thus this form failed. The 35 real ones are 33 different defects.
  - The 3 wrong ones have an order by the end of an `io.Pipe` (kubesphere), an order by a channel in a different package (telepresence), and
    an access that never runs (crane).
  - A second form for a default had the same filter and two corrections for the causes of the 3 wrong findings. It reports no race after a
    wait on a channel that no code sets. This correction is in gotcha. It also hides a finding if an object links a function of a different
    package to the goroutine, such as the two ends of a pipe: the function possibly waits for the goroutine. In 64 projects that were known
    before, 65 findings pass, and all 65 are real.
  - The second form also failed. The binary, the list, and the rules were fixed for 350 other unseen projects. 334 loaded, 70 of them only
    in part. 35 of 148 findings pass, in 28 projects. Two new readers, who did not write the code, gave the same verdict for each of the 35.
    5 are wrong (14%, 95% interval 5% to 30%). In the less strict count, which accepts any run without an order, 4 are wrong (11%, interval
    3% to 27%). The 30 real findings are 30 different defects. The limit was 1 wrong finding.
  - The 5 wrong findings have 4 causes. The first two are of a known kind, and the last two are new:
    - A function of the same package tells with its result that the wait occurred (agent-deck), as in nextdns.
    - A library closes its result channel only after the goroutine closed the channel of its input (cozy-stack). As in telepresence, the order
      is a channel in a different package. Both goroutines use the input channel, but the assumption about a linking object did not see it.
    - A loop ends only after a connection to an address that it read under the lock, so the write came before
      (aws-lambda-runtime-interface-emulator, 2 findings).
    - Only one of the goroutines can fail, so only one can write (amazon-ssm-agent). This is the finding that the less strict count accepts.
  - The two forms together have 8 wrong findings of 73 in unseen projects (11%, interval 5% to 21%). The corrections did not lower the rate
    on new code: 3 of 38 were wrong before them, and 5 of 35 after them. Each set of new projects shows causes that the corrections do
    not know. A result of 0 wrong in known projects thus says little about new ones.
  - The filter and the assumption about a linking object are not in gotcha. The code of the assumption is in #560, which is closed without a
    merge. The rule stays opt-in.
  - It finds 1 of the 57 races (opentelemetry-go), and 2 of 5 races that the study found in the 25 projects.
- `goroutine-race` reported a correct program as `proven` if a caller holds a lock until after the write, and the goroutine takes the same
  lock before its access. The release of the caller is not in the function that starts the goroutine. Now the rule asks for each such
  finding which callers hold the lock, and if each path of the goroutine takes it. One caller without the lock is enough for a proof. If a
  caller is not known, or if two pointers can lead to one lock, the finding is `likely`. The race detector ran on 61 small programs. 21 of
  the 29 correct ones had a `proven` finding, and now none has. Each finding for the 32 programs with a race stays. For 9 of these, the rule
  was silent before and still is, for example if the starter takes the lock only after the `go` statement. In 25 projects, no finding
  changes.
- Three more forms of a lock gave a false proof of `goroutine-race`. Each one is now `likely`: a goroutine releases the lock for an other
  goroutine, a goroutine releases a local lock for its starter, and a caller in a different package holds an exported lock. gotcha cannot
  know all code that releases such a lock, so none of these orders is sure. 12 of 17 small correct programs had a false proof, and now none
  has. The finding of each of the 14 racy programs is the same as before. The search for the callers that hold a lock visited each way to
  the function. For 24 levels with two callers each, it did not end in 40 seconds. It now visits each caller once.
  - The rule first looked for the release after the access of the goroutine. It did not see a release through a `sync.Locker`, a method value,
    or a function that gets the lock, and 20 more correct programs had a false proof. Now the question is the opposite one: the starter holds
    the lock and does not release it, and the other side takes it again. Thus other code releases it, and the finding is `likely`, unless
    gotcha sees a release that can come before the access. No proof of 15 programs with a race is lost.
- `goroutine-race` reported a correct program as `proven` if the wait is in a called function that has also a path without a wait. An
  example is `io.ReadFull`, which returns at once if the buffer is too short. Now the rule examines each such call.
  - If a call possibly waits, the finding is `likely` and names the call. If not, it is a proof as before.
  - 15 of 57 programs with a pipe, a connection, or a command had a false proof. Now they have a `likely` finding. In 25 projects, no
    finding and no proof is lost.
  - Rejected: no finding if a standard function gets an object that the goroutine also uses. A file on a disk never waits. This hid 18 of 24
    small programs with a race.
  - Rejected: no finding if the function makes the pipe itself and its complete use shows an order. This is correct, but it needs many
    conditions, and no finding of the 25 projects needs it.
  - Rejected: each function of the standard library that can wait counts as a wait. This hid 3 findings in tailscale, and all 3 are real.
    `net.Interfaces` waits for the kernel, and not for a goroutine.

## A search that used all memory

A scan of go-libp2p used more than 12 GB, also with only the default rules. The cause was one function: `ln.server = http.Server{Handler: ln}`
makes an object that contains itself. The search for the calls of a handler described each place by its complete path of fields, and such an
object has paths of any length. The search did not end. The package `vm` of yaegi had the same cause. A place now names only the last
address where the code stored the handler, so the number of places has a limit, and the search finds the same calls. A scan of go-libp2p now
needs 0.4 GB and 5 seconds.

After this correction, a scan of the package `vm` of yaegi still did not complete in 15 minutes. One function has 1999 blocks, with 999
function literals behind a chain of 999 conditions. The name of a value has all blocks that exclude the place of its launch, and each name
compared all conditions again: the time grew with the 4th power of the number of literals. The exclusions of a block now come from those of
its dominator, so each pair of conditions is compared once. A scan of the package needs 17 seconds and 1.3 GB. It has no finding with the
default rules, and 6 with all rules. All 6 are in correct code: 5 of `mixed-atomic-access`, and a write to a nil map that shall panic.

## A goroutine that waits only in some runs

`goroutine-leak` examined only the waits that each run of a goroutine reaches. It was silent if the goroutine could return first, for example
on an error before its send. But one run is sufficient for a proof: the goroutine gets to the send, and the function returned before. Now the
rule examines a send that only some runs make, if the channel has no buffer. It also examines a receive after a possible return.

- In 25 projects, the first trial version had 7 new findings, and 5 were real. The other 2 had one cause: the function returned with a value
  that the goroutine sends only if it does not wait. The rule now sees that such a receive does not end while the goroutine waits.
- The final version has 5 new findings in the 25 projects, and all are real. No finding is lost.
- The trial version also examined 239 more modules. 15 of them have a finding of this rule. In these 15, the final version has 6 new findings,
  all are real, and no finding is lost.
- All 11 new findings are sends. The receives gave no real finding.
- A step of the function that possibly excludes the wait gives a `likely` finding with an assumption. The rule is silent if each way to a return
  surely excludes the wait, for example because the function and the goroutine examine the same condition.
- The rule stays silent if the goroutine first needs a value from the function and can end without it, as a worker does. This hides a real leak
  if the function sends the value and then returns.
- Rejected: the same for a send in a `select`. It gave no new finding.

## The return statement of a proof

Some findings named one return statement, but their proof came from a different one. The search accepted a way to any return statement. Thus
`missing-unlock` gave a proof for a return that no run reaches, and an assumption for a condition that the return does not need.
`goroutine-leak` named such a return. Now the search tells for which statements its answer is correct. If a condition that is not clear selects
the statement, `goroutine-leak` names each of them. An assumption about a race also named a condition for which each result leads to the
access; now it does not. In 25 projects, no finding, proof, or assumption changed.

## A search with no end

gotcha stopped with a stack overflow on one of 300 projects, with the default rules. The cause is `all = errors.Join(all, err)` in the body
of a loop over a function, for example `slices.Backward(files)`. The body of such a loop is a function literal, so this line is the only
assignment of the variable that the code shows. The engine took the call as the one value of the variable. Its argument is the variable
again, so the search had no end. Now a variable whose only assignment reads the variable has no such value. `address = address + "/" + part`
in a function literal had the same effect.

- Rejected: a guard in the search for the success of a function. The searches for a text and for a value need the same guard, and the
  correction in the engine already ends each of them. In 774 generated programs, no search met its own question again.

A second search had no end on one project of a later scan. It looks for the functions that possibly do not return, and for the arguments that
cause this. It continues until no answer changes, and it compared the conditions in their order. If a function calls itself with exchanged
arguments, each round finds the same conditions in a different order. Now only a new condition is a change.

## A search that repeated its questions

Two of 300 projects had no result after 600 seconds. Each of them uses a package with functions that call themselves or each other many
times: a compiler for scripts, and the visitor of an SQL parser. To know if a test can find each error of a function, gotcha examined the
function again for each call, down to a depth of 5. With 60 calls, this is 60 to the power of 5 searches. Now a search keeps its answers. An
answer also counts for a different call if the arguments give the same answers to each question that the search asked about them. The two
projects now end in 34 and 54 seconds.

## A limit for the work of one package

Four projects of the scans had a search with no end, or one that did not end in 10 minutes. Each cause has a correction, but the next
project can have a new cause. Now gotcha counts the work of its searches for each package: the blocks, conditions, and values that they examine.
At 200 million units, or at 50,000 calls in progress, it stops the analysis of the package and prints an error. The other packages have their
usual results. The count does not depend on the speed of the computer, as a time limit does. It can differ by less than 1 % between two runs,
because the analyzers of a package work at the same time.

- In 25 projects, the largest of 12,249 packages needs 20 million units, and only 2 packages need more than 10 million. No finding changed.
- With one correction taken back at a time, each of the four projects ends in less than 200 seconds, with an error for one package.
- Go stops the program at a stack of 1 GB, and no code can prevent this. At the limit for the calls, the stack of the known case has 17 MB.
- Rejected: a normal answer "not known" at the limit. Each search then needs a correct answer for this case, and a wrong one can make a
  finding `proven`.
- The limit also counts the questions about the doubts of the findings, which the driver asks after the rules.
- 10 searches examine each function of the package again until no answer changes. They now use one function, which also counts: `Repeat`. Such a
  search had no end in hprose-golang.
- These parts have no limit: a loop that uses none of the seven counted functions, the step for the complete program (`Finish` and
  `Undecided`), the type checker, and the build of the SSA program.

## The importers of a package that gotcha cannot analyze

After an internal error in one package, or at the limit for its work, the report also lost all packages that import it. hprose-golang lost 21
packages for one. Now only the package itself has no findings. Its importers have no facts about it, so each of their findings has an
assumption that names the package, and is not `proven`. A race also gets this assumption if a package that calls its code has no facts.

- For a trial, one much-used package failed on purpose, 42 times in 11 projects with the default rules. The packages that did not fail lost no
  finding and got one new one, in moby: a field that only init functions change. The complete program excludes it, but the trial version did not
  use this evidence. Now it does, unless the package with the error is a part of the project.
- A package that does not compile still hides its importers: they have no types.

## A panic that hid the findings of a package

A default run on 3 of 350 projects (upterm, vacuum, and neuvector) had an internal error in one package. A run then loses all findings of
this package, and other packages do not get the facts about it. In neuvector, 48 of 89 findings were missing.

gotcha notes each place where the code gives a function to a goroutine. A finding is `proven` only if a run surely gets to this place. For a
store in a field of a library, and for a conversion to a named function type or an interface, gotcha did not note the place. One line can give
the function two times: `repeat(turn, a.work)` converts `a.work` to the type of the parameter, and then makes the call. The second place had no
number, and the code used it as an index. Now each such place has a number.

- Without the call, nothing stopped, but the finding had no assumption about the place. Thus a finding for a store behind a condition could be
  a false proof. Now it names the place, unless each run gets there.

## The place that gives a handler to a server

A finding about two requests was `proven` although no run registers the handler. Small complete programs with a condition that is always false
show it for a gRPC service, and for each kind of handler if the code converts it before the condition:

```go
h := http.HandlerFunc(s.get)
if debug {
	http.Handle("/", h)
}
```

gotcha took the place of the conversion, but a conversion gives nothing to a server. Now it follows the result of the conversion to its
direct uses. A call of a different package, or a store in a field of a different package, is the place, and a run must get there. gotcha also
follows two common forms of functions with one return statement:

- A wrapper gets the handler, and returns it or a function literal that calls it. A run must get to the use of the result and to the call.
- A function returns the handler. A run must get to the use of the result of one of its calls.

Each other use gives an assumption, because gotcha does not follow the handler: a table, a field, a variable with two possible handlers, a
capture by another literal, or a different function of the package.

- If gotcha cannot decide a condition before the registration, the finding is `likely` and names the condition. Before, `net/http` handlers had
  no such assumption. If a condition in the run of the handler is not clear, the finding names only this one, because it tells more.
- A correct proof becomes `likely` if the program registers the handler from a table, or if only some calls of a function register it, as in
  `for _, on := range []bool{true, false} { s.register(on) }`.
- In 25 projects with all rules, each of the 89 proofs stays, and no finding is lost or new. 5 `likely` findings have one more assumption. No
  project shows the wrong proof: only the small programs do.
- Without the two forms of functions, correct proofs of 8 programs in `internal/prooftest` became `likely`. The 25 projects do not show this
  loss, because they have few proofs.
- Rejected: a search that follows the handler through all these forms, and accepts one call of a function. It needs about 370 more lines, and
  it keeps no proof in the 25 projects.
- Known gaps: the finding is still `proven` if no server gets the router of the handler, if the server never starts, or if the registration is
  in a function literal that no run calls.

## The default rules on 200 new projects

Until 2026-12-29, the only rate for all default rules came from the reviewed projects: 7 of 307 findings are in correct code (2 %). These
projects were used to correct gotcha, so the rate says nothing about new code. This measurement gives the rate for new code.

- **Method.** The list, the meaning of a verdict, the selection of the findings, and the limits were fixed before the scan. The list has public
  Go projects of GitHub with 100 stars or more and a change in 2026, in a random order. Projects that gotcha saw before are excluded, as far
  as their names are known. 160 are applications and 40 are libraries.
- **Scan.** Version 0887e108 gave a report for 199 of 200 projects, without a crash or a time limit. One project needed more than 4 GB of
  memory. In 18 projects, some packages did not load. 101 projects have a finding. There are 836 findings, and 211 are `proven`.
- **Verdicts.** The sample for the rules has at most 40 findings of each rule, and at most 5 of one project: 463 findings. The sample for the
  proofs has 150 of the 211. Together, they are 536 findings. Two readers judged each of them, without the level or the opinion of the
  other one. For the question "wrong or not", they agree in 504 (94 %). A third reader decided 86 findings.
- **Result.** 104 of 463 findings are wrong. With weights for all 836 findings, this is 20.5 % (95 % interval 13.1 % to 29.1 %). 31.8 % are real
  without a practical effect, 46.9 % are real with an effect, and for 4 findings the readers could not decide. `likely`: 25.2 % wrong
  (14.9 % to 38.0 %). `proven`: 8 of 150 (5.3 %, 2.3 % to 10.2 %). For one more proof, the bug exists, but not in the described run.
- **By rule.** The limit was 5 % in the plan. After the verdicts, it was changed to 10 %. 3 rules pass: `http-body-leak`, `request-race`, and
  `resource-leak`. With 5 %, `resource-leak` fails (4 of 40). 5 rules fail: `nil-result-use`, `unlocked-field-access`, `use-after-error`,
  `unchecked-iteration-error`, and `nil-error-use`. 53 rules have fewer than 20 judged findings.

These are the causes of all 109 wrong findings, 5 of which are only in the sample for the proofs. They are 72 defects in 45 projects.

| gotcha does not know that... | Findings | `proven` | Projects |
| --- | --- | --- | --- |
| this call cannot fail | 21 | 0 | 15 |
| no code calls the function | 17 | 8 | 8 |
| the called function excludes this value | 15 | 0 | 9 |
| no second run exists at the same time | 13 | 0 | 5 |
| nothing depends on the situation | 7 | 0 | 6 |
| the project cannot be built for 32 bits | 6 | 0 | 2 |
| the source of the data is trusted | 6 | 0 | 5 |
| an earlier condition of the function excludes the way | 5 | 0 | 5 |
| the called function never returns | 4 | 0 | 2 |
| the start of the program examined or set the value | 4 | 0 | 2 |
| the outside data has a limit | 4 | 0 | 2 |
| an earlier step always fails | 4 | 2 | 2 |
| no code closes the channel | 3 | 0 | 3 |

- An example of the first cause is `http.NewRequest` with constant arguments. An example of the third one is a function that gives nil only
  for a nil argument.
- 12 kinds of assumption are in 62 of the 99 wrong `likely` findings. Of the kinds with 20 or more findings, the worst ones are "The caller
  does not know in a different way that the value exists" (9 of 22), "The call can fail with these arguments" (7 of 20), and "Another
  goroutine uses the same object at the same time" (10 of 35).
- **Verdicts that depend on a judgement.** Five verdicts can also have a different answer. Is a library that exists only for 64 bits a proof
  that no 32-bit build exists? Does a coarse score in a game have a practical effect? Does a run count that only a test makes (2 findings)?
  Can the login page of a network be the answer of an address that always gives 204? With other answers, the rate stays between 20.3 % and
  20.8 %.
- **Limits.** The readers are language models, and nobody ran the projects. The measurement says nothing about the bugs that gotcha does not find,
  or about opt-in rules. Only 7 of the 171 judged proofs are about races or locks, so it says little about them. The 200 projects are now
  known, so a corrected version needs other projects.

## The last test of the default rules

The corrections after the first measurement needed new projects. 150 projects were selected together with the first 200, in the same random
order, and nobody scanned them until this test: 120 applications and 30 libraries. Version 26e78d37 has all corrections.

- **Rules of the test.** They were fixed on 2026-12-29, before the scan of the 150 projects: the version, the selection, the meaning of a
  verdict, and the limits. A rule passes only if at least 20 `likely` findings of at least 5 projects were judged in both groups together, at most
  10 % of them are wrong, the 150 projects alone do not say the opposite, and they have at least 5 of the findings.
- **The first 200 projects again.** 42 of the 836 findings went away, and 1 is new. Of the 33 judged ones that went away, 25 are wrong, 4 are real, and
  4 are real without a practical effect. A finding that stayed kept its verdict. A finding counts as removed only if the correction uses a fact of Go or of a documented
  library, and nothing of the project.
- **Findings that are not a loss.** 3 of the 4 lost real findings are in code that only tests use. The user had decided before that a default run does not
  report such code. For this reason, the 3 findings are neither a loss nor a gain. This rule was added after the result of the 200 projects was known, and before
  the scan of the 150. It changes no default. The fourth finding is of `archive-path-escape`, which is opt-in now.
- **The 150 new projects.** 147 have a report. One needed more than 4 GB of memory, and two did not load. There are 405 findings in 80 projects, and
  91 are `proven`. 354 were judged, with all the proofs. The readers did not see the level of a finding.
- **Result.** 1 of the 91 proofs is wrong (1.1 %, 0.0 % to 6.0 %). With weights, 21.7 % of all findings are wrong (14.5 % to 31.0 %), and 27.6 % of the
  `likely` ones. 1 rule passes, 17 fail, and 60 have too few findings. [STATUS.md](STATUS.md) names them.
- **Rules near the limit.** A new reader judged 48 findings of 11 rules again, without the earlier verdicts. No result changed. One finding decides
  `request-race`: a fake server that only tests use, and that gets no two requests at the same time. All readers but one call it wrong.
- **The first group did not show the rate of new code.** After the corrections, 15.6 % of the findings are wrong in the 200 projects, but 21.7 % in the 150. The
  intervals overlap, so this can also be chance. For the same reason, the test does not show that the rate on new projects is better or worse than the
  first 20.5 %. The proofs are better: 8 of 150 were wrong before, and 1 of 91 now.
- **Decision of the user.** By the rules of the test, only the proofs and `http-body-leak` stay visible by default. This hides about 87 wrong findings in the 150
  projects, but also about 147 real ones. The user decided that `likely` findings stay visible for now. The work is to make more findings
  `proven`, and to remove wrong ones.
- **Code that nobody uses.** For an exported function without a caller, the readers used the rule for libraries: other code can call it. The last reader did not do this
  for packages of an application. With the rule for libraries for these five findings, only `request-race` has a different result.
- **Limits.** The readers are language models, and nobody ran the projects. The rate of a small group of rules, selected with the same data, is too good. The causes
  of the wrong findings in the 150 projects were not grouped. All 350 projects are now known, so the next test needs other projects.

## The test of 2026-12-31 and the contracts of the standard library

A default run of version 6779378c was measured on 120 new projects. [STATUS.md](STATUS.md) has the result and its limits.

- **Method.** The rules were fixed before the scan. The projects were selected in the same way as for the last test. The scan has 911 findings. A sample
  of 240 findings has weights, with a limit for each project and rule. A second sample has 100 of the 553 proofs. The first reader judged all 328
  findings, and the second reader judged 198 of them, with each one that the first reader called wrong. They agreed on 188.
- **Two ways to count.** One project has 362 findings with one cause, and the ones that were judged are real. With weights, 2.4 % of all findings
  are wrong. With at most 5 findings for each project and rule, 7.5 % are wrong. The second number says more about a usual project.
- **The present version on the last test.** On the 80 projects of that test with findings, the rate goes only from 21.7 % to 18.7 %. 15 of the 75
  wrong findings are gone, and also 7 of the 169 real ones. So most of the difference between the tests has a different reason: other projects, or other
  readers. For a usual new project, 5 % to 15 % is the estimate.

The 21 wrong findings of this test have many causes. Five of them, and the run of one more proof, needed only documented contracts (#641):

- `ReadAt` gives an error if it reads fewer bytes than the length of the buffer. `Write`, `WriteAt`, and `io.ReadFull` do the same. After a check
  that the error is nil, the count is thus the length of the buffer. `syscall.Write` is different, so only methods count.
- `fs.Glob`, `filepath.Glob`, `path.Match`, and `filepath.Match` fail only for an incorrect pattern. A correct constant pattern cannot fail.
- `unflushed-writer`: code can read the start of a buffer, end the writer, and then read the rest of the same buffer. This is no loss.
- `resource-leak`: a small constant text for a new `bufio.Writer` stays in the buffer, so the write gives no error. The described run now returns
  later, for example after a failed `Flush`.

Four more needed a small fact (#642): a method that no code can call (see below), a value in `XMLName`, a constant with a unit of package `time`, and
`Wait` of a command, which closes its pipes.

Later, one more `proven` finding of `unflushed-writer` was wrong: the code calls `buf.Bytes()` before `Close`, but it does not use the result. It
sends the complete buffer after `Close`. A call of `Bytes` or `String` whose result has no use reads no data now.

In the 120 projects, each of the two changes removes 5 findings. 9 of these 10 had a verdict, and all 9 are wrong. The tenth is the same method for a
different database. The instructions change by +0.1 % and +0.3 %. In 267 more projects, no finding goes away. In all 387 projects, no finding is new or
has a different level. 17 findings name a different return statement, because a finding now prefers the return that needs the failure itself. All 17 are
possible. The rate of the test with the changes would be too good, because the test showed their causes.

## Functions that no code calls

In the sample of 200 projects, many wrong proofs are in a function that no code calls. gotcha is now silent there, for all rules: the finding
is `unsupported`, and one of its assumptions says that gotcha finds no call.

A wrong "no code calls it" hides a real defect. Thus gotcha does not search for calls. It goes from the roots to all functions that the code
names, and it is not important how the code uses a name. The roots are:

- the function `main` of each command, and each `init` function;
- all that a package exports, if other modules can import the package. This is also true for a module with commands. The exported functions
  of a package `main` without the function `main` are roots too, because a program can load the package as a plugin;
- all functions of the standard library, if gotcha examines it, because the summaries do not have the names of such functions;
- a function with a comment `//go:linkname`, `//export`, or `//go:wasmexport`;
- each function and type whose name is in a file that gotcha did not read: a file for a different system or build tag, assembly, a nested
  module, or a package that the user did not select. A name that is not exported counts only for the directory of its package. An exported name counts
  only for the packages that such a file is in or imports, also through other packages.

A type that the code converts to an interface brings its exported methods, and the types of its exported fields and of the results of its
methods, because reflection finds them. `text/template` does that. A method that is not exported counts only if its package calls a method
with this name through an interface.

- `goroutine-race` and the lock rules had their own answer to this question, with fewer roots for functions and more for methods. They now
  use the same one.
- Calls in tests count only with `--include-tests`. This is a decision of the user: a default run does not report code that only
  tests use. In 25 projects and the standard library, with all rules, 5 findings go away: 2 in a server for tests of tailscale, 1 in a helper
  for tests of pebble, 1 in a helper for tests of moby, and 1 in a method of grpc-go that only a test calls. If the calls in tests count, no
  finding goes away. The ledger lost the 4 entries of tailscale, pebble, and moby. It did not have the finding of grpc-go.
- 17 wrong findings of the 200 projects are in functions that no code calls. 13 of them go away, with 6 of the 8 wrong proofs. In a trial
  version in which the calls in tests count, only 5 went away, with 3 of the wrong proofs. The last 4 are in methods of types that become an
  interface value. A call through an interface can reach them only if the interface has such a method, and gotcha does not compare the two.
- A race also needs a call of the function that starts its goroutines, or that gives its handler to the server. Until 2026-12-31, gotcha asked only for
  a call of the function with the access. In a sample of 200 new projects, the only 2 wrong proofs of the lock and race rules came from this: a package
  has a handler that is exported, and only its function `main` registers it. The package is not a command, so no code calls this function.
  `goroutine-race` and its related rules now record the functions that start the runs, and one with a call is sufficient. The search for the objects that
  requests share does not start at a registration in a function that no code calls.
- Known gaps: a module outside of the directory of the module can import an `internal` package if its module path starts with the path above
  `internal`. It can be in a different repository, or beside the module in a workspace. gotcha does not see it. A function literal that code creates but never calls counts as called, so a registration in it still
  gives a proof. The rules of the module `leaks` do not ask for calls if the user selects only them.

### Methods that only reflection can call

A type that becomes an interface value brings all its exported methods. Thus 2 wrong findings in methods of a database type were `proven`: the
interfaces that get the value do not have these methods, and no code uses their names. gotcha cannot describe such a run from its start. The
finding is not a proof, and its reason says that gotcha found no call. The condition has three parts:

- No code of the program uses a method with this name: no call, also through an interface, no method value, and no method expression. An
  interface that only declares the method is no use. A name in a file that gotcha did not read is a use.
- No interface of a library that the type implements has the method, as `http.Handler` has `ServeHTTP`. The types tell this, and not a list of
  names. An exception are `Unwrap`, `Is`, and `As` of an error: package `errors` has no names for their interfaces.
- No other module can call the method.

Known gaps: a different interface without a name in the body of a library function, and a method with a common name, such as `Close`, which
different code calls for a different type. The first gives a `likely` finding without need, and the second keeps a proof. An index of the
conversions between interfaces was no help for the proofs: it also has the types of private fields.

Until 2026-12-31, all these findings stayed visible as `likely`. All 8 in the three samples of new projects are wrong. Now the finding is `unsupported` if
reflection cannot find the method. Reflection needs a value of the type in an interface without methods, or in one of a library, whose functions can convert
it again. The value can come there through interfaces of the program, as a part of a different value, or as the result of a method. The functions of
`fmt`, `log`, `encoding/json`, and `encoding/xml` do not count, because the methods that they call are in interfaces of a library. A type or a constructor
whose name is in a file that gotcha did not read counted as found. In these cases, the finding stayed `likely`.
This hid 2 of the 8. The 6 others are methods of one type. Services have a value of this type in a private field, and code converts the services. The
recorded conversions also followed private fields, although reflection cannot call a method there. A file for a code generator, with a build tag, also
names the constructor of the type.

A new sample had 2 more such findings, in 2 projects, and both are wrong. There too, the value comes to a library only through private fields, or not at
all, but a file that gotcha did not read has the name of a method or of a constructor that returns the type. Such a name can be common, as `Store` or
`New`. Two changes hide one of these 2 findings, and the 6 others:

- A conversion has a mark if only a private field leads to the value. It does not count for reflection.
- A name in a file that gotcha did not read shows no conversion. It counts for reflection only in two cases. Other modules can import the package of the
  file, because they can then get the value. This is important if the user selects only some packages. Or the file imports `reflect`, `text/template`,
  `html/template`, or `net/rpc`. The name of the method itself still counts as a call.

The other new finding stays: packages with errors that other modules can import have the name `New`.

Known gap: an internal package or a command that gotcha did not read can give the value to one of these libraries through a different package. A finding
in a method that only this library calls is then `unsupported`.

### Helpers of tests, and packages with errors

91 wrong findings of the three tests of new projects were still in the reports on 2026-12-31. A list of their causes gave five possible corrections. Two of
them are now in gotcha (#645):

- A file outside of package `main` that uses a type for tests, such as `testing.TB`, is test code. An import of `testing` alone is not sufficient:
  `testing.Testing` and `testing.Short` are for all code, and `testing.Benchmark` needs the type `testing.B`. The finding stays if a command, an `init`
  function, or a file that gotcha did not read leads to the function. This condition is necessary: in vault, a file with 85 functions of the server also has
  6 helpers of tests, and one of its findings is a real defect of the server.
- A package with errors is code that gotcha did not read. Before, one such package stopped the search for functions without a call in the complete program.
  Now each name in its files counts as a use.

The estimate was 9 wrong findings, and 5 go away. 2 stay because a package variable leads to a server for tests, and 2 because reflection can possibly find the
method. In 41 projects that have such files or packages, 11 of 378 findings go away: the 5 wrong ones, and 6 that are only in test code. No finding is new.
The ledger lost 3 entries of test code. The instructions change by -0.2 %.

If the program has no command, all these findings stay: nothing then shows that only tests use the function.

An exported name in a package with errors first counted for each package of the program. A common name, such as `Run`, thus kept findings in code that only
tests use, and one of them was a wrong proof. Now the file must also be able to use the package, through an import or `//go:linkname`. Three limits:

- A file can call a method through an interface without an import. The code that converts the value to the interface then names the method. The search for
  methods without a call still uses the names in all files. The search for reflection has its own condition; see above.
- gotcha does not know the imports between the modules of a program. If there is more than one module, each name counts, as before.
- In the projects with judged findings, 5 findings in 2 projects go away, 2 of them proven. All are in code that only tests use. The ledger lost 1 wrong
  finding of an opt-in rule in tailscale.

Known gap: a library can also have a command, for example a program that shows its use. A finding in a function that this command does not use goes away
if the file also has a helper of tests.

Three corrections of the list were rejected:

- Hide the form of `unchecked-iteration-error` in which a command waits forever after a long line: it removes 4 wrong findings with 3 lines, but 1 of the
  11 other findings of this form is probably real.
- Compare the methods of a converted type with the interface, and do not follow private fields: it removes 8 wrong findings, but 6 of them are methods of one
  type, and it needs about 60 lines.
- Report no race for a field that only the constructor sets, if the lock is for its content: it removes 2 wrong findings with about 30 lines.

## Defects in code that no run reaches

A review found a wrong proof: a defect under two conditions that exclude each other, such as `n > 10` and `n < 5`. No run gets to it.
A test then put each function of the test programs with a proven finding under two such conditions. In about 14 rules, some findings stayed
`proven`: 40 to 45 findings for each of three forms of the test.

The cause was not in one rule. A rule looks at the code of a defect, and can forget the conditions around it. Each module now gives all its
findings to `outcome.WithRun`:

- No run gets to the code: there is no finding. The conditions exclude each other, the package never gives one of them the necessary result,
  or all calls of the function are dead code. gotcha must know all the callers for the last reason.
  Later, a constant of the build, as in `runtime.GOOS == "windows"`, is not a reason: a different build can have such a run. The finding is
  `likely`, and its assumption names the condition.
- Two conditions read one field or variable two times, and no value fulfills both: the finding is `likely`, and names the condition. Other
  code can change the field between the two reads, but gotcha does not show this change.

Code after a call that always gives an error is also dead: `if err := check(name); err != nil { return }`, where each return of `check` gives an
error. The fact `AlwaysFails` already told this about a function, but only the proofs of other rules used it. The search now also knows the
conditions of the called function, so it sees that `return nil` after `if name == "" { return errA }` and `if name != "" { return errB }` never runs.
Such a function is often a stub for a platform that is not supported. Thus the fact has a mark if the package of the function, or of one that it
calls, has files for a different build. The answer is then not known, and the finding stays as it is. The answer is also not known for a method
of an interface, a function in a variable, and a function that calls itself.

One part of this is a convention and not a proof: an exported error variable, such as `ErrNotSupported`, always has its error if its own package
never changes it. A different package can set it to nil, but Go code does not do this. gotcha cannot see it when it examines the package of the
variable, because the importers come later. In a program that does it, a real defect after such a call has no finding.

The first version of this hid a real finding in VictoriaMetrics. Its function has `var err error`, and a function literal gives `err` a value only
if it finds a problem. The search took the only value that the code assigns, and forgot the nil before the assignment. A flag such as
`var found bool` had the same problem since the search for conditions exists. Now `startAt` asks if a literal assigns the variable before the
condition reads it:

- A literal surely does: the condition is never true, and there is no finding. The function calls the literal directly, with a new
  `sync.Once`, or with a function that always calls its parameter. The literal assigns the variable before each instruction that can panic,
  because a deferred `recover` can hide the panic.
- A literal possibly does, as for `filepath.WalkDir`, a goroutine, or a call under a condition: the finding is `likely`, and names the condition.

A larger version could also prove that a run goes around the literal. It had 100 more lines, and gave a wrong proof for
`if b { func() { ok = true }() }; if b && !ok {`, so it is gone. The small version also removes wrong proofs for `found := false` and for
errors, which were older than the search for dead code.

Code that gets the address of the variable had the same effect: `found := false; set(&found); if !found {` gave a proof, but `set` always
stores true. Now the finding is `likely` if other code of the program can have the address before the condition, and the condition needs a value
that the function itself gives the variable. The search only asks where the address goes. A function of a different module, or of the standard
library, as in `rows.Scan(&found)`, can give the variable each value, and the proof stays. Before, this was also true for each function of a
different package of the same module.

- This also takes correct proofs away, for example if `set` returns early, or if it only reads the variable.
- Rejected: a search that follows the address into each function, and asks if the function always assigns the variable. It had more lines, seven
  gaps, such as a pointer in a struct and a goroutine, and it lost a correct proof for a pointer that a function returns.
- Known gap: a library call that always gives a different value, as in `fmt.Sscan("true", &found)`, can still give a wrong proof.

The search did not see a condition if a loop without its own variable is the first statement after it, as in `if n == 2 { for { use(x) } }`.
The block of the loop has two predecessors: the `if` statement and the end of the loop. The search for two conditions that exclude each other
now ignores the second one, and so does the search for the start value of a variable.

- Rejected: the same for all searches that ask for the conditions around a statement. The body of `for range 3` then gets the condition
  `0 < 3`, which SSA form puts before the loop. `goroutine-race` took it for a condition of the program, and lost a real race.
- Rejected: a proof if the loop itself stores the value that the second condition needs, as in `for { if n == 2 { use(x) }; n = 2 }`. A way
  from the store to the condition in the code is not yet a run. It gave a wrong proof for a loop with one iteration, for a store under a
  condition that is never true, and for a store that needs a different value of a parameter. Such a finding is `likely`.

The test is now `TestNoProofInDeadCode`. It protects also new rules, and takes less than 10 seconds.

A place is dead only if gotcha knows all callers and all sources of a value. The first version did not know some of them, and hid a finding
behind `if rv := C.sqlite3_reset(s); rv != C.SQLITE_OK`: C writes the result, so the Go code of cgo looks as if it always gives 0. About 60 small
programs, each with a different hidden source, showed three groups: the result of a C function; a function or a variable that C, assembly
code, or a comment `go:linkname` uses; and a variable with `go:embed`. gotcha now knows them. The other sources, such as `reflect`, `unsafe`,
a syscall, `encoding/json`, and the flag `-X` of the linker, were already correct. 43 more programs change a variable through a pointer. gotcha
did not see a store through a different pointer, such as `*p = 1` after `p = &x`. After an unsafe conversion, now each store can change it.
Unsafe code can also go from the address of one field to the next field, for example in a helper function. If a package imports `unsafe`, and
the address of a field goes to code that gotcha does not follow, all fields of this struct are thus unknown.

Known limits:

- A value or a call can be only in a file for a different platform, such as `a_windows.go`. If the package has a file that the build ignores,
  a dead place thus gives a `likely` finding, which names the condition.
- Twelve test programs had a `likely` finding in code that the program never runs, such as `open(".", false)` with the defect after `if all`.
  They now have no finding.
- If a method or a different goroutine changes the field between the two conditions, the finding is also only `likely`. A store of a constant
  in the same function gives no doubt, if the constant fulfills the second condition.
- An earlier version also compared conditions that read different values from one source. It changed about 15 real proofs of the test programs
  to `likely`, so the search compares only two reads of one expression.

## Fatal calls in logging helpers

The readers judged 5 of 10 findings of `fatal-in-handler` in two samples of new projects wrong. 3 of the 10 go away. They are in logging
helpers such as `func Fatal(c *gin.Context, level Level, args ...any)`. A server gives a handler only the parts of a request. A function with
other parameters is thus a helper, and it can have the purpose to end the process. It stays a finding if it tests an error before the fatal call.

The other 2 wrong ones stay `likely`. They end the process if a short reply to the client fails. Such a reply usually stays in the buffer of
`net/http`, but a short reply can also fail, for example after the time limit of `http.TimeoutHandler`.

A trial version could also prove these findings (about 120 lines more), but it proved none of the 5 real ones. Each of them waits for a condition
that gotcha cannot decide yet, and 2 of these are conditions about the content of a request.

## A benchmark of bugs outside data races

The lists of races do not show which other bugs gotcha misses. A study of 2026-12-29 made `internal/eval/testdata/missedbugs.json`.

The method was written before the first run of gotcha:

- The pool had 689 public Go projects with at least 200 stars, in an order from a fixed seed. No ledger and no earlier first run had them.
- A search of commit subjects gave 8,435 candidates: small corrections since 2021 that name a leak, a deadlock, a lost error, a crash, or a
  security problem. The words do not depend on the rules of gotcha.
- A reader examined the candidates in the fixed order: 118 are bugs, and 222 are not. Each class has 12 or more bugs, except the added
  class `index`, which has 8. A project gives at most 4.
- A hash of the commit divides each class into a development half and a closed half.
- gotcha ran on the code before and after the correction. A bug is found only if a finding describes this defect at this place. No such
  finding stays after the correction.

The 50 misses of the development half in the first run: for 20 there is no rule, in 11 a rule is silent, 7 are in code that gotcha does not
follow, and 12 need knowledge that is not in the project. Most reasons have only one bug. After this run, `stale-error-check` learned to
report a check of an older error (#577), which finds one of the 11.

The limits:

- The list has only bugs that somebody corrected and named in the subject of a commit. 63 of the 118 corrections are from 2026.
- One reader made the classes and the verdicts. There was no second review, and the bugs were not reproduced.
- 11 bugs are not in the figures, because their packages need C libraries, generated code, or modules that are not available.

**The run of 2026-12-31** (version 6779378c) has this list and the list of security bugs. With all rules, the development halves have 3 more bugs: 5 of 54
and 2 of 50. The proposal for each of the 3 changes (#577, #622, #623) named its case, so this is no independent evidence. The closed halves did not
change: 2 of 53, and 0 of 61 security bugs. One bug left the default run, because this run shows only the proofs of `nil-result-use`.

## A server that does not have a value

`nil-result-use` assumed that the caller possibly knows that the value exists. An earlier call that found or saved the value was a reason for
this. The reason is not valid if the nil result is the answer of a server to an HTTP request, with status 204, 404, or 410. The program does
not control the server, so the value can be missing at each request. The finding is then `proven`. The read methods of `api.Logical` of the
vault client give nil without an error in this case. A call of them with a constant path gets no proof, because each server has some paths,
such as `sys/mounts`.

A program can also have its own server, which always has the value. A package that imports `net/http/httptest`, or that declares an
`http.RoundTripper`, thus gets no proof for this reason. Known gap: gotcha does not see a test server or a transport of a different package.

Of the 39 findings of this rule in the 350 projects, 3 are now `proven`. All 3 are real, and they read a path of a Vault server. No wrong finding
is `proven`. The 2 findings of go-bitbucket stayed `likely` until gotcha knew the functions of other packages in a variable; see below.

The module with the functions decides if a nil result has such a reason. It asks for a way to the return statement only if it found a reason
before. An earlier version asked for each function that gives nil without an error, and its search in the encoder of go-yaml did not end.

A database is different. The program usually controls its entries, so an entry that an earlier call found is missing only if some code deletes
it at the same time. A proof thus needs a delete that gotcha can see: a constant SQL text with `DELETE` of the same table, or a call of a
library that deletes entries of the same type. A different request must be able to start it. In a transaction, there is no such run. gotcha
does not look for these deletes. The 350 projects have 5 real findings of this form in 2 projects (NginxProxyGuard and davinci), and all 5
have such a delete. This is too little for the new search. One more finding of NginxProxyGuard has a different cause: the code
drops the error of the last read, and a failure of this read is sufficient.

## Defects that occur in each run that gets to them

Four rules had no proof step: `lost-result`, `nil-error-return`, `reply-after-error`, and one form of `stale-error-check`. Their assumption was
about the intention of the author. The assumption is not necessary if the code shows the intention, and if the effect is certain. Then only
one question stays: does a run get to the place?

The 350 projects of the two tests have 44 such `likely` findings. 14 are now `proven`: 8 real ones, 5 with a small effect, 1 for which the
readers do not agree, and no wrong one. Of the 7 wrong findings, 6 stay `likely`. 1 goes away, because no run gets to its code.

A search for correct programs with the same code gave the limits. These forms get no proof:

- `nil-error-return` for `return nil, err` without a text. Nil can be the answer for "no data". A log of the failure is no sign: of two findings
  that log it, one is real and one is wrong. The text of a call such as `errors.Wrap(err, "read")` shows that the author wants to report a
  failure, but only if the function also finds a failure there.
- `lost-result` for `append`, which can write to memory that other code reads, and for a call that gets a function, such as `strings.Map`.
- `reply-after-error` if the second reply only adds text. This can be the last line of each response.

`stale-error-check` also proves a check after a call whose error the author ignores on purpose, such as `os.Remove`. The check then has no
purpose, because it is never true.

## Functions of other packages in a package variable

The call graph has only the functions of one package. For `var now = time.Now`, gotcha thus did not know what a call of `now` runs, and thought
that it possibly ends the program. And it did not see that a call of `var Exit = os.Exit` does this: a defect after the call was `proven`. gotcha
now uses all functions that the package gives the variable. If the package also gives it a different value, such as nil or the result of a
call, gotcha does not know what the call runs. The call then possibly ends the program, except in the standard library. This is not for a call
of a method through an interface in a variable: the first version had this doubt too, and two real findings in minio lost their proof
because of its variable `consoleTgt`. Known gaps: a function that a different package gives an exported variable, a function in a map or a
slice, and the method of an unknown object.

In the judged findings, 2 become `proven`, both real: the use of a nil result in go-bitbucket after a call of `oauth2.Token.Valid`. Small
programs showed the wrong proofs.

A blind test on 192 real repositories had one more wrong proof of this kind, in `use-after-error`. The function has `defer f.Close()` for a file that is
possibly nil, and then always ends with `exit(3)`, where `var exit = os.Exit`. The process ends, so the deferred call never runs. The knowledge about
the variable existed, but this rule did not use it. `use-after-error` and `use-before-error-check` now ask the same question: does each way after the
`defer` statement surely end the process?

- A panic, `log.Panic`, and `runtime.Goexit` run the deferred calls, so the finding stays. This is also true for a call before the exit that can
  panic, if the code shows the panic. The first version asked only if the function can return, and lost these findings.
- `use-before-error-check` asked this too, so it now also finds the use if the code panics because of the error.
- A method such as `Fatal` of an interface is no sure end of the process, because `testing.TB` ends only the goroutine.
- Known gap: a function runs a callback and then ends the process. If one callback in the package panics, gotcha thinks that each call of this
  function can panic. `use-before-error-check` can then have a wrong finding. No scanned project has this.
- Accepted limit: an unknown method of an interface, an exported function variable, or an implicit panic (an index, a nil pointer) before the exit
  does not keep the finding, because the code does not show the panic.

In a scan of 90 real repositories, only the wrong proof above goes away, and there is no new finding. The benchmark has one new finding, in bbolt:
`freepages` panics because of the error, and then the deferred `Rollback` of the nil transaction panics too.

## The rows of a pgx transaction

A test on 150 new projects showed a wrong proof of `unchecked-iteration-error`. The rows came from a transaction of pgx, and the function
examined the error of its `Commit`. If `Next` gets an error, pgx (versions 4 and 5) closes the connection, or the server aborts the transaction.
`Commit` and `Exec` then give an error too. If the code examines this error after the loop, the finding is now `likely`.

The first version followed each run to its `Commit` and removed the finding. It had 80 lines for one finding, and it was wrong after
`ROLLBACK TO` a savepoint. The assumption needs 20 lines. `database/sql` has no such rule, because each driver decides this.

### Transactions of `database/sql`, and a `Commit` in the caller

A blind test on 192 real repositories had one more wrong proof of this kind. The rows came from a `*sql.Tx` that the function got from its caller.
The caller then used the same transaction for more queries and for `Commit`, and returned their errors. The condition now has two more parts:

- It also applies to `database/sql`. Each driver decides what a transaction does after a failed read, so this is only a reason for `likely`. The
  finding never goes away.
- If the transaction is a parameter, a later call in a caller of the same package also counts, and also a `Commit` in a deferred function
  literal. A call of `Rollback`, or a call whose error the code ignores, does not count.

If no code uses the transaction later, the proof stays. This is also true if gotcha knows no caller: the callers can be in a different package.
Known gaps: a transaction in a field, and one that a type of a different package contains, such as `sqlx.Tx`.

## A function value that releases a lock

A blind test on 192 real repositories had two wrong proofs and one wrong `likely` finding of `self-deadlock` in one function. A method takes a lock and
returns the function that releases it, such as `mu.Unlock` or a function literal. The caller keeps this function in a variable that it assigns again,
and that a function literal captures. gotcha did not know what `unlock()` runs, and thought that the lock was still held at the next lock.

gotcha now follows the function value: through the assignments of the variable, also in function literals, and through the return statements of the
method. It thus knows which lock the call releases, with the name that the caller uses. A field or a parameter with such a function counts too, but there
the lock has no name, so no lock is surely held after the call. The lock state is the same for all rules, and small programs also had wrong
findings of `wait-with-lock` and `lock-order-inversion`.

- A simpler version only said that the call possibly releases each lock. Then a real deadlock in the same function goes away too.
- The rules for deadlocks and wrong unlocks do not examine a lock that one function takes and a different one releases. The first version counted
  `defer func() { unlock() }()` as such a function, and lost the findings about this lock in the complete package. Now a function literal does not
  count if only its own function calls or defers it. This also closed an old gap for `defer func() { mu.Unlock() }()`.
- If the code shows each function that a call can return, and none releases a lock, the call of the result releases nothing. If it shows only
  some of them, the others most likely release a lock too, if the call takes one.
- A call that releases the lock, such as `unlock()`, also counts as a release in the check of a loop that takes the lock again.
- Accepted limits: a field that has a release function in one place of the package and a function without effect in a different place, a
  release function that uses `sync.Once`, and two variables that exchange their functions in a loop. A function that a different package
  supplies has no effect, except if the call that gives it takes a lock.
- Accepted limit: `RLocker().Unlock` as a function value, and a `*sync.Mutex` parameter that a function unlocks in a goroutine, can give a `likely`
  `self-deadlock`, as direct unlocks did before.

In a scan of 90 real repositories, 55 of them with a finding of a lock rule, 3 findings go away: the 3 wrong ones of `self-deadlock` in one
function. There is no new finding.

## A branch for a value that is not declared

The same test had two wrong proofs of `lost-result`. A log event without `Msg` is in the `default` branch of a `switch` over all the constants of a
type, and other code already refuses all other values. gotcha cannot see this. But the code shows a specific reason: a run gets there only with a
value that is none of the declared constants. The finding is now `likely`.

- The condition needs two or more constants, because one constant is often only a special value. The switch can miss the last number, such as
  `numKinds`, which is often only the number of the constants. If it misses a different constant, the proof stays.
- A switch over a text or a number without its own type has no such constants, so its proof stays.
- In 391 real repositories with 467 proofs, 3 proofs have a step in a `default` branch, and all 3 are findings of `lost-result`. 2 of them are the
  wrong ones, and the third is a switch over a text. No proof of a different rule changes, so there is no evidence for or against the condition
  there. It applies only to `lost-result`.

In a scan of 50 real repositories, 5 proofs become `likely`: 2 of `lost-result` here, and 3 of `unchecked-iteration-error` for the transactions above
(three copies of one function). No finding goes away, and there is no new finding.

## Builds for 32-bit platforms

`atomic-align-32` could never give a proof, because its defect needs a 32-bit platform. Now gotcha asks if such a build exists. After the
analysis, it loads the packages of these findings again for 386 and then for arm, without C code, and type-checks them with all that they
import. For a package in a directory `internal`, it also needs one command of the run that uses the package and compiles.

- gotcha computes the offset of the field again with the types and sizes of each build. If the offset is wrong in one of them, the finding is
  `proven`, and it names the platform. If the offset is good in each build, the finding goes away: a file for only one architecture can declare
  the struct in a different way.
- If no build is possible, the finding also goes away. The usual reason is a constant in an imported package that is too large for `int`.
- If gotcha cannot find the field in the build, as in an array or a local type, the finding stays `likely`.
- If the load fails, or if the package needs C code, the finding stays `likely`. A load that fails does not change the exit status.
- A system without a 32-bit port, such as macOS, uses the builds for Linux.
- Known gap: the build is not a statement that somebody uses it. The readers judged 14 of the 34 findings `minor` for this reason. The user
  decided that these are proofs too.
- Known gap: if a struct has a different declaration for each architecture, only the first of several fields decides.
- Known gap: a scan of a part of a module does not see all the commands that use a package in a directory `internal`.

The 34 known findings of 14 projects had the assumption about the platform. 20 of them are now `proven`: 13 real and 7 minor ones. 12 go away:
the 7 wrong ones and 5 minor ones, whose packages or commands cannot compile for 32 bits. 2 minor ones stay `likely`. The question about the
commands removed one false proof: the package compiles, but the only server that uses it does not. A review of the first version found two wrong
proofs in small test programs, before gotcha compared the offset. The numbers did not change with that comparison.

In one project with 5 such findings, three scans need 28, 27, and 39 s without the second load, and 32, 36, and 38 s with it. The memory
increases from about 880 to about 940 MB. Three packages of minio need 13.9 s and 1.68 GB, and 7.9 s and 0.32 GB without the second load. A
project without such a finding has no second load.

## The wrong likely findings of the third test

In the test on 150 new projects, 28 of 120 `likely` findings were wrong. 5 of them have a cause that a general condition removes:

- `nil-result-use`: a different variable shows that the result is not nil, as `size > 0` if the code sets `size` only for a result that is not
  nil. The search now also needs a run that starts with a nil result and gets to the use.
- `index-past-check`: the condition that examines the length again does not dominate the index, as in `if name == "" && len(args) < 2 { ... }
  else if name == "" { use(args[1]) }`. Each condition that can run before the index now counts.
- `closed-result`: the function returns the closed object together with an error. The caller does not use such an object.
- `unchecked-commit-error`: only reads come before the commit. The writes of the same function come after it. `Prepare` with a `SELECT` is also
  a read.
- `spin-after-done`: `FailNow` ends the goroutine, also if an interface has the method.

Later, `index-past-check` was wrong in 12 of 21 judged findings of new projects. 2 of them are about the result of a regular expression, and go away.
The length of such a result is always the same if there is a match. gotcha knew this only for one call of a `Submatch` function. Now it also
knows the result of `FindIndex` and `FindStringIndex`, and the result of the first of some expressions that matches. The other 10 stay, because each
has its own cause: a check in a function literal, a length that other code fixes, or the format of external data.

The other wrong findings stay, because the fact is not in the code that gotcha reads, or because the condition applies to one finding only:

- `nil-result-use` was wrong in 8 of 12 cases. No condition separates the 7 other ones from the 4 real ones. In 5 cases, a rule of the data
  excludes the nil result, for example that a list is never empty here.
- `swapped-error-target` was wrong one time: the function that gives the error never wraps the fixed error, so both orders give the same result
  today. The order is a mistake also then, and the condition needs about 45 lines.
- Other findings depend on the format of a file in `/proc`, on the values that all callers of a program give, or on the type of a value that
  passes through more than one interface.

One package had no result, because a search called itself too many times. The search for an error that a test does not find had no end if the
error in a loop contains the earlier error, as in `err = join(err, f.Close())` with a function `join` of the project. All findings of such a
package were missing. The search now stops at a value that it already examines.

## A value that the caller excludes

If the caller excludes a value, a run with this value does not get to the function that it calls. gotcha compared the conditions of both, but
it did not know when its comparison was incomplete:

```go
if t.dir == "x" {
	return errRefused
}
return use(t) // use opens a file only if t.dir is "x"
```

gotcha follows 2 calls to find what decides an error. If `use` reads `t.dir` behind more calls, gotcha saw no relation, and the leak in `use`
was `proven`, although no run gets there. The same occurred for a function in a field, an interface, a function literal, `sync.Once`, `defer`,
the address of a field, and options in a struct. It also occurred if the caller excludes a nil pointer, or a value that a call gives. Small
programs showed these wrong proofs, not a finding of a real project.

Now gotcha knows which calls it does not follow. If such a call can read what the caller examined, the finding stays `likely`. This is the case
if the caller gives the value to the function, or if a function that is not in this chain of calls uses the field or the variable. The first
version did not ask this question, and it also counted the text of an error, as in `fmt.Errorf("read: %s", err.Error())`. 11 real findings
then lost their proof: 10 in volc-sdk-golang and 1 in neo-server. With the question, they are `proven` again.

Known gap: the caller examines the result of a call and gives something made from it, as in `use(strings.TrimSpace(n))` after
`n := os.Getenv("N")`. gotcha does not see the relation.

## The wrong proofs of the third test

In a test on 150 new projects, 4 of 137 `proven` findings were wrong. gotcha now knows the missing fact of two of them:

- `goroutine-leak`: the function selects between a result and the end of a context, and cancels this context only after the `select` statement or
  with `defer`. The context has no time limit and no other parent than `context.Background()`, thus its case never runs. The finding goes away.
  If other code gets the cancel function, also a function literal, gotcha does not know when it calls it, and the finding stays.
- `resource-leak`: the return needs a failure of `(*os.File).Seek` from the start of the file or from the current position. This occurs only for
  a file without a position, such as a pipe, and for a negative position. The finding is now `likely`. It stays `proven` for `io.SeekEnd`: the
  file system must tell the size of the file, and a file system of a network can fail.

Known gap: the only caller, in a different package, gives the constant `""` to a constructor. The function returns before the open for this
value. The analysis of a package does not know the packages that import it, so the finding of atlas-operator stays `proven`.

## The way of a text from a request to a statement

In a benchmark of real bugs, gotcha found none of 16 security bugs. One reason: `request-in-sql` followed a text only through
variables, `+`, and a few functions, or from a parameter into a statement. It now asks the package `internal/leaks/textflow`. This
package follows a text back through fields, lists, maps, loops, builders, function literals, and the results of functions, also of
other packages. For each origin it knows the steps of the way.

The place of a text has a part for each field, constant index, and constant key. Thus `m["column"] = "id"` and `m["value"] = text` are two
different places, and a later `m["column"] = "id"` replaces the text of the client. An unknown index or key can be each element.

A check now makes the rule silent only if it decides whether a step of this way runs. Before, each unknown use of the text made it
silent, such as a use in the reply to the client.

The rule is also silent if the text of the client is the full statement. An SQL console does this on purpose.

In 40 small programs with this vulnerability, the rule found 9, and now finds 37. It reports none of more than 60 programs that examine or
replace the text correctly.

The comparison with real code has two parts. Projects of a topic such as `self-hosted` rarely build a statement from a request, so
they have few findings. The second part has projects from code searches for such statements. In the projects with a finding, the rule
had 47 findings, and now has 86. Each of the 46 new findings was read in the source: 21 are real, 25 are minor (the client is an administrator, or
the program is a front end for a database), and none is wrong. Of all 86 findings, 2 are wrong (2 %): an administrator gives a part of a
statement on purpose. 7 findings are gone. 3 of these were wrong. The other 4 are real, and are in functions that still have a finding:
the code first examines the result of a query with the same text.

Known gaps: a call through an interface that a different package implements, a statement in a `go` or `defer` statement, and a text whose
quotes the code removes, although the statement has no quotes around it. One known wrong form: `strings.Join(list[1:], ",")`, if only
`list[0]` has the text, because the rule does not know which elements a part of a list has.

### A function that examines other fields

Before, `if input.Validate() != nil { return }` was a check of each field of `input`, although `Validate` possibly reads only one of them. A fact now
tells which parts of a struct a function uses. The functions that it calls count too. A function uses the full struct if it gives it to code that is
not known: a method of an interface, `reflect`, a validator that reads struct tags, or a variable of the package.

In 212 projects, the rule has 4 new findings, all in one project. Each was read in the source, and all 4 are real: they have the same cause. No finding is
gone. In 5 projects, the number of instructions of a default run changes by -1.4 % to +1.2 %.
The memory is the same.

Known gap: a function that selects its work by the type of a parameter, as in `switch f := filter.(type)`. The rule takes each branch for possible,
also if the type of the argument excludes it. In one older project outside the 212, 2 of 14 findings are wrong for this reason.

### The server that a client selects

`request-in-url` had its own search, which knew only the variables of one function and a parameter that goes directly into a request. It now uses
`internal/leaks/textflow` too, and the old search is gone. The new search asks for the start of the host. Thus a text after a constant host is not a
finding, and a text before a constant end, as in `"https://" + tenant + ".example.com"`, is one: `evil.example/` ends the host before the constant.
But a text in the field `Host` of a `url.URL` cannot do this, because `String` escapes the `/`.

A check makes the rule silent only if it limits the host. A check of the scheme, `IsAbs`, or the port does not do this. The same is true for a text that
can be in the path (`strings.Contains(address, "example.com")`), for a start without an end of the host (`https://example.com` is also the start of
`https://example.com.evil.example`), and for the end of the full address.
Many programs do not examine the address, but the connection: the dialer refuses internal addresses. So the rule is silent for a client with its own
function for connections (`Dial`, `DialContext`, `Control`) or its own proxy. It does not examine what this function does.

In 212 projects, the old search had 6 findings: 1 real, 2 minor, and 3 in programs that show the defect on purpose. The new one has 22: 6 are real, 13
are minor, because only an administrator of the program can send the request, and 3 are the same examples. None is wrong. Without the condition for the
connection, 3 more findings are wrong. The findings of all other rules about requests are the same.

178 other projects had no part in the design (161 loaded, 15 only in part, 2 not). They have 5 findings: 2 are real, 2 are minor because only an
administrator can send the request, and 1 is minor because it is in an example program for the own computer. None is wrong, but 5 findings are not many.

In 5 projects, the number of instructions of a default run changes by +0.4 % to +1.2 %, in total by +0.6 %.

Known gaps:

- A client from a different package of the project is silent in each case. A client that a function gets as a parameter has no check.
- All clients of a function that makes a client with its own connections are silent, also a usual client next to it. In both samples (390 projects), this
  hides only the 3 wrong findings.
- An address that the program first saves in a database, and `u.Host = host + ":8080"` with `u.String()`.
- A list of forbidden texts, as in `!strings.Contains(link, "evil.example")`, makes the rule silent, although it does not limit the host.

## Corrections from single cases do not help new projects

On 2026-12-31, a plan for fewer wrong findings took one rule after the other, on 400 new repositories. The open half had 407 judged findings, and
66 were wrong (16 %). Seven corrections (#650 to #656) each removed some of them, and no finding with the verdict "real". In the closed half, which
nobody had read, they removed 1 of 584 findings. The two benchmarks of missed bugs had the same result: rules made from single cases found
nothing new in their closed halves.

These causes of wrong findings stay, because the plan did not permit a correction. It needed at least 2 wrong findings in 2 projects:

- A program starts a goroutine or opens a file under a condition, and stops or closes it under the same condition (3 findings, all in LexicMap).
- A loop over rows of a pgx transaction stops early because of an error, and the `Commit` of the caller then fails too. The finding is `likely`.
- Single cases: a value that was encoded as JSON and is decoded again, and a listener that a nested function literal closes.

## Ideas that a measurement rejected

Each idea had a trial version. The trial ran on real projects, and a person or an agent read each new or changed finding. No idea of this
section is in gotcha.

- The way of a text through functions, also of other packages, for `request-in-path`, as `request-in-sql` has it (423 lines with the check of the
  next idea). In 212 projects, the rule then has 40 findings and not 8. None is wrong, but only 2 are real, and these show the defect on purpose.
  In 30 of the others, the path has a constant end and the code only reads the file. 9 findings stay in a default run and not 7, without a new real
  one. The development half of a benchmark has 5 known vulnerabilities with a path. 4 of these projects load, and it finds none of them.
- A check in a function around the handler, as in `if !valid(r.PathValue("id")) { return }; next(w, r)` (100 lines). In 212 projects, it removes the
  one wrong finding of `request-in-path`. But it knows only the name of the text, so a check of `id` for one group of routes also hides the real
  problems of all other handlers of the package that read `id`.
- Calls through an interface or a function value for `resource-leak`, `nil-result-use`, and `use-before-error-check`. The trial version (400 lines) sees the
  targets in the complete project, so its result is an upper limit. The conditions were fixed before: at least 8 real findings in 5 projects, and at most
  10 % wrong. In 288 projects (271 loaded, 84 of them only in part), all three forms fail:
  - A resource that is not closed: 22 hits, 11 real in only 3 projects, 9 minor, 2 wrong. If only the package of the caller and its imports can give the
    target, as in a real change, about 3 real ones in 2 projects stay.
  - A result that is nil without an error: 23 hits, none real, 21 or 22 wrong. `nil, nil` depends on an argument or on a state of the target, and the call does
    not show it.
  - A result that is nil with an error: 11 hits, 3 or 4 real, 2 wrong. Both wrong ones are `proven`: the error needs a type of argument that the call
    never gives.
  A real change also needs a later phase for the packages that import the caller, with more than 300 lines.
- An incomplete check of an address for `request-in-url`: the code refuses some internal addresses, but not all of them, or it examines the address
  and the library then looks up the name again. This was a study of the source of 223 projects, without a trial version. 7 projects have an
  incomplete check. In 4 of them, only the administrator can select the address. The other 3 are real. In 1 of these a library sends the request,
  and the other 2 save the address in a database first, so a search from the request to the call finds none of the 3.
- Three more ways for a text in a field of a struct, for the rules about statements, paths, and commands. `a > b` for two texts is not a
  check. A method of an interface can get the text in a struct, and not only in a text parameter. The code can write to a field of a struct that a
  function returned. The first one is necessary for one known vulnerability, and the other two for a different one. In 212 projects, none of them has
  a new finding, so they have no value outside the two cases for which they were made.
- A doubt for a query of a table that no code creates. Two `proven` findings of go-spatial/geom read a table with a wrong name. But the
  exported function opens each file, and a file with this table shows both defects, so they are `minor` and not wrong. In the judged `proven`
  findings, at least 5 real ones read a table that no file of the project creates, and 22 have the creation in a file that is not Go.
- A second search that starts at the call and forgets the conditions before it, if a search of `outcome.Walk` stops at its limit of 1024
  places (about 15 lines; `HasRun` already does this). In 25 projects with all rules, 32 searches stop at the limit, and the limit causes
  none of the 625 findings. In the 200 new projects, it is the cause of one known wrong finding (samoscout, `http-body-leak`), which the
  second search removes. This is not a complete count: only 8 of the 200 projects were scanned again to look for such searches.
- The waits and signals in the methods that implement an interface, as an order for `unrelated-wait-race`: no finding changes in 65
  projects. An order is sure only if each possible method makes it, and most interfaces can have a method that is not known. A version
  that needed only one such method lost a real race.
- The waits and signals of a library function on the fields of its parameters, as an order for `unrelated-wait-race` (about 400 lines): 4 of
  the 5 known wrong findings go away and 3 new real ones appear, but the design came from these 5. In 59 new projects, no finding changes.
- No finding of `unrelated-wait-race` if a call after the access possibly gives a signal to the other goroutine: in 59 new projects, this
  hides 8 real findings and no wrong one.
- Only the findings of `unrelated-wait-race` where the goroutine writes, and its starter reads or writes: 2 of 62 are wrong in the
  sample of 300 projects, but 2 of 9 in the older sample of 60. Thus the difference is not reliable.
- Only the findings of `unrelated-wait-race` for which gotcha followed all code and found no order, as a default. This was a study of the
  source, without a trial version. 10 of the 111 findings stay, and 1 of them is wrong. With the bodies of all library functions, 11 stay,
  1 of them is wrong, and 2 other wrong ones go away. The last 98 need a method of an interface or a function value that gotcha cannot know.
- A wait counts as an order for `unrelated-wait-race` only if it surely belongs to the goroutine. This is for the known gap about a wait
  without a condition. In 86 projects, 3 of 19 new findings are real, and none of the 57 races appears.
- Pairs of runs in place of the statistics about locks: the default rules then find 6 of the 57 races and not 7, and less than half of
  the new findings are real.
- Lock types of a project, such as a mutex that is a channel, as a protection: no corrected finding in 25 projects, and 2 new wrong ones.
- A write that runs only if the field is nil, as a race between two requests or two goroutines: 1 new finding in 49 projects.
- The encoders of the standard library as readers of all exported fields: no new finding in 49 projects.
- A library method that changes its receiver as a write: 2 real and 4 wrong findings in 49 projects. The summary of a method does not
  tell the condition of the write.
- The search for the calls that can fail only on demand: rules and other packages do not use 84 to 97 % of its results. But a package
  does not know which packages import it, and its cache entry does not depend on them. In one package, the gain is less than 7 % of the
  CPU time.
- A call into a different package as a step that can fail, if no argument excludes the failure: only 5 of the 13 called functions have
  this property, and they need three different extensions of the search.
- The result of a call into a different package as a value that the run can choose: the 14 results of the study have no common form.
- A lock as the statement that its object is shared: each access without the lock is then a race. A paper test gave 3 more of the 57 races,
  but only 2 of 30 places in new code are real. 7 break only a contract, and 21 are correct code.
- One object followed from its creation to two goroutines: a paper test gave no more of the 57 races, unless each pair of calls of a client
  counts as evidence.
- Two goroutines of one package that use a field or a package variable without a common lock, as an opt-in rule (`goroutine-pair-race`, about
  670 lines). A possible order of the two gave no finding. In 505 packages of 294 new modules, only 1 of 7 findings is real. One wrong
  finding came from different elements of an array, which has a correction. The other five have an order that the code expresses in its own
  way: a state machine, a flag, or a handover through a channel. The rule finds 2 more of the 57 races and 1 more of the 106. With the
  rule on, a scan of nats-server is 10.7 % more expensive.
- An exported method counts as called only if the code names it, if an interface that the code uses has a method with this name, or if a value
  of the type goes to a library or to reflection (about 100 lines). The linker of Go uses a similar rule. Of 71 judged findings in 8
  projects, 1 wrong one goes away, and no real one. The other wrong ones stay: a package does not compile, so gotcha cannot say that no code
  calls the method, or an interface without a name or in a library has the method.
- `spin-after-done` only if the code shows that the end can come: 3 of the 4 known wrong findings are loops whose context or channel never ends
  in the program. The accepted real finding of prometheus is in the same state, because its only known caller gives `context.Background()`.
  One narrow form of this is now in gotcha, because the documentation of the library tells it: only `Close` closes the channels of an
  `fsnotify.Watcher`. If each `Close` is a deferred call of the function with the loop, or of a function that waits for it, the channels close only
  after the loop. This removes 3 wrong findings in 2 projects. The 2 real findings with a watcher stay: their loops are in goroutines that the
  function with the deferred call does not wait for.
- A step through both functions with the order rules of the Go memory model: an estimate of more than 4,000 lines for about 25 of the 57
  races. Only a few can be `proven`, because in most of them only a client can start one of the two runs.
- A test that gotcha writes from fixed rules, to confirm a race with the race detector: it confirms 13 of 49 races, but it also reports 5
  of 16 findings that we judged wrong. The test itself makes the calls at the same time, so a report does not show that a real program does
  this. Only 5 of the 49 reports show a real run, and `go test -race` shows the same 5 without gotcha.
- Opposite lock orders of two objects that one function gives to two concurrent runs, as in `go cache.flushTo(store)` and `go store.evictFrom(cache)`
  (about 340 lines, #676, branch `prove-two-object-lock-cycles-at-concrete`): no finding in 37 projects (146 packages). Of the 779 calls that it
  examined there, 25 took one lock and none took two, thus it compared no pair. The cost is small (at most 0.014 % of the processor time in 4
  projects). It does not find near forms, such as a branch before the second lock or two starts in different functions. Look for real bugs of this
  form before a new version.
- A lock that the function of a `sync.Once` takes while the caller of `Do` holds it, as a finding of `self-deadlock` (about 150 lines, #575,
  branch `once-self-deadlock`): no finding in 25 projects. It finds one bug of `missedbugs.json`, but only with a replacement for a private
  module, and only because the caller makes a new `sync.Once`. The design came from this bug.
- `missing-unlock` for an embedded lock in an unexported type, if an exported method returns with the lock held (about 180 lines, #576, branch
  `embedded-missing-unlock`): it finds one more bug of the development half (go-micro) and nothing in 25 projects. The rule must know that
  no other package can release the lock, and there are many ways to give out a lock: an exported name, field, or signature, also through an
  alias; an embedding type; a conversion to a type with the same fields; an interface with `Unlock`; and a return that gives the locked
  object to the caller. The branch knows these. It does not know reflection, a type assertion from `any`, and a store through a pointer.
- `self-deadlock` for a lock whose `Unlock` method a function returns: without this exemption, badger, minio, moby, and kubernetes have no
  new finding. The bug that gave the idea has its lock in a function literal of a different package, so this change does not find it.
- A send with a lock held, if the receiver needs the same lock. This was a study of the source, without a trial version. In 25 projects, 4 of
  44 such sends have such a receiver, and 3 of these are real deadlocks (vault). A rule for one package finds few of them, because the
  receiver is often in a different package. If gotcha follows channels in fields one day, the list of the receivers of each channel is the
  first step.
- A method that needs an object, if no code makes an object of its type, as a function that no code calls (#594): no change in 5 of 5 known
  wrong findings of 4 projects. A library can make objects of all types that it finds in a value, as `proto.Unmarshal` does, and with this
  condition no object is surely missing.
- More proofs for `likely` findings that depend on a condition. This was a study of 35 real findings and of the minor and wrong ones with such
  an assumption. Trial versions took one kind of condition as free, to see the last obstacle. These groups have no small and correct solution:
  - The client of a server decides (4 real). In the reference of 153 projects, 33 of 173 such assumptions are in a request handler. The small
    gaps in what gotcha knows about a request (`ParseForm`, `r.Form.Get`, the length of a form value, a later call that gets the request)
    concern 2 findings, and no gap is the only obstacle. 13 others stop at a check of the request that gives a bool.
  - The bool of a function or of an interface (5 real). There is no common fact. "Free" also proves 2 wrong findings.
  - The failure of a call (6 real), and the success of a library call (2 real). "Free" proves 1 wrong finding for each.
  - The error in a field of a result (2 real). Both are in one function, and need 120 lines or more.
  - The content of data from outside (3 real). They need three different facts.
  - A value from a different store, a function literal, or a goroutine (8 real). They have eight different causes. "Free" proves 1 wrong finding.
- A function of the project can succeed if it does not need the value that its caller excludes: "the caller refuses an empty name, and then
  calls `send(name)`". The second part of the idea: the body of a client response is never nil, so its check tells nothing about the status. A
  short form (about 35 lines) gave wrong proofs for a function literal, `sync.Once`, an interface, a pointer, `defer`, and for `Atoi` after the
  caller excluded a range. A form without these wrong proofs has about 230 lines. 96 findings of the reference have only assumptions about
  conditions. In 28 packages of these, 6 findings become `proven`: 5 real ones in one file of volc-sdk-golang, and 1 minor one.
- The same if the caller knows more than one excluded value, but the function only asks for errors of the package `os`: 25 lines for one
  finding, only for this package, and the first form proved 5 correct programs.
- A condition holds if the caller already made the same test of the same value: 8 lines. In the study, it removes only the first of two obstacles
  of one finding.
- Pooling `outcome.walk` slices and maps, avoiding `table.shared` on read-only `all()` loops, skipping no-op `draft.update` writes, and a stack
  buffer in `draft.finish`: reduces user instructions by only 0.8 % on nats-server and 0.8 % on minio (below the 3 % threshold).
- Releasing dependency types and facts when `--cache=false` (`keepsTypes = false`): on nats-server, `decide` had to re-check freed dependencies
  (+1.8 % instructions, +90 MB peak RSS); on traefik, top-level packages import most of the repository, so peak RSS fell by only 1.0 %.
- Skipping `.types` files in the disk cache: saves about 20 % CPU on a cold scan of `kubernetes` `./pkg/kubelet`, but makes an incremental run
  (one changed root package) more than two times slower (4.0 s to about 9 s wall time).
- Lower or adaptive `GOGC` (150, 100, adaptive 200 to 100 above 400 MiB live heap, or `GOMEMLIMIT=1500MiB`) on nats-server, minio, and traefik:
  adaptive `GOGC` cuts peak RSS by 20 to 34 % (traefik 3,571 to 2,343 MB, nats-server 2,441 to 1,789 MB, minio 2,325 to 1,866 MB) with no change
  on small projects, but adds 3.6 % wall time on traefik and 9.0 % on nats-server (above the 3 % limit). Users with little memory can set `GOGC`
  or `GOMEMLIMIT` directly.
- Demand-driven dependency facts in `outcome.(*failures).examine` (measured with `--cache=false` at `GOMAXPROCS=3`):
  - vault (`GOGC=100`): 166,987 functions, 50.05 s total (main module 3.98 s, 3rd-party deps 45.27 s / 90.4 %, stdlib 0.80 s; 224 imported facts).
  - traefik: 83,558 functions, 23.88 s total (main module 0.37 s, 3rd-party deps 22.67 s / 94.9 %, stdlib 0.84 s; 275 imported facts).
  - kubernetes `./pkg/kubelet/...`: 34,435 functions, 7.14 s total (main module 1.01 s, 3rd-party deps 5.43 s / 76.1 %, stdlib 0.70 s; 203 imported facts).
  Fixpoint re-runs are below 0.5 %, and the top 12 functions take only 6 to 12 % of `examine`. Rejected: the 8 to 13 % CPU gain exists only without a
  cache. With a cache, each dependency version is analyzed one time, and a cache key that depends on the importers would cost more in warm runs.
- Clearing `sources.now` for non-exact searches in `outcome`: removes 60,116 duplicate misses in `remember` on nats-server and 34,677 on minio, but
  changes user instructions by only -0.24 % on nats-server and +0.10 % on minio (below the 2 % threshold).
- Memory reduction in `driver` and `races` (traefik and kubernetes `./pkg/kubelet/...` at `GOMAXPROCS=8`, `--cache=false`):
  - Syntax trees and `types.Info`: dependencies already free `p.syntax` immediately after `gotchassa` (2,753 packages in traefik, 1,446 in kubelet;
    0 ms wait). Root packages hold it only 22 to 35 ms on average in `gotchasecurity` and `gotchaleaks`.
  - `types.Info` maps (185 MB at peak on traefik): `Scopes` is already omitted for dependencies, and `ssa.CreatePackage` reads all 7 other maps.
  - Parse and `RaceAccess` facts: `ParseComments` is already off for dependencies; `AddLine` (53 MB, 5.2 % of 1,015 MB live heap) and
    `[]facts.RaceAccess` (49 MB, 4.8 %) are each below the -8 % peak RSS target.
  Rejected: peak RSS comes from the type check and the SSA build of one very large dependency (about 500k lines in traefik), so `GOMEMLIMIT` or
  `GOGC=100` is the right tool for a user with little memory.
- Memoizing internal searches of `gotchalocks` and `outcome.WithRun` (measured with `--cache=false` at `GOMAXPROCS=3`; times are sum of
  `gotchalocks` per package):
  - nats-server (15.51 s in `gotchalocks`, out of about 30 s wall / 61 s CPU for the full run): `WithRun` 11.16 s (42 findings, 149 unique
    `blockRuns` calls; ordering `Block().Index == 0` callers first in `searchCallers` saves at most 0.90 s, or 1.5 % of full-run CPU), `checkWays`
    1.06 s (4,942 calls), `aboveFuncs` 0.81 s (4,583 calls / 3,827 unique), `class` 0.57 s (291,158 calls / 28,657 unique), `lockCandidates`
    0.52 s (3,952 calls), `blockings` 0.48 s (23 calls).
  - minio (7.94 s in `gotchalocks`, out of about 77 s wall / 145 s CPU): `WithRun` 4.58 s (62 findings, 177 unique `blockRuns`; `Block().Index == 0`
    order saves 0.00 s); all other 5 functions take 0.27 s in total.
  - vault (`GOGC=100`, 1.80 s in `gotchalocks`, out of about 174 s wall / 344 s CPU): `WithRun` 0.74 s (33 findings); all other 5 functions take
    0.28 s in total.
  Rejected: no single memoization or ordering change reaches the 3 % CPU or wall-time threshold on any of the three projects.
- Caching 32-bit platform check results (`driver.checkPlatformPkgs`, branch `faster-warm-platform-checks`, about 240 lines of code): on a warm
  run of `nats-server` (`GOMAXPROCS=4`), user instructions fell by 39.7 % (18.37B to 11.08B), user CPU by 47.4 % (4.62 s to 2.43 s), wall time
  by 41.2 % (4.61 s to 2.71 s), and peak RSS by 25.5 % (411 MB to 307 MB) with one 68-byte entry; cold cache runs were unchanged (+0.14 %
  instructions). Rejected: it helps only warm runs of projects that have an `atomic-align-32` finding (1 of 9 tested projects, saving about 2 s),
  while adding new cache key inputs and a risk of stale results.
- An index of all channel operations of a package for `isOnlyClosed` in `internal/leaks/resource` (branch `faster-package-scans`, about 100 more lines
  than the search for one channel). On nats-server, `CheckSpins` took 1.48 % of the instructions. To ask `ignoresSignal` before the search needs three
  lines and gives 0.29 %. The index gives 0.07 %. Rejected: the rest is not worth a second form of the search.
- A loop that can move by 0, as in `for len(b) > 0 { n := int(b[1]); b = b[n:] }`. A trial version (about 230 lines) looked for a number from bytes, or
  from a function that can return 0, and for conditions that let the loop continue with 0. In 288 projects (271 loaded, 83 of them only in part),
  it has 10 hits, and no loop is really endless. In 3, the code examined the same byte before, but read it again. In 2, a different counter ends
  the loop. In 4, the function gives 0 only in a state that the loop excludes. 1 is a real bug, but a different one: `b[2:n]` panics for a small `n`
  before the loop can repeat. The published vulnerability that gave the idea (vitess) is also not found, because the call goes through an interface.
- Three ideas for the lock and race rules. The judged findings of 200 new projects and of the earlier tests gave them.
  - The calls through interfaces of the program, to find that only the main goroutine uses an object (`Program.disjoint`). The project that gave the idea has
    10 packages that do not load, so its 2 wrong findings stay. A safe version also needs the methods that the interfaces of libraries declare.
  - No support if the reason for the missing proof is that the known runs cannot be at the same time. 2 real and 2 wrong findings have this reason.
  - More order for the support of a finding whose use is in a goroutine (33 lines). A change gave no support if it waits before, because the wait can be for
    the end of the goroutine. The function that starts the goroutine through other functions counted as its starter. In 98 projects, 3 wrong
    findings go away, and also 1 real one. The real one has the same form as a wrong one: a function changes a field, and then calls the function that
    starts the goroutine. In the real one, a client can call it again while the goroutine runs. In the wrong one, a different field prevents this. The
    wait alone removes 2 wrong findings of one project, which is too few.
- One general analysis for crashes in place of a rule for each pattern. The trial version (about 3,900 lines, a separate program) runs each function with
  unknown values and follows calls, closures, nil values, lengths, and numbers. The limits were fixed before: at least 15 % of a set of corrected crashes,
  at most 10 % wrong findings, and no wrong `proven` finding. On development data it does not reach them, so the closed test data stays closed.
  - Recall: 180 of 201 corrected crashes load. For at most 25 of them (14 %), a finding goes away with the correction. Part of this is fitted: the first 60
    bugs were read to improve the trial version. In the last 81 bugs, which nobody read before the run, it is 5 of 68 (7 %).
  - Precision: of 64 findings in the projects of these bugs, 28 are real, 28 are wrong, and 8 are not clear. 8 of the 28 real ones are the known bugs.
    3 of the 7 `proven` findings are wrong.
  - No selection helps. With only `proven` findings, 3 of 7 are wrong and 3 bugs stay (2 %). Without conditions on parameters, 8 of 24 are wrong and 14 bugs
    stay (8 %). With at most 2 open conditions, 7 of 20 are wrong and 11 bugs stay (6 %).
  - The usual reason for a wrong finding is a rule that only the project knows: a field that is always set, a list that is never empty, or a caller that
    examined the value before. Better calculation does not find such a rule.
  - In 173 projects it has 178 findings, and gotcha with all rules has a finding on the same line for only 14. 66 of the 178 are type assertions on decoded
    data. So the crashes are there, but a general analysis without knowledge of the project cannot separate them from the wrong ones.
- A lower level for a leak that has little effect, because it does not occur again and again in a process that keeps running. The limits were fixed before:
  at least 50 % of the minor leaks get the lower level, and at most 5 % of the real ones. The data are 315 judged findings of `resource-leak`,
  `http-body-leak`, and `goroutine-leak`: 176 minor, 112 real, 27 wrong.
  - The question was: does a command lead to the function, and does no loop, request, or goroutine do so? In a program that loads completely, this gives the
    lower level to 71 minor leaks (40 %) and 6 real ones (5.4 %). With a perfect check for the time limit of an HTTP client, it would be 90 minor leaks (51 %).
  - Strict conditions, which also refuse function values and calls through interfaces, give 32 minor leaks (18 %) and no real one.
  - The missing information is how other code uses a function value: a command-line library calls it one time, but a server library calls it for each
    request. Also, a command that is only an example for a library does not show how other programs use the library.
  - The conditions were chosen on these findings, so new projects would probably give a worse result. No new project was read.

## Values that the code replaces

A scan found three wrong findings. In each one, the code replaces a value before the event of the finding.

- `pool-use-after-put` had a false proof for `out := buf.Bytes(); *buf = bytes.Buffer{}; pool.Put(buf); return out`. The memory belongs to `out` after
  the second statement. Only the check for goroutines and channels knew this, and it accepted a replacement before `Bytes()` too. All the checks of
  pools now ask one question: does each path from the read to `Put` replace the object? For a deferred `Put`, the path goes to the return. A new value
  counts only if it surely has different memory, such as a zero value, a new slice or a clone. The value of a helper does not count. Two kinds of real bugs are now visible: a replacement before the
  read, and a goroutine that gets the object and not only its memory.
- `reused-request-text` used a text that cannot get to the goroutine, because the function returns after the store. A store now counts only if a path
  leads from it to the event without a second store to the same variable, or to the struct that contains it. A later store counts if the event keeps
  the address of the variable. A copy has the value from the time of the copy. The other rules for reused memory have no such error.
- `plain-password` reported a form that fills a local struct with a tag for a database, and then compares the two inputs. No database is read there. A
  local struct now has a stored password only if it can get a different value than a constant or a text of the request, or if other code gets its
  address before the comparison. `weak-password-hash` uses the same question.

Accepted limits:

- The question does not follow a helper that replaces the object, or a separate deferred function that replaces it. The finding stays there.
- A method of the struct, such as `u.Validate()`, before the comparison of the passwords keeps the finding, because it can also read a row.

## Errors in the rules for the texts of a request

A scan found five errors, and each now has a test.

- A crash. `token-for-wrong-host` asked for the name of a function in a variable. A search of all packages found two more crashes of this kind, for a
  number or a result of a function literal: `request-sized-memory`, and `nil-result-use`, which runs by default. The value of a method, as in
  `find := s.Find`, also stopped `nil-result-use`.
- False findings. `request-in-sql` and `request-in-url` did not see that a method replaces a field of a field, or that a second function stores the
  value. They now search a run of the method in which the text of the client stays. Without such a run, the field counts as replaced. A store on one
  branch, and a default for an empty text, hide no finding of a field of a field.
- Missed findings. In `request-token-in-log`, each comparison with a constant text counted as a check of the token, such as
  `r.URL.Path == "/health"`. The text must now depend on the login in the request.
- Missed flows. The rules now follow a text through `strings.CutPrefix` and `strings.CutSuffix`. The second result limits the host as `HasPrefix` does.
- Time. Five searches needed a time that doubles with each line such as `s = append(s, s...)`. They now keep their results.

Accepted limits:

- A direct store to a field of the struct still hides the finding if it is on only one branch.
- The search does not follow a pointer in the struct, as in `r.Filter.Sort = "id"` with a field `Filter *Filter`, and not a struct that a function
  returns as a pointer. The finding stays there.
- A condition of the type bool, such as `if debug { return }`, still counts as a check of the token.
- The `term` function of package outcome needs a time that doubles with each line `s += s`. It is not a part of this change.

## Helpers with TryLock: no correction

Small programs with `TryLock` showed two gaps. No real code in the module cache and the local projects (13,858 files with locks) has a wrong or
missed finding because of them, so there is no correction.

- Wrong `likely` finding of `self-deadlock` or `missing-unlock`: a helper such as `tryStep(held bool)` takes the lock only if the caller does not hold
  it, returns early if this fails, and releases the lock in both cases. The cause is the early return, and not `TryLock`. One real function has this
  form, `deleteObject` in Dominator, without `TryLock`. Its package gives the address of the lock to other code, so it has no lock finding.
- `deleteObject` has a real bug that gotcha misses for a different reason: after `if !haveLock { mu.Lock() }`, one return does not release the lock. A
  small copy deadlocks at the second call. `missing-unlock` examines only a lock that is surely held at the return, and here the lock depends on a parameter.
- Missed `self-deadlock`: a helper gives the result of `TryLock` to its caller, which then locks again. The fact `LockEffect.Result` tells this, but
  the lock state of `locks` does not use it. The real callers in gvisor and franz-go that we read release the lock correctly.

## Numbers from outside and checks of addresses

Three trial versions ran on 288 public projects (271 loaded, 83 of them only in part). Each hit was read in the source, with at most 40 functions for
each form.

A number that the code reads from bytes or from a text is an index, a limit of a slice expression, or a length for `make`:

- (a) The code examines only the upper limit, as in `if size > len(frame) { return }` and then `frame[6:size]`: rejected. The trial version had 16 hits. A
  smaller version was silent for a text that is a parameter or a part of a regular expression, and if a comparison of unsigned numbers excludes a
  negative number. It had 7 findings in the 288 projects: 4 real, 1 minor, and 2 wrong. 300 other modules (221 loaded, 77 of them only in part), which
  had no part in the design, gave 3 more: 1 real and 2 wrong. Together, 4 of 10 were wrong, because the program itself, or a different node of the same
  cluster, wrote the number. All 4 were about a number less than 0. A reduced version (137 lines without comments) looked only for a number of at most 32
  bits from bytes and a constant start, as in the example. It found 2 real bugs in the 288 projects, in which one packet from the network causes a panic,
  and nothing in the 300 modules. The condition for the merge was at least 1 real finding in a sample that no earlier version had seen. This sample had all
  279 other modules of the cache that import `encoding/binary` and `net` or `io` in one file (208 loaded, 85 of them only in part). It had no finding.
- (b) The code examines `n`, but uses `n+k`: 56 functions, rejected. In the 40 that were read, 2 are real, and both have a different cause: `count*108`
  overflows in the check. 1 is a file of the program itself. In the others, a different relation holds, for example a limit in a loop or two
  slice expressions one after the other.
- (c) The code does not examine `n`: 152 functions, rejected. Most of them read a table of the program: the generated `String` methods, the digits of
  a hexadecimal text, or the offset in an HMAC. Without the tables and without `make`, 58 functions stay. Of these, about 8 in 3 projects are real.
  In the others, the caller has the check, the type permits only correct data, or the program wrote the data itself. Of the 23 calls of `make`,
  13 give at most 4 GB of memory for a number of 32 bits, and 10 read files of the program itself.

A check of an address that refuses 127.0.0.1 but permits another address of the computer or of the internal network, such as `0.0.0.0` or
`169.254.169.254` (the idea `weak-address-check`): rejected. A trial version of 220 lines ran the check with known addresses. It is silent for all correct
checks, but it finds only 1 weak check in 89 projects with such checks. A person found 7 in 5 projects. The other 6 use a list from a different package or from
a struct, bytes of the address, or an error of a framework. A simple form, a function that calls `IsLoopback` and `IsPrivate` but not `IsUnspecified`, gives 28
functions. Only 3 or 4 of them protect an outgoing request. The others select a proxy, a route, or a text for the user, and 0.0.0.0 has no effect there.

The scheme of a request that a server gets, `r.URL.Scheme`, is empty, except in a request to a proxy: rejected after a search in the text of the 288
projects. Only 1 function of a server that is not a proxy compares it, and `r.TLS != nil` stands next to it, so the result is correct.

## A deferred literal that first examines the error

`use-before-error-check` and `use-after-error` gave a false proof for `defer func() { must(err); resp.Body.Close() }()`. They looked only for the first
use in the literal, and not at the calls before it. Here `must` ends the program if the request failed, so the code never gets to the use.

Now the literal has no finding if a call before the use possibly ends the run. A call that only logs the error changes nothing. A deferred use in the
literal runs last, so there a later call also counts. The same near form is a call after the `defer` statement in the function itself, as in
`defer rows.Close()` and then `must(err)`. If it possibly ends the process, the finding stays, but it has an assumption. A panic or the end of the
goroutine runs the deferred calls, so the finding then stays `proven`.

- Accepted limit: the rules do not examine which error the call in the literal gets. A use after `must(other)`, or after a function that ends the
  program only in a strict mode, has no finding.
- Accepted limit: the rules do not examine why a call after the `defer` statement ends the process. So a real finding also gets the assumption if an
  unrelated branch there has `log.Fatal`, or if the function later defers a call that panics.
- Rejected: a search for the error in the arguments of the call, and for each way through the called function. It kept these findings, but it needed
  about 130 more lines, and consul, moby, and prometheus have no example.

## An error that only the return statement sets

`deferred-nil-error` was silent for `defer finish(err)` if the function gives its error with `return e`. If `err` is the named result, the return
statement sets it before the deferred call runs, but the call kept the nil value from the `defer` statement. Now such a return statement counts as an
assignment. `return nil` and `return err` do not count, and neither does a result without a name or a different result. If the function also has an
assignment, the finding still names the assignment, so the earlier findings stay the same.

This is the first real effect of the correction: minio has 18 new findings, and all are real, but only the trace of a request or of a call of package `os`
loses the error.

## More errors that are always new

`wrapped-error-test` now also knows `errors.Join`, which never gives one of its arguments. It also follows a variable that has more than one possible
value, or that a deferred function literal captures. This is true for the error of the test, and for the error that the called function returns, as in
`all = errors.Join(all, err)` in a loop. Each possible value must be nil or a new error, or the rule stays silent. The search examines a value only one
time, and it does not look into the arguments of a call, so a variable that gets its own value does not give a search without an end. The rule also stays silent
if a goroutine, or a function that is not deferred, can change the variable, such as the body of a loop over a function.

## Findings that changed between two runs

`mixed-time-units` examined the arguments of a call in the order of a map. Only the first finding at a position counts, so for
`time.Unix(now.UnixMilli(), now.Unix())` the message changed between runs. Now the order is that of the arguments.

A search for the other loops over maps in `internal/leaks` found one more: `weak-redirect-check`. If a helper keeps an address in two cookies with one
call, both had the same position, and the rule selected the redirect of one of them by chance. Now the name of the cookie decides. The other loops only
fill a map, export one fact for each function, look for any match, or sort their result. This search did not include `internal/leaks/inspect`.

## Channels in private fields

The leak rules know only a channel in a local variable. A trial version followed each channel in an unexported field through the package, on the same 288
projects. It has 494 hits for 307 channels. The hits of the first two groups and of the sends in goroutines were read in the source. For the
other sends, the list had one line for each channel, and only the doubtful ones were read further. Rejected, because no form has several real findings:

- A send in an HTTP handler, if the receiver reads a limited number of times or can end: 5 hits, no serious bug. In 1, the third login request within
  a moment blocks. In the others, each request has its own channel, a loop calls the function that receives, or a different package receives.
- A return that leaves a channel open for a `range`: 3 hits, all wrong.
- A send in a goroutine, if the receiver can end before: 26 hits, 2 real and 2 minor. In the others, the capacity is sufficient, the receiver ends together with the
  program, or the sender and the receiver are the same goroutine.
- A send if the package never receives: 66 hits, 1 real. In most others, a different package gave the channel.
- All other sends: 394 hits. A second call blocks for ever only if the caller calls a method such as `Stop` two times, and nothing shows such a caller. Most
  channels are a semaphore, or have the answer to one request.

## A call that stops before the second lock

`self-deadlock` had wrong proofs for a helper that checks its caller first:

```go
func (s *store) flush(locked bool) {
	if locked {
		panic("the lock is held")
	}
	s.mu.Lock()
```

After `s.mu.Lock()`, the call `s.flush(true)` panics, and it never waits. The rule called the lock unconditional, because each run that returns takes it.
It did not look at the runs that stop. `sync.Once.Do` had the same error.

`outcome.Results.Through` now follows the calls from the first lock to the second one. It uses the arguments of these calls. If the run always stops
first, there is no finding. If a condition is not clear, the finding is only `likely`. If the values of the first function are right for only some of
its callers, one such caller is sufficient for a proof. The known findings in moby and kubernetes stay the same.

- The other searches let a run pass a check that stops the program, because a function that always stops has no use. This is right for a function, but
  not for one call of it. Only `Through` asks the question again.
- Accepted limit: if the run stores a value in the field of the check before the call, as in `s.closed = true; s.flush()`, the finding is `likely` for
  each value. Rejected: a search for this store (about 80 lines). It changed no finding in consul and 40 small projects.
- The users of `dominatesReturns` in `fieldreport.go` and `turn.go` stay. They ask about a call that returned, or about a send that possibly is missing.
- Accepted limit: a check of an error that a function of the package gives also makes the finding `likely`.
- The check can also be in a helper, such as `check(locked)` before the lock. If the helper always stops for the arguments of this run, there is no
  finding. If this is not clear, the finding is `likely` only if the helper stops because of an argument that the function got from its caller.
- A deferred call keeps its arguments, because Go evaluates them at the defer statement. The state of the objects can change until the call.
- Accepted limit: if the branch that stops takes the same lock before its panic, a real deadlock in this branch has no finding.
- Known false proof: both locks and the check are in one function, as in `s.mu.Lock(); if no { panic("no") }; s.mu.Lock()`, and each caller gives `true`.
  The search starts at the second lock, so it does not ask for the arguments of the callers.

## Functions with only a pointer result

`nil-result-use` knows a function that gives `nil, nil`, and the caller examines only the error. A trial version also accepted a function whose only
result is a pointer, and which gives nil after an error. The caller then uses the result without a check. The trial version ran on the same 288
projects, and 271 loaded. It has 37 hits for 13 functions in 11 projects. All 13 functions and their callers were read in the source. Rejected:

- 3 functions are real: a handler of a server after a database error, a tool for test clusters, and an example program.
- 2 are minor: a second request to the database for the same user, after a check that already loaded this user (12 of the hits), and a test helper.
- 8 are wrong (21 hits). In 4, the error cannot occur: `crypto/rand.Read`, a `Setup` that always gives nil, an address that the start of the program
  already set, and a value that a library already examined. In the others, the caller examined the same call before, the arguments select a
  different return statement, the program itself wrote the text, or `t.Fatalf` of an interface ends the function first.

A strict form accepts only the failures that `nil-result-use` proves for `nil, nil`. It keeps 2 of the 13 functions, the test tool and the example program.
Both are real, but this is less than the limit of 3, and it loses the only bug in a server. This form ran on 6 of the 11 projects. The other 5 have
only functions that were wrong or minor before, so they cannot change the result.

A nil result without a known failure has 232 more hits in 32 projects. This group was not read completely: a few lines of the caller for most hits, and the
source of the called function only for the doubtful ones. In almost all of these, the state of the program seems to exclude nil: a constant key, a value
that a middleware always sets, or an entry that the code found just before. 3 hits in 1 project have a different cause: the code examines `m == nil`,
continues without a return, and then writes to `m`. At least 1 of them is real. gotcha has no rule for this.

## Searches whose time doubles with each line

A line such as `n += n` or `s += s` uses one value two times. A search that follows both operands, and does not remember the values that it
already examined, needs a time that doubles with each such line. Thirteen searches had this problem. For each
of them, the analysis of a small program with 29 or 30 such lines did not end in 12 seconds. Now it ends in less than 4 seconds, and most of this time is
for the standard library:

- `internal/outcome`: the terms of the conditions, the texts with a constant part, equal expressions, the constants of a condition between two stores,
  and the search for a call in a condition.
- `internal/locks`: the state of a loop, the values that do not change in a loop, random names, the arguments that can release a lock, and equal addresses.
- `internal/races`: the values that a timer function knows, the conditions of the next start, and the part of an array that a slice has.

Each search now remembers its results, but only until it ends. The results of the terms depend on the way through the function, so a term is known only
during one question. The findings are the same.

A text can also become two times as long with each line. `acceptsText` in `internal/outcome` stops at 65536 bytes, and then knows nothing about the text.

`startsOne` in `internal/engine` had the same problem, and prevented the test for one of the other searches. The remaining code of `internal/engine` was not
examined.

## Only the proven findings of nil-result-use

A default run shows only the proven findings of `nil-result-use`. In three samples of new projects, 24 of 51 `likely` findings were wrong (8 of 21, 8 of
18, and 8 of 12). The limit for a default rule is 10 %. gotcha sees the same code in the real and in the wrong cases: the function can give nil and no error,
and the caller examines only the error. In the wrong cases, the caller knows that the value exists, for example because it has the name from the same list.
No condition in the code shows this. About half of the hidden findings are real, so the name of the rule in `--enable`, or `--confidence=unsupported`,
still shows them. Decided on 2026-12-30.

A function can also return the nil value of a call together with the error of this call, on a way where an earlier check shows that this error is nil:
`if err == nil && v == nil { return v, err }`. `use-after-error` and `use-before-error-check` ignore such a return. A trial version of `nil-result-use`
accepted it as `nil, nil`. In 288 projects (271 loaded), it has 3 more `likely` findings and no more proofs. All 3 are wrong: the nil value needs a map or
an entry in a cache that the program always makes correctly. Such a return is usually a check for safety. Rejected.

A user reported a wrong finding: the check for nil ends with `Fatal` of a logger that is an interface, and gotcha continued after it. The code cannot
always show that such a call ends the program. Now its known functions decide. Without them, the name decides, but only a name that log, klog, logrus, zap,
or testing uses for this, such as `Fatalf` or `ExitFunc`. A name such as `FatalOnError` is not one of them, because it needs a condition. The fact about a
function tells this to its callers, so a helper that ends with such a call is also known.

## A call through an interface that ends the run

The correction above was only for `nil-result-use`. The other rules knew `log.Fatal` and `t.Fatal`, but not `s.log.Fatal`, `tb.Fatal`, or
`die := log.Fatal; die("x")`. They had wrong findings after such calls, and each rule asked a different question.

Now one place has the answer: the SSA form has no code after such a call, as it has none after `log.Fatal`. `internal/engine/endings.go` finds the calls.
The SSA builder cannot do this for a call without a static callee. Thus gotcha gives it a copy of the syntax that has a panic after the call. No rule has to
ask if a call ends the run, and a new rule cannot forget it. A change in each rule was the other design. It needs code in about ten searches.

The name of a method usually decides. If the package has a method with the same name that returns, or a function value, gotcha first builds the SSA form to
find the functions that the call can run. This second SSA form is necessary in few packages. gotcha does not build it for the standard library.

A method `Exit` needs the parameters of `os.Exit`, or those of a logger. The review found `state.Exit()` of a state machine, after which the function
continues. A logger that does nothing and comes from another package still counts as the end of the run.

`missing-signal` and `goroutine-leak` have no finding after `t.Fatal`, although the other goroutines continue: the test failed, and its program ends soon.
`testing.TB` now has the same answer. In consul, this removes three findings after `require.FailNow`.

## A helper that returns only for a good argument

`require.NoError(t, err)` and own helpers such as `NoErr(t, err)` or `True(t, ok)` return only if the argument is good. gotcha knew only that they
possibly stop. Thus it had wrong proofs: a leak after `require.Error(t, err)`, and a race after a canceled wait.

Now a fact (`engine.Checks`) tells for which value of a parameter a function does not return. It comes from the body, not from the name. gotcha assumes one value,
follows the control flow, and looks for a return statement. The fact is exact: a parameter that the function changes, or a deferred call, gives no
fact. A function that returns a bool has the same kind of fact, so the helpers of testify are known through `assert`. Each caller then gets the condition in the
copy of the syntax, as if the code had the check. No rule has to know helpers.

The argument is in a variable before the call, so that the code runs it one time. A call whose argument is always wrong, such as
`require.True(t, false)`, ends the run.

The function can also be in a variable, if no code changes the variable after its declaration: a closure such as
`must := func(err error) { if err != nil { t.Fatal(err) } }`, which is usual in tests, a method value (`check := is.NoErr`), or a function. In 17
projects, about 3000 calls run a closure that gets an error or a bool and can stop.

`require.Nil(t, err)` (686 calls) uses `reflect.Value.IsNil`. The fact tells that an error that is not nil does not pass. This is not exact for an error, or
a different interface, that contains a nil pointer or a nil map. Accepted limit: a defect that occurs only for such a value after `require.Nil` is not found.
For an argument with a pointer type, such as `require.Nil(t, user)`, there is no fact.

The same search found a false proof for code with its own check: `ctx.Err()` is not nil after `<-ctx.Done()`.

The first version stopped the analysis of `tsdb` in Prometheus with "needed too much work". The cause was not the quantity of work, but a cycle. In
`app.Commit(); check; app = ...`, the state of `app` needs the later store, and the store needs the condition on the error of `app.Commit()`. The search
then asked for the same state again, without an end. The same cycle occurred before for a check by hand. Now a search for the state of an object
examines each call one time. Also, a search for a run does not ask if a checked call can fail, when the run can continue after the check.

- Accepted cost: the tests of `tsdb`, with a check after most calls, need about 7 % more processor time than before the fact. Other packages need 0 to 5 % more.

Two forms have no such fact: a method of an interface, and a helper that stops through a function in a field (`is.New` gives `t.FailNow`, `is.NewRelaxed` gives
`t.Fail`). gotcha does not know if the run ends. Thus a finding has no proof if its way has such a call that gets an error, or a bool that the code
calculates from one. This includes operators, calls, and the conditions that select a value, as in `is.True(err == nil && ok)`.

For a method, this needs a visible type whose method possibly stops. A type is visible if the package, or one that it imports, gives it a name. Without a
visible type, only a method without a result loses the proof: a method with a result usually returns. This lowers also some real findings, such as a second lock after
`a.NoErr(err)`. But it lowers none of the 61 proven findings of eight projects with their tests, and there no search met an interface method like this.

An error counts in each form in which a function can get it. Before, two forms had a wrong proof after `_, err := http.Get(url)`: `require.Equal(t, want, err)`,
where the parameter has the type `any`, and `require.Equal(t, "text", err.Error())`. The second one panics if there is no error, so the code after it does not run.
It counts only if no condition before the call shows that there is an error: after a later comparison, or on the other side of one, the proof was also wrong.

A helper can also give the error to a method of an interface, as in `func checkErr(a asserter, err error) { a.NoErr(err) }`. The fact `facts.JudgesParams`
tells for each parameter if a function possibly stops because of it, also through several helpers and packages. Thus a function that writes the error to a
log, and ends the process for a different reason, prevents no proof.

For a goroutine that waits forever, it is sufficient that the function ends. A call that can only panic, or only end the goroutine as `t.FailNow()` does, thus
does not prevent the proof. A call that can end the process does, and also a call of a function that the code does not show: a method with the name `Panic` or `Fatal`
can call `os.Exit`. Only the methods of `testing.TB` are known. Without this rule, the change lost the correct proof of a leak in kubernetes (`portforward.go`). The
proof assumes that other code recovers the panic, as a test framework or an HTTP server does; gotcha does not examine this.

Known gaps:

- a call that gives a value (`v := Must(run())`), two results as the arguments, and `require.NotNil`, which also refuses a nil pointer in an interface
- a helper that calls `err.Error()` without a check, as in `func text(err error) string { return err.Error() }`: it panics only if there is no error, and the fact
  `facts.JudgesParams` does not tell this difference. If each such helper counted, a call after the check of the error would also lose its correct proof
- an error in a field of a struct or in a slice, a generic helper whose type parameter has the constraint `error`, and a method value, if a function gets them and
  possibly stops because of the error
- a helper in a variable that the code changes, or in a field
- a type that ends the run, in a package that the package does not import directly
- the package `assert` of `gotest.tools`, whose helpers use a type switch on the parameter and a local variable for the result. A prototype for both forms
  needed 220 lines. In moby, the only project of the sample with many such calls, no wrong finding disappeared, 7 correct ones of low value appeared in
  tests, and `docker_cli_cp_test.go:424` got its proof again. Each form alone changed nothing in the largest set, so the prototype was rejected

## Values that a run does not have

A scan of the search for runs found three wrong proofs. Each of them gave a condition a value that the code does not give.

**A store through a different pointer.** After `touch(&skip)`, the store `*other = true` can change `skip`. The search took it as a sure assignment,
so `skip` was true. With a pointer to a different type, the analysis of the package stopped with a panic. Now only a store to the variable itself is
an assignment. After a different store, the value is unknown, and the finding has an assumption.

- Accepted limit: if a function gives back the address that it gets, as in `p := same(&skip)`, a real defect after `*p = true` is only `likely`.

**A conversion between integer types.** The search took `int64(u)` as the same number as `u`, although `math.MaxUint64` becomes -1. Now it knows the
range of each type on the platform of the analysis: `int` has 32 bits on `386`. A number in both ranges keeps its value, so a known small number
gives the same answers as before. If the new type has at least as many bits, the search also calculates the changed number. Thus it now proves some
real defects that it did not find before. A conversion from a smaller type does not give each number: `uint16(n) == 200` is false for each `int8`.
The same is true for the bits in `uint16(b)&0x100`, also in a different function. With a type parameter, the answer is unclear.

- A test compares the ranges with real conversions of the limits of all 11 integer types, for 32 and 64 bits.
- Accepted limit: if a conversion to a smaller type changes a constant, as in `int8(300)`, the answer is unclear.

**A loop that never runs.** The search took each loop as entered, unless an earlier condition examined its limit. In
`func work(n int) { for i := 0; i < n; i++ { ... } }`, this is wrong if all calls are `work(0)`. Now a proof that enters a loop asks for the arguments
of all calls. If no call gives the loop an iteration, the search looks for a different run, which does not enter the loop. Without such a run, the
finding has an assumption. If one call can enter the loop, or if other code can call the function, the proof stays.

- Each branch has only one answer, and only a proof asks for it. Thus the cost is small.
- The start of a loop now has no single value if a condition selects it, as in `i := 0; if low { i = -5 }`. Before, the search took the first one.
- The length of `make([]string, 0, n)` is now known also if `n` is not a constant.
- Accepted limit: if the limit is a field of a struct that the function gets as a value, the proof stays. The search does not follow such a copy.

## A value that the code compares with nil and then uses

A comparison such as `if m == nil` says that nil is possible. If the nil branch only writes to a log and continues, a later write to `m` panics.
`use-after-error` has the same shape, but it starts only at the error of a call, never at a comparison of the value itself. `nil-result-use` needs a
function that also gives an error. So no present rule is near enough for a small correction. A trial version ran on the same 288 projects, and 270
loaded, about 102 of them only in part. It is silent if the nil branch leaves the function, ends the program, or replaces the value, if a later
condition excludes nil, or if a method permits a nil receiver. The limits were at least 3 real problems and at most 10 % wrong. Rejected, because
each form has far more wrong hits:

- `if v == nil { ... }`, and then a use: 18 hits in 13 projects, all read in the source. 5 are real, 1 is minor, 12 are wrong. A request from outside
  can cause 2 of the real ones, and 1 of these 2 needs an administrator. The others are a command, a library, and an inner variable that hides the outer one.
- `if v != nil { ... }`, and then a use without a check: 120 hits in 40 projects. In a random sample of 40, far more than 10 % are wrong: a field that
  is always set, or a response after its error was examined.
- `v == nil && other` and `v == nil || other`: 96 hits in 32 projects. In a random sample of 40, about 26 are wrong: functions that compare two values,
  `len(entries) > 0` in the other part, and checks for a value that is never nil.
- `v != nil && other`, and then a use: 267 hits in 50 projects. In a random sample of 40, far more than 10 % are wrong, for the same reasons.
- The same forms in a loop: 3 hits, all wrong.

The samples of 40 were judged mostly from the lines around the hit. The callers were read only for the doubtful ones.

The wrong hits have two causes. The caller, or the function that made the value, excludes nil, and the check is only for safety. Or a later condition
depends on the same state as the value, for example a count that is 0 when the value is nil. The code near the check does not show these relations.

A stricter form accepts a hit only if each way after the nil branch comes to the use. This form was selected after the first results. It has 34 hits: 4 are
real, 5 are minor, and 25 are wrong. An example is `if x == nil || x.p == nil { return x.q }` in a function whose only caller already examined `x`.

The trial version finds none of the cases in the development halves of the two benchmarks (116 cases, 99 loaded).

## A condition on the element of a loop had no effect

`goroutine-race` missed a real race in tailscale (`cmd/jsonimports`): `numDiffs++` runs before the lock, in goroutines that a loop starts. In a small model,
the write was also silent in a loop over a list. There were two causes. The second one is in the next section. The write depends on the element, as in
`if strings.HasSuffix(file, ".go") { n++ }`. The loop stores the element in its variable before it starts the goroutine. The rule took this store as a
change that can make the condition false. If the code gave the element as an argument, there was a finding.

A correction existed, but it is not in the code. In it, this store did not count, because two elements can fulfil most conditions. These conditions still
hid the race, because they can select one goroutine:

- An equality, such as `file == name`. Two equal elements are possible, but the code usually expects one.
- A condition on the index.
- A condition on an element of a literal list, such as `[]bool{true, false}`.
- Accepted limit: `name != ""`. A comparison with a constant still counts as a division of the work, because of `for i := range 2` with `if i == 0` and `else`.

Not done: a loop over a function, such as `for file := range strings.Lines(text)`. The body of this loop is a function of its own, so the engine sees no
loop, and `goroutine-race` and `self-deadlock` miss a second iteration. A prototype needed about 500 lines. A search in 13 projects found 5 such loops that start goroutines,
all with an iterator of the standard library, and the prototype gave no new finding for the ones that it examined. This is a known limit. The loop of tailscale has this form, so it still has no finding.

The correction needed about 65 lines and was correct in small models, but it gave no new finding in the 25 projects of the precision test, among them kubernetes,
minio, consul, moby, vault, and tailscale. The code is in the local branch `conditions-on-loop-elements`.

## A semaphore with more than one slot had no effect

This is the second cause of the missed race in tailscale. A loop limits its goroutines with `slots <- struct{}{}`, and each goroutine ends with `<-slots`.
`goroutine-race` takes the send as a wait for an earlier goroutine, also for a channel with 8 slots. This is correct only for one slot. With more slots,
two goroutines can run at the same time. The rule knows that a send with free room does not wait, but only if the send runs once for each channel.

A correction existed, but it is not in the code. In it, the send ordered nothing if the channel had a constant capacity of two or more, and if the code had
one send and one receive for it. It needed about 55 lines and was correct in small models, but it gave no new finding in 3 complete projects and in
parts of 5 more. It also did not find the race of tailscale, because that semaphore is behind methods of a different package and its capacity is `runtime.NumCPU()`.
The code is in the local branch `semaphore-slots-rejected`.

## Deferred releases that had no effect

Three more forms of a deferred release hide a real leak. Corrections for them existed, but they changed no finding, so they are not in the code:

- In a loop, the deferred literal also uses a value that lives longer than the round, such as an error handler.
- Only some runs register the release before the call, as in `if cleanup { defer func() { f.Close() }() }`.
- The literal releases the resource only after an error, as in `defer func() { if err != nil { tx.Rollback() } }()`, and the function returns nil without a
  commit.

The measurement had 7 complete projects, among them moby, consul, and kubernetes, the packages of 5 more projects that load, and packages of the module
cache that contain one of these forms. About 250 lines of code gave no new finding there. Many modules of the cache did not load, because their dependencies were not on the disk.

## The limits of a value from outside

A scan found wrong proofs for comparisons with a variable. The search took each value from outside as free: it can have each value of its type.

**A value that has only some numbers of its type.** `int(b)` is never more than 255 for a byte `b`, and `len(s)` is never negative. Thus
`if int(b) > limit` is never true with `var limit = 1000`. Now the search for a value from outside also tells which numbers it surely can have. A
comparison asks if the other value fits these numbers. The same numbers decide a conversion of a conversion, such as `int32(int64(b)) < 0`. A number
from `strconv.ParseInt(s, 10, 8)` and the length of `os.Args` or `strings.Split` also have such limits.

**The limit of the type.** `if u < limit` is never true if `limit` is 0 and `u` has no sign. For a byte, `if b > limit` is never true if `limit` is 255.
This is the same question, with the limits of the type. No text is less than `""`.

- The proof stays if the other value fits: `int(b) > limit` with `limit = 254`, or `len(s) > limit` with `limit = 2`.
- The length of a part of a list, as in `len(l[:n])`, is free only if `n` is free. Before, `len(l[:2]) > limit` was possible for each limit.
- The results of `%`, `&`, `>>`, `cap`, and `min` were never free. Tests now keep this.
- Accepted limit: if the search does not know the other value, a comparison at the limit has an assumption. An example is a field that it cannot follow.
- If several stores or return statements give the value, the one with the most numbers decides. Each of them must be possible. The search does not join
  the numbers of two of them, because there can be a gap between them.
- If several calls give a parameter its value, one call is sufficient only if the function has no other integer parameter. Else two conditions could need
  two different calls: `n > limit && m > limit` is never true with `work(int(b), n)` and `work(n, int(b))`. Then only the numbers of all calls are sure.
- No `int64` is more than `math.MaxInt64`. The set of numbers took this condition as true for each number. A `uint64` can be more.
- Accepted limit: for a negative `int8`, `uint64(n)` is a very large number. The search uses only the numbers that keep their value, so
  `uint64(n) > limit` has an assumption. To know both parts, each value needs more than one range.
- The findings in consul and moby are the same as before.

## A loop that leaves in its first iteration

`for _, item := range items { ...; return nil }` has no way back to its condition. So the search did not take it as a loop, and did not ask if the calls
give it an element. A leak in such a loop was proven although the only call is `f(nil)`. Now each `range` statement over a list, a map, or a number asks
this. In an outer loop, the search also took the wrong step as the first iteration, because only the other step has a way back. This is corrected too.

A loop over a text, `for range s`, now also asks if a call gives it a text that is not empty.

- Accepted limit: a loop over a function, `for x := range seq`, always counts as entered. The search does not ask if the function calls `yield`.

## Empty parts of the memory of a string

`readonly-mutation` knew only `b[:0]` as an empty part. `copy(b[2:2], src)` and `clear(b[n:n])` also write nothing. Now a part with the same start and
end is empty, for equal constants and for one value.

## A value after a failed type assertion

After `t, ok := x.(*T)`, the branch `if !ok` must not use `t`, because it is nil. The same is true for a map lookup that gives a nil pointer. `use-after-error`
now finds such a use, but only `--confidence=unsupported` shows it. In 459 projects (45 of them loaded only in part), it has 17 findings in 7 projects.
All were read with their callers:

- 3 are real crashes in 2 projects: an AWS error that is not directly an `APIError` (ops, 2 findings), and a Java file that the program cannot read or parse
  (spanner-migration-tool).
- 1 is a real bug with a different effect: monet has the check in the wrong direction, so each upload gets an error.
- 1 is not clear (CouloyDB).
- In 12, the failure cannot occur in the usual program, 10 of them in metering-operator. The branch is only a check for safety.

gotcha gives no finding if all the callers in the package give a value of the correct type. In the 12 findings above, it cannot see this.
The limit for a default finding is 10 % wrong. Decided on 2027-01-01.

Known gap: a method that works with nil, but gives a nil value to the next call, as in `obj.GetObjectKind().GroupVersionKind()` of config-sync.

## The order of a map in the output

`resource-leak` for a helper of another package that gives `*sql.Rows` was there in 11 of 14 runs. The fact of the helper had the name of the resource for the
user. `sql.Rows` and `pgx.Rows` have the same name, "result set", but only an error of `Scan` of pgx closes the rows. A loop over a map decided which of the two
the fact named. Each kind of resource now has an ID for the facts, and a test checks that no two kinds have the same one.

All 675 `range` statements over a map or a function in the code were then read. Most of them fill a set, sort their result, or ask a question with one answer. These
could change the output, and now have a fixed order:

- `possible-write-under-rlock` and the finding about a returned object named one of two locks by chance, if both locks fit.
- The search for possible runs (`internal/outcome`) gave numbers to its terms in the order of a map. The first term that fits decides some answers.

## A function that ends the writer that it gets

`unflushed-writer` gave a proven finding for correct code: a function got a `gzip.Writer` as an `io.Writer`, wrote the data, and closed the writer with
`w.(io.Closer)`. The rule now follows the type assertion in a function of the same package:

- There is no finding if the function calls `Close` or `Flush` after the type assertion, also through a second function.
- A type assertion that fails for the writer has no effect. For example, the method `Flush` of a `gzip.Writer` gives an error, so `w.(http.Flusher)` fails.
- If the function puts the writer in an object, or gives it to a method of an interface, the finding is `likely`.

For a function of another package, the finding is `likely`. Before, it was `proven`. No fact tells what such a function does with a writer. The functions of
the standard library are the exception: their code has no type assertion that can end one of these writers, apart from a `bufio.Writer`.

Real projects did not help with the choice between `likely` and no finding. The rule has no finding in 9 projects (3 of them loaded only in part) or in the
dependencies of 6 of them, before and after the change. `likely` stays, because a function that gets an `io.Writer` rarely closes it.

Known gap: a function of another package that closes the writer still gives a wrong `likely` finding.

## More searches whose time doubles

`needsContent` of `drained-reader` did not remember the values that it examined, so 27 lines such as `s = s + s` needed a long time. All the functions in
`internal/leaks` and `internal/locks` that call themselves were then read, and the tests of both packages also ran with such lines after each
assignment. Five more searches had the same problem, and a small program shows it for each of them:

- `partsOf` and `isOwn` of `lost-deferred-error`, for `err = errors.Join(err, err)` and `f = either(f, f)`.
- `isFile` of `unchecked-download`, for `w = io.MultiWriter(w, w)`.
- `DecidedStep` in `internal/leaks/inspect`, for the sums in a condition.
- `endsAfterFirst` in `internal/locks`, for the sums in the condition of a loop.

`IsNotEmpty` in `internal/engine` had it too, for a text that the code compares with a constant. All of them now remember their results. The
other searches have a small limit, or remember their values.

`canSucceed` in `internal/outcome` still doubled for `err = errors.Join(err, err)`: 25 such lines needed 71 seconds. Its exact search did not use the
memory of the first search, because its answer also depends on the way to the call. It now keeps its answers until the end of one question.

The search for the line of a condition (`testedPart` in `internal/outcome`) had this problem too, for a condition such as `(a || b) && (a || b) && ...`.
Now it remembers the number of each block.

## A body that the code replaced

`use-after-cancel` gave a proven finding for correct code: the function read the response, called `cancel()`, stored `io.NopCloser(bytes.NewReader(data))` in
`resp.Body`, and then read `resp.Body`. The rule did not examine the stores in this field.

`inspect.BodyChanges` now tells which body a response has at a place:

- There is no finding if each path to the load has a store of a value that surely has nothing of the first body, and no later code can bring this body back. A new
  object can keep the first body as an `io.Closer`, because a read does not use it.
- The finding is not proven if the code possibly replaced the body: with a store on only some paths, with a value that is not known, or in a function that gets
  the response, such as `httputil.DumpResponse`, or an object with the response.
- The finding stays proven for a read before the store, for a reader that the code got before the store, and for a wrapper around the first body.

`unchecked-iteration-error` had the same gap for a `bufio.Scanner` that reads such a body from memory: its connection cannot fail. Its finding also has an
assumption if the code possibly replaced the body. `drained-reader` already examined the
stores. `http-body-leak` takes a store as an unknown use, and `unchecked-download` is still correct, because the stored data is the same error page. No rule reports
a read of `resp.Body` after `Close`.

## Data that has a value before the first request

`lazy-init-race` has 31 findings in 24 of 467 projects. All were read in the source: 4 are real, 19 are minor, and 8 are wrong. Minor means that two requests
do the same work two times, make two objects, or write the same value. In the 8 wrong ones, the data always has a value before the first request (7), or each
request has its own object (1). gotcha was already silent if the setup code sets the data, but it had three gaps. The corrected rule removes 6 of the 8 wrong
findings, and no real or minor one:

- Each write in a request that did not depend on the old value was a reason to ignore the setup code. Now only a write that can remove the value is such a
  reason, but not a new element of a map or the assignment of a new object (4 findings).
- A function that the setup code calls, and that gives a value to a field of a new object only if it is nil, counts as setup code (1).
- A constructor can set a field after a call that can fail, if it does so before other code can get the object (1).

2 wrong findings stay. In one, `main` gives the value to the constructor as an argument. In the other, a function makes a new object for each operation, but
gotcha does not see that the requests do not share it. The rule stays off by default: 8 of 31 wrong was too much, and most of the other findings are minor.

## Three wrong answers of the engine

A scan found three functions of the engine with a wrong answer. Many rules use them.

- A loop such as `for i := 0; i < 1; i++` has one iteration only if its body does not change `i`. For a variable that a function literal captures,
  the engine did not examine the body. Thus `if retry() { i-- }` hid a race of the goroutines that the loop starts. Now a store in the body, a store in
  the literal, or the address of the variable makes the number of iterations unknown.
- A variable that a literal reads is not nil only if a store comes before the read on each path. The engine examined only the values of the stores. Thus it
  said that `p` is not nil after `var p *int; if ok { p = new(int) }`. The result of a function that recovers from a panic can also be nil.
- A default branch is a doubt only if the switch has all constants of the type. A type without constants met this condition, so `lost-result` was `likely`
  and not `proven`. Now the switch must have two constants of the type. One constant is often only a special value.

## The opt-in security rules on new projects

The 28 security rules that are off by default ran on two samples, without a change of a rule. "Real" means that a person can do something that the program
should prevent. "Minor" means that the defect gives nothing new to an attacker, or that only an administrator can use it.

The first sample has 467 projects (446 loaded, 77 of them only in part). It has 69 findings, and 19 of them are in tests or in programs with defects on
purpose. Of the other 50, 16 are real (in 11 projects), 29 are minor, and 5 are wrong. 11 rules have no finding.

The second sample has 162 servers (159 loaded, 22 of them only in part) that no earlier measurement used. A code search selected them by the library of the
server (115), an LDAP search (22), or an archive package together with a request (25), and not by a defect. A rule was a candidate for the default with at
least 10 findings in 5 projects, and at most 10 % wrong. This was fixed before the scan. The four rules under test:

| Rule | Findings | Projects | Real | Minor | Wrong | Result |
|---|---|---|---|---|---|---|
| `skipped-login` | 0 | 0 | 0 | 0 | 0 | too few |
| `weak-path-check` | 0 | 0 | 0 | 0 | 0 | too few |
| `archive-path-escape` | 3 | 2 | 0 | 3 | 0 | too few |
| `unescaped-ldap-filter` | 9 | 6 | 5 | 2 | 2 | too few, 22 % wrong |

All findings of `unescaped-ldap-filter` are in the 22 projects with an LDAP search. The 2 wrong ones are in one project: the caller permits only letters,
digits, and a few other characters in the name. The 3 findings of `archive-path-escape` are not in the 25 projects with an archive package.

`request-in-url` ran later on the same 162 servers, with the new search for the start of the host. It has 24 findings in 3 projects: 2 are real, because
everyone can send the request, and 22 are minor. The 22 are in one image service, and all use the same function. By default, only the own computer can
send a request to this service. None is wrong, but 3 projects are too few.

The other rules have 48 findings. The rules with at most 10 findings were judged: `weak-password-hash` 6 real and 1 wrong, `default-token-key` 4 real,
`password-in-reply` 3 real and 2 minor, `plain-password` and `token-without-end` 1 real each, `predictable-secret` and `readable-login-cookie` 2 minor each,
`request-in-html` and `unsigned-login-cookie` 1 minor each. `wildcard-credentials` (13) and `constant-login-password` (11, in 2 projects for training) were
not judged.

`skipped-login` finds the login check of a middleware by words such as `token` and `cookie` in names. In its only finding in the two samples, `Cookie` is a
method of gin, and `TokenVerify` is a name of the project. Each of them is sufficient. A trial form without words needs a middleware that can answer with the
status 401, itself or in a function of its package. It also finds this case, and one test of the rule fails: a middleware that calls only `Abort`. Only 9 of
the 629 projects search a text in the full address, and only 1 of them does this in a login check. So the samples cannot show how exact this form is.

## Three wrong proofs of the unsafe rules

- `unsafe-align` had a proof for a cast of `&buf[i]` to a type with pointers, although each `i` was a multiple of 16. An index that the code shows as a
  multiple now gives no finding. The finding for each other index that is not constant and that lowers the alignment is `likely`. The type of an array
  of bytes gives the alignment 1, so a cast of its address is still `proven`.
- `readonly-mutation` had a proof for `append(b[:len(b)], '!')`, where `b` has the memory of a string. The slice is full, so `append` makes a new array.
  Now a proof needs a constant length and a constant capacity. If they are not known, the finding is `likely`.
- `atomic-align-32` had a proof for a call in `if bits.UintSize == 64 { ... }`, which never runs on a 32-bit platform. If a constant condition is around
  each call, or returns before it, the finding is now `likely`. A variable with the result of the condition, and a helper, are known gaps.

Rejected: a larger version found a value of the index that misaligns the address, followed lengths through helpers, and used the constants of the
32-bit type check to find the calls that never run. It kept more exact proofs and removed more findings, but it needed about 860 more lines. No finding
of a real project changed.

## Files that were not in the key of the cache

The key of the cache had only the Go files of the build. But the analysis also uses the names of the files that the build ignores, and the content of the
assembly files. So gotcha showed old findings after a user added `other_windows.go` or edited a `.s` file. The key now has both. The file
`internal/driver/files.go` decides which files an analyzer gets, and the key uses the same lists. `ReadFile` of a pass refuses each other file.

An examination of all inputs of the analyzers found two more gaps, both in `atomic-align-32`:

- The rule uses `build.Default`, which has the variables `GOOS` and `GOARCH` but not the settings of `go env -w`. The key had only the result of
  `go env`, which is the same for both. It now also has the values of `build.Default`.
- The rule read the build constraint from the file that a comment `//line` names. This file is possibly not in the build. The rule now reads the
  file of the build. Only for the output of cgo does it read the file of the comment, and only if this is a source file of the package.

## Peak memory on three large projects

In a scan of 408 projects with a 4 GB limit (`--cache=false`, `GOMAXPROCS=3`), gotcha stopped on three projects: `pingcap/tiflow`,
`PaloAltoNetworks/terraform-provider-panos`, and `skyelan1999/aide`.

- `pingcap/tiflow` stopped at 4 GB (exit 137). Under 8 GB, it peaked at 5,617 MB RSS in `decide32`, after the package analysis peaked at 3,226 MB.
  `buildsFor` called `packages.Load` with `NeedTypes | NeedSyntax` and kept all syntax trees and full dependency types in memory while the 64-bit `run`
  stayed live. Freeing `run` before `decide32` and streaming the 32-bit type checks with `compactPackage` cut peak RSS by 42.6 % (5,617 MB to 3,223 MB
  mean under 8 GB; 3,062 to 3,470 MB under 4 GB) with identical findings and -0.4 to -1.3 % fewer user instructions on `nats-server`, `minio`, and `vault`.
- `PaloAltoNetworks/terraform-provider-panos` still needs more than 8 GB (exit 137 at 8,395 MB RSS). Its single root package `internal/provider` has 153
  files and 41 MB of Go source. At GC #82 (2,563 MB live heap, which grows to 7.7 GB with `GOGC=200`), syntax trees and `types.Info` held 795 MB (31 %)
  while `reach` (339 MB), `gotchassa` (333 MB), `races` (221 MB), `locks` (211 MB), `lockset` (203 MB), and `callbacks` (183 MB) also stayed live.
- `skyelan1999/aide` completed under 4 GB at 2,544 to 2,698 MB RSS (682 MB live heap in `aide/internal/server`: `locks` 136 MB, `reach` 122 MB, `races`
  109 MB, syntax ~100 MB, `gotchassa` 74 MB).
- Rejected: running `engine.Syntax` analyzers first in `runAnalyzers` to free ASTs and `types.Info` earlier. With a barrier before the other analyzers,
  `terraform-provider-panos` completed at 6,518 MB RSS, but `nats-server` wall time rose by 23.5 % (23.76 s to 29.35 s). Without a barrier (syntax-first
  order), `terraform-provider-panos` used 7,611 MB RSS and `nats-server` user instructions rose by 4.1 % (194.4B to 202.4B), above the 2 % limit.

## A hidden finding that hid another one

The modules `leaks` and `security` show one finding at each position. The analysis made this choice first, before the filters. So a finding that the
user did not see could hide another one: `//gotcha:ignore resource-leak` at an `os.OpenFile` also hid `missing-truncate` and `readable-private-key`.
A baseline and `--confidence=proven` did the same. With the last one, a `likely` `use-before-error-check` hid a proven `unchecked-iteration-error`.

Now the analysis keeps the findings of all rules, and the report makes the choice after all filters. The first rule of the catalog wins.
A new baseline has all the findings of a position. With an old baseline, a finding that was hidden before can appear.

- In 6 projects with all rules (bbolt, caddy, syncthing, prometheus, moby, consul), no position has findings of two rules. Packages of caddy and
  syncthing that need missing modules are not in this number.
- Accepted limit: in the modules `races` and `locks`, one finding at a position still hides the others, also if the user ignores it. The rules there
  often tell the same defect. `reach.Program.Settle` also drops a finding that needs evidence if a different finding is at the same position.

## Lock helpers of other packages

`goroutine-race` gave a false proof for correct code that takes its lock in a function of a different package, as in
`guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)`. The test of equivalent programs found this. gotcha knew such a function only by its name: `Lock` was a
lock, and `Enter` was not. Now the lock summary of the function tells which lock it takes or releases.

- It is not always sure that a function takes or keeps a lock: a condition can be hidden, or the caller can ignore the result of an attempt. Such a lock
  does not hide the race, but it is no proof either: the finding is `likely`, with an assumption.
- A constant argument decides a condition, as in `guard.EnterIf(&s.mu, true)`, if the function has no other one. A result decides an attempt, as in
  `if guard.Attempt(&s.mu)`, if the source of the function shows that this result means success,
  and if no code can release the lock between the attempt and the test of the result.
- The name `Lock` counts only if the facts do not tell all that the function does, as for a lock with a compare-and-swap. It also counts for a method
  `Lock` with a hidden condition: the user can disable such a lock.
- Two mutexes in two package variables are two locks, also if the caller does not know the variables. A variable with a pointer can have the mutex of a
  different one.
- A function that releases an element of a list, as in `guard.LeaveIndexed(locks, i)`, makes the other locks of the caller possible only if the list has
  pointers to locks and is an argument. Otherwise, correct code with one lock for each part of a map would get findings.
- A race between two mutexes that the caller cannot name stays `likely`: the check for a lock that goes from one goroutine to the other does not know them.
- Known gaps: a call through an interface, and a local function with a name such as `lock`, still have a lock without a name and without an end.

## A helper that releases the lock of its caller

`func (s *S) step(held bool)` releases the lock if the caller holds it, and takes and releases it for other callers. gotcha thought that the caller
still has the lock after `step(true)`. This gave false findings of `missing-unlock` and `self-deadlock`, and it hid a write without the lock.

The cause was the join of two paths. A path that takes the lock again never continues if the caller holds it, but it still counted for such a caller.
The lock state now tells which paths occur if the caller holds the lock, and a join uses only those.

- A path with a second `RLock` can continue. It thus still counts, and the lock of the caller is then only possibly held.
- It is not enough to change `||` to `&&` for the old flag. In `if !held { mu.Lock() }; ...; if !held { mu.Unlock() }`, the release would then read as a
  release of the lock of the caller, and real deadlocks go away. If only some paths took the lock, its release is now doubtful, and the other paths
  tell what happens to the lock of the caller. If all paths release it, the caller possibly still has it, and there is no finding.
- An early visit of the code after a loop does not know yet that the loop takes the lock. The dataflow now calculates the states of such a function
  again from the last states only. It does this only if some paths of the function hold its lock and others do not.
- Such a helper is no handoff of the lock, so it does not stop the deadlock rules for this lock in the package.
- The facts tell this about a helper of another package too. `goroutine-race` uses them: after `step(&mu, true)` the lock is free, and after a helper that
  takes the lock for some callers and releases it for others, a lock that the caller held is only possible.
- Two programs of the path tests, `lockreleased` and `lockreleasedearly`, had such a wrong finding of `self-deadlock`. They now need no finding.
- Known gap: after `if !held { mu.Lock() }; mu.Unlock()`, gotcha does not report a write without the lock in a caller that held it.

## A function literal that cannot release the lock

`missing-unlock` gave no finding for a function with a function literal that calls code of another package. In `golang.org/x/exp/trace`, the method
`Write` returns an error with `ringMu` locked. The rule did not report it, because a deferred literal calls `trace.Stop()`. gotcha did not see a lock
operation there. It only did not know the function, and each unknown call in a literal stopped the rule.

Now a literal stops the finding only if it possibly releases this lock. The rule asks the search in `mayrelease.go`, which
the check of flags such as `closed` already uses. This search knows the names of the locks, the functions that release a lock for a caller, and the code that gets the lock
as a value. If the code does not show the answer, there is no finding.

- The search compares the declarations of the fields or variables that contain the two mutexes, and not their names. It thus sees that `parent.mu`
  is not `s.tempDirMu` if `parent` is a local variable. Without this, the second defect below stayed hidden.
- Different declarations show different mutexes only if both contain the mutex itself. After `var p = &mu`, `p.Unlock()` releases `mu`. If one side is a
  pointer or a `sync.Locker`, the literal stops the finding. The first version compared only the names, and had wrong findings here, also proven ones.
- We compared all lock rules on 13 projects (among them consul, moby, nats-server, and prometheus), the standard library, and x/exp. There are
  2 new findings, both real, and no other change: `Write` in x/exp, and `makeTempDir` in `testing`, which returns with `tempDirMu` locked if `os.Stat`
  fails. The prototype also examined `missing-unlock` in the packages of 741 modules that these and other projects use. It found nothing more.
- minio and etcd are not in the comparison, because they did not load without downloads.

Without a literal, the same pointer gave wrong proofs too: after `mu.Lock(); p.Unlock()`, `missing-unlock`, `self-deadlock`, `mismatched-unlock`, and
`double-unlock` thought that `mu` was still held, or still free. `lock-order-inversion` and `wait-with-lock` had wrong `likely` findings.
The correction is in the lock state, so all rules get it. If a function releases a lock that it did not take under this name, it possibly does not hold
a lock with a different name any more, if one of the two is a pointer or a `sync.Locker`. The same applies to a lock that the caller holds.

- If the function took the lock of the pointer itself, as in `p.Lock(); p.Unlock()`, this is a different mutex, and the findings stay.
- A `sync.Mutex` is never a `sync.RWMutex`, and two variables that contain the mutex are never the same.
- A caller often does not know the variable of another package, because it is not exported or the import is indirect. The first version then thought
  that the release could be one of any lock, and lost proven deadlocks around each helper that releases its own lock. Now the summary of the
  helper lists the locks that it gets through a pointer. Each other unknown variable contains its mutex.
- A release through a pointer does not change what an earlier `Lock` of the same function tells: if the caller holds the lock, that `Lock` waits
  forever. Without this, a helper with `mu.Lock(); mu.Unlock(); p.Unlock()` made its caller look like a function that releases a lock for others, and
  the rules then ignored this lock in the complete package.
- Known gap: `lock-order-inversion` compares the released locks by name if the second lock is in a called function. A helper with
  `p.Unlock(); other.Lock()` can thus give a wrong `likely` finding.
- Accepted limit: after `mu.Lock(); p.Unlock(); p.Lock()`, the function surely holds `mu`, but gotcha does not know it. The data behind `mu` then
  gets no finding from this function.
- The lock rules have the same findings as before on std, consul, moby, and nats-server. So this corrects small programs, and no finding in real code.

We also looked for functions that take a lock only if a parameter or a local variable says so, and that have a return without a release on that path.
In 13,858 files we found 2 real bugs, both in Dominator (`deleteObject`, `makeFileSystem`), so `missing-unlock` still examines only a lock that is surely
held.

## Functions that examine a response

`resource-leak` followed a file or a result set into a function of the same package, but `http-body-leak` did not do this for a response. Each call
with the response as an argument counted as a possible close. So one call of `checkStatus(resp)` hid each later return without a close, and a function
that sends a request and then calls `checkStatus` was no helper for its callers.

`http-body-leak` now also examines such a function, with the same decision about its effect (`Acquisition.effectIn`):

- A function that closes the body, or reads it to its end, on each path releases it.
- A function that uses only the status and the headers does not release it.
- All other functions are unknown, and give no finding. Examples are a function that keeps or returns the response, that closes it on only some of its
  paths, or that possibly reads only a part of it.

The first version also had findings in correct code: after `if isEmpty(resp) { return }`, there is no body to close. So a function is also unknown if it can
tell this to its caller: it compares the response with nil, uses the body or the length, or compares the status with 204, 304, a number next to
one of them, or a value that is not a constant. A status below 200 is no such case: `net/http` gives only 101 to the code, and its body is the connection.
A function that compares the text `resp.Status` or a header such as `Content-Length`, or that puts the status in an interface before the comparison,
still counts as one that tells nothing about the body.

## The conditions around a callback of a different package

`goroutine-race` proved a race for a callback that never runs: `lib.Run(false, func() { x = 1 })`, if `Run` returns for `false` before it starts the
callback. The fact about `Run` told only that it starts a goroutine. The same was true for `lib.Check(func() bool { return false }, fn)`.

The fact now has each condition that compares a parameter, or the result of a callback, with a constant. The caller compares them with its arguments:

- If one of them is false, the callback does not run, and there is no finding.
- If all of them are true, the race stays proven.
- If the caller does not know one of them, the race is likely.

An argument that is possibly not nil is sufficient for a condition such as `p != nil`, because a caller usually gives a value.

A function of the same package had the same wrong proof for a callback such as `func() bool { return false }`, if a different call gives a callback that
permits the start, or if the callback gives an error. gotcha now examines the callback of the call that the finding is about.
If a function only passes the callback on, gotcha follows it to the call that gives it. A callback that never returns does not permit the start, and a
callback can have more than one result.

A check of an error before the callback keeps the proof if the call can succeed for all arguments, as `os.MkdirAll` can. All other conditions make the
race likely: a field of an argument, a part of `a || b`, or a helper that refuses some arguments. gotcha does not know what the caller did with them.

On packages of Kubernetes, moby, consul, and syncthing, with their tests, no finding changed.

Known gaps:

- A race is likely, and not silent, if a helper before the callback always fails, or if the code around the call already excludes the argument.
- A race is only likely if the function changes the parameter before the condition, or if the result of a method value decides.
- In a different package, the proof is still wrong for `for !check() {}` with a callback that always gives false, for a loop over a list that is nil
  for this call, and for the default case of a `select` statement with a closed channel. The fact has only conditions that compare one value.

## Silent races behind a condition

Two forms of a race had no finding, although the same form with a different condition had a proven one:

- `run(func() bool { return true }, func() { x = 1 })`, if `run` starts the second callback only if the first one returns true. A start under a condition
  did not count for a caller, except for a comparison with nil. It now counts if the arguments of the call fulfil all conditions. Constants count too.
- `go after(ctx, fn)`, if `after` returns for `ctx.Err() != nil` and then starts `fn`. `ctx.Err()` counted as a wait for the end of the context. But if
  the result is nil, the goroutine did not see the end. Thus a later cancel does not order the accesses.

No finding changed in moby, consul, syncthing, bbolt, caddy, and pebble.

The goroutine must be able to start before the end of the context: some run gets to the start without a call of `cancel` and without a wait for the end,
and a time limit is not zero or negative. A deadline counts only with a positive constant after `time.Now()`. A start behind a wait for a channel has no
finding: possibly no code gives the signal. A `select` statement with a default case does not wait, if the caller did not use its own channel before.

A variable gets one finding. Before, the first pair of accesses gave it, also if only a later pair has a proof. Now a finding with an assumption waits
until the search ends, and a proven one comes first. The search for a proof examines at most 1000 more pairs of a function, because a function can have
millions of them. Without a proof, the first finding counts. The line of a finding can thus change. An ignore comment stays at its line: at the line of
the likely finding, it does not hide the proven one, and at the line of the proven one, it hides the only finding of the variable.

Known gaps, all without a finding:

- The caller does not know the result of the callback, or a different function passes the callback on.
- `ctx` is in a field, comes from `context.WithValue`, or other code gets its cancel function before the goroutine starts.
- A helper examines `ctx.Err()`, or the other access is in a second goroutine.

## One text for each type

The facts of `internal/reach` name a type by its text. Before, this was the text of `types.TypeString`. It is different for `[]Alias` and `[]Mode`
after `type Alias = Mode`, for `any` and `interface{}`, and for `func(a int)` and `func(b int)`. Thus gotcha did not see that a type implements an
interface. If only one different type was left, a call through the interface had a proof with the method of this wrong type. Two types with one
name in two functions also shared one entry.

`engine.TypeText` gives two types one text only if they are identical. `internal/outcome` still uses numbers, because it needs no name in a fact.

No finding changed on nats-server, moby, consul and syncthing.

## A function that closes two channels

A write has no race with itself if its function closes a channel: the second close panics. That is not correct if other code gives the object a new
channel. For two channels, gotcha asked this only about the last one. Now one channel that no code renews is sufficient.

Known gaps:

- gotcha does not see a new channel in a struct that is a field of the replaced struct. Then a write has no finding.
- Only `request-race` knows this. `goroutine-race` still has a finding for such a handler.

## Suspicions that stay as they are

A search for mistakes in the code found these, and a small program confirmed them. No change is necessary or simple:

- A handler behind about 20 nested wrappers that each call the next handler in two places costs one second more, and each wrapper more costs two
  times as much (`placeOf` in `internal/reach`). No project has so many.
- If one path to a map reads it under a lock and the other path does not, the last path in the code decides which of two rules has a finding
  (`sameOwner` in `internal/locks`). Both rules name the same variable, and both are only likely.
- `s.once = new(sync.Once)` for a field of type `*sync.Once` does not count as a new start. There is also no finding for a renewed field of type
  `sync.Once`, for which it does count. Thus a race between two runs of the function stays silent.
- `ownsPointee` in `internal/locks` examines the complete package for each question. nats-server and syncthing ask it no question.

## Code that an earlier step excludes

`goroutine-race` proved a race in code that no run gets to, because of what the code did or gave before:

- Two goroutines write only for `ctx.Err() == nil`, and both start after the call of `cancel`. The same is true for the default case of a `select`
  statement with a canceled context or a closed channel.
- `a() == nil || b() == nil` with two callbacks that always fail, and `for !check() {}` with a callback that always gives false.
- A loop in a called function, if the list of this call is nil or has no element.

gotcha now removes each edge with such a condition. If no path to the access or to the start of its goroutine is left, there is no finding. The signal
must come on each path to the start, and in the function that starts the goroutine, or in one that calls it. A loop over a list that gotcha does not
know still has an iteration.

If a function gives the callback to several calls, gotcha ignores a call only if it surely gives a different function. The first version compared the
given function with the one that makes the access. For a method value such as `s.inc`, the given function is a wrapper, so real races disappeared.
No finding of a real project showed this. A check with 3078 small programs, each with a real race, showed it: 171 findings were missing.
Now none of them is missing. `TestGivenFunctionRuns` has the forms.

On nats-server, moby, consul and syncthing, no finding changed.

Known gaps, which still give a wrong proof:

- The channel is in a field, or a helper closes it.
- `for !s.ready() {}` in the same function, if the method always gives false. This loop never ends, so the code after it is also not useful.

## The order around a callback of a different package

Three forms of correct code had a proven `goroutine-race`, because the fact about a function of a different package did not have the order around a
callback:

- A signal after the callback, as in `defer wg.Done(); fn()`.
- A wait before the callback, if a `go` statement calls the function: `go lib.AfterWait(ch, fn)`.
- A wait for a context or a lock, in a goroutine that the function starts.

The fact now has the same two masks for a callback that it has for an access: what the goroutine can avoid before the callback, and what it can signal
after it. The masks do not tell the object. So the fact also names the parameters for which the function waits. With them, a race stays proven if the
wait ends before the access of the starter: the starter closes the channel, makes the counter of the group zero, or cancels the context first.
The search now also finds the early `close` for a function that starts a goroutine and waits in it for a channel. It had no finding before.

The fact has the same parameters for a goroutine that the function starts itself: `go lib.Load(ch, &x)`, if `Load` waits for `ch` and then starts a
goroutine that reads `x`. This form had a proven race too, although the starter closes `ch` after its write.

Known gaps, all without a finding. The first four have no finding in one package either:

- The function waits in a helper, or for an object in a field, and the wait ends early.
- The function signals one channel before the callback and a different one after it, and the starter waits only for the first one.
- The function signals only in some runs, and a different goroutine also gives the signal.
- A timeout ends the context before the access of the starter.
- The function uses the channel or the group for something else too, such as a send after the read, and the wait ends early.
- The caller gives the same channel or group for two parameters, and the wait ends early.
- The function takes a lock before the callback or the goroutine, and the starter releases a different lock after its access.
- The goroutine first gives a different callback to a function of a different package, and the starter then waits for something else. The caller takes it
  that the first function can wait for anything.

## Goroutines that end before they wait, and workers that only a close ends

Three parts of `goroutine-leak` and one of `typed-nil-error` did not compare the conditions of two functions.

- A stopped ticker or timer: the rule did not ask if the goroutine waits in the run that stops the timer. `if d <= 0 { return }; <-t.C` in the goroutine
  and `if d <= 0 { t.Stop() }` in its starter gave a false proof. Now the rule uses the knowledge that the other waits already use: the conditions before the
  wait, the channels that the goroutine signals only if it does not wait, and an early end with `runtime.Goexit` or a recovered panic.
- A goroutine gets a value as a parameter: the rule compared the argument itself, with the result of the complete comparison. For `b == false` this was
  the opposite condition, so it hid a real leak and also gave a false proof. Now the rule puts the argument into the comparison. This also applies to
  the waits for a channel, and it makes the result exact for pointers and numbers.
- Two goroutines that send to one channel: the rule asked only for the last one if it can end before its send. Now it asks for each send that it counts.
- A worker with a `select` in a loop: `case j, ok := <-jobs: if !ok { return }` ends only after a close. The rule assumed that a sent value can also end
  it, so it was silent if the function sends a value and then returns without a close. Now it makes the same difference as for a single receive. If the
  worker recovers a panic, the finding has an assumption, because the work for the value can end the goroutine.
- `typed-nil-error`: a helper returns nil only for one constant, such as `http.StatusOK`. The rule now sees that the caller excludes this constant
  before the call.

No finding changed in consul, moby, nats-server and the etcd server, or in the packages with such code of kubernetes, vault, caddy, prometheus,
syncthing, pebble and VictoriaMetrics. So the worker form is rare in reviewed code, and no real project has confirmed it.

Not changed: `defer-in-loop` still has a finding for a retry loop whose counter a deferred literal reads. This counter is a variable in memory. A safe
examination of its start, its step and its limit needs about 60 lines for a rare form.

## A deferred release of an earlier round

`resource-leak` and `http-body-leak` gave no finding if a deferred release could run before the call that gets the resource. In a loop, this was always true,
because the next round comes after the `defer` statement. So a return between the call and its `defer` had no finding.

Now a deferred release of an earlier round does not count if the call comes before it on each path, and if all its values are constants or come from
this call. It still counts if it is in an inner loop, because an earlier round of this loop possibly has the same value. It also counts if it has another value: a variable that lives longer than the round, the database of a statement, or a function that ends the context. Thus
a deferred function literal that also uses a different variable, such as a name for a message, still hides the leak.

## The order of deferred calls in a race

Deferred calls run in the reverse order of their `defer` statements. `goroutine-race` did not know this order. It assumed that each deferred call can come
before and after the others. So it gave no finding if a goroutine has `defer func() { x = 1 }()` first and `defer wg.Done()` second, although `Done` runs
before the write.

Now only the deferred calls that can run after an access can signal after it, and only the ones that can run before it can wait before it. In a loop, both
orders are possible, so the rule still gives no finding there. It also gives none in two other cases with a race: an access after a deferred `Unlock`,
because the lock set does not know that the lock is free again, and an access in a goroutine with a `defer` statement in a condition.

## A goroutine that signals through its starter

A function can start a goroutine that calls the same function again and gives it the channel: `go func() { s.x = 1; s.Run(ch) }()`, where `Run` closes the
channel that it gets. `goroutine-race` ignored all signals of the starter, so it said that the wait for `ch` cannot hear this goroutine, and it gave a
finding in correct code. The same occurred with a wait group, with the end of a context, and with a wait in a second goroutine.

Now a signal of the starter counts if another run of it can get the object as a parameter or as a captured variable. It does not count if each run signals
only on its own object. Without this difference, a recursive function that calls `wg.Add(1)` could lose its findings.

Accepted limit: a real race has no finding if the goroutine calls the same function again without its channel, wait group, or cancel function, and the
function itself gives this object to another call of itself. Before, this was a likely finding.

## A helper that stops before it closes the channel

`double-close` and `send-after-close` had wrong proofs for a helper such as `func closeIfOK(ch chan int, ok bool)`, which panics if `ok` is false, and
then closes the channel. After `closeIfOK(ch, false)`, the channel is not closed, and a second close after the call does not run. The rules knew only
that each return of the helper comes after the close.

The rules now ask `outcome.Results.Through` for this call, as `self-deadlock` does. If the code after the call is part of the defect, the helper must
also return: in `close(ch); if !ok { panic("not ok") }`, the channel is closed, but only a deferred close or a deferred send runs after the panic.
If a condition is not clear, the finding is `likely`.

- An old limit stays: a deferred send before a helper that can panic has no finding, also if this call closes the channel.
- Known false proof: two helpers with opposite conditions, as in `closeIf(ch, ok); closeIfNot(ch, ok)`. The rules ask for each call alone.

## A goroutine that releases the lock of its starter

A helper that releases the lock of its caller, such as `worker(held bool)`, is no handoff of the lock. But `mu.Lock(); go worker(true); mu.Lock()` is
correct: the goroutine releases the lock of its starter. `self-deadlock` had a wrong proof there.

Such a helper is now a handoff again if it can run in a goroutine that did not take the lock itself. The search goes from the helper to its callers,
and stops at a call for which the caller took the lock. So `go work()` with `mu.Lock(); worker(true)` in `work` hides no deadlock. A function that
the package gives to other code, as in `time.AfterFunc(d, func() { worker(true) })`, possibly runs in a different goroutine.

- One use of a function value in other code is sufficient, also if a local function calls the same value. The search follows the value through the
  parameters and the local variables of the package. A value in a field, a list, or a package variable counts as given to other code.
- A function that releases the lock for a short time, as in `mu.Unlock(); <-done; mu.Lock()`, has no effect in its summary. So its starter also had a
  wrong proof. Such a release now counts under the same condition, if the function cannot have taken the lock itself before it.
- A function literal in `sync.Once.Do` runs in the goroutine of its function, so it alone is no handoff.
- A helper that always takes the lock first is no handoff, although a call of unknown code can make its summary doubtful. Without this rule, moby lost
  its real deadlock in `SafePath.Close`, because a test gives a function literal that calls `Close` to `t.Run`.
- Accepted limit: a library that calls such a function in the same goroutine, as `slices.SortFunc` does, also makes the helper a handoff. Then the
  deadlock rules ignore this lock in the package, as before.
- Accepted limit: a goroutine in a different package has no effect, for example `go pkg.Worker(&mu, true)`.

## A lock that is free because the mutex is a different one

Two pairs of a test that changes the form of programs had wrong `likely` findings of `self-deadlock`, and similar programs had wrong proofs. In the
first one, `sync.Locker(s).Unlock()` releases the mutex that `s` embeds. The lock state named this lock `s`, and not `s.Mutex`. In the second one,
`*s.mu = sync.Mutex{}` or `*s = Store{}` stores a new mutex between the two locks.

`self-deadlock` now looks for a run that gets from the first lock to the second one without such a step. It compares the names of the objects, so the
same step for a different object changes nothing. If only one branch has the step, the finding stays. It also stays if the code stores the same
mutex again, as in `*s = Store{mu: s.mu}`. The search starts only when there is a finding, and the lock state of the other rules is the same.

- Rejected: a correction of the name in the lock state. A release in only one branch then hides the deadlock in the other branch.
- A review found real deadlocks that the first version hid. The search now follows the state of the lock to the return of a helper: deferred calls run
  there, two parameters can be the same lock, and the old mutex can come back. If the answer is not sure, the finding stays and is only `likely`.
- Only a sure release hides the finding. After a release, a call that possibly takes the lock again is a possible start of the deadlock: a helper
  with a condition, or `TryLock`. If a branch examines the result of `TryLock`, the lock is taken only on its side.
- A type with its own `Unlock` hides the method of the mutex that it embeds. The search looks at the method that the code really calls.
- The search keeps its result for each function and lock. An artificial program with 12 calls in each of 8 levels of helpers and 100 lock steps in one
  function needs about 36 % more processor time (3.4 s to 4.7 s).
- Accepted limits: a new mutex through a parameter of a function literal, a struct, a list, or a goroutine, or one that two branches store in a copy
  of the owner. The finding is still `likely` there.
- Accepted limit: a helper that waits for its own lock through an interface has no finding in the helper itself. The finding is at a later lock of the
  caller, if there is one. A helper that the search is too deep to examine can also hide such a wait.
- Accepted limit: after the release, one branch calls `Unlock`, the other one calls `Lock`, and then the code calls `Lock` again. Before, the finding was
  at the `Lock` of the branch, which does not wait. The lock state joins the two branches, so the last `Lock`, which can wait forever, has no finding.
- An old limit stays: if the package gives a new pointer to the field of a lock somewhere, `self-deadlock` does not examine this lock.

## Goroutines of other packages in one mode of a program

A program often has modes: one branch of `main` starts a worker, and the other one starts the HTTP server. The two never run together. `request-race`
knows this, but it still gave a wrong proof if the function of the worker is in a different package. The join of the packages makes the entry of such
a goroutine from the `go` statement, and this copy did not have the conditions around the statement.

- One function now makes each entry from the call that starts it. So no entry can lose the conditions, the tests, or the doubt of the call.
- If two branches start the same goroutine, each of them has an entry. So the race stays proven if the branch of the server also starts the worker.
  In a loop, the branches differ only in their tests. So two entries with different tests are also different, in one package and in more than one.
- In a loop, one round can start the worker, and a later round the server. This finding is `likely` if both depend on the same variable, as before in
  one package.
- The function of a command is often a function value, and the code does not show how often it runs. Before, this counted as code that runs again, and
  gave a proof. Now two modes in such a function give a `likely` finding. Its assumption is that the program runs the function more than one time.
  The finding stays proven if the code shows a second run: two calls, a loop, or a request handler.
- If each of two function values starts one of the two runs, the program possibly selects one of them, as it selects a command. The finding is then
  `likely` too. This does not apply to two methods of interfaces, because a program usually starts all its services.

## Five wrong answers about the success of a call

A review of `internal/outcome` found programs with the wrong level. Real leaks were only `likely`, or a level was `proven` without a run that shows it.

**Texts with a constant part.** `acceptsText` had four sample texts. If all of them failed, this counted as a proof that no text can succeed. An
argument that is not constant, such as the layout of `time.Parse`, had the same effect. Thus `time.Parse("2006-01-02", year+"-01-01")` and
`net.ParseCIDR("10.0."+subnet+"/24")` seemed to fail always. The function now gives one of three answers:

- Possible: a text with samples in the place of the unknown parts has no error. Each function has its own samples. Those of `time.Parse` come from the
  layout. Each unknown part can have a different sample. An argument that the program does not show can have each value.
- Impossible: no text with these constant parts can succeed. gotcha knows this for integers with a known base, for hexadecimal data, and for
  `strconv.ParseBool`, because their samples are complete. It also knows the letters of some functions, and a wrong start of JSON.
- Unclear: the samples fail, but this proves nothing. The finding is then `likely`.

Three smaller mistakes in the same code: `strconv.ParseFloat(text, 32)` was examined with 64 bits, which gave a false proof for `"1e39"+text`. The
result of `fmt.Sprintf` with an unknown format counted as an empty text. An integer in a format could have the text `a`.

A text that is completely known but empty, as in `os.Open(fmt.Sprintf(""))`, had no parts and counted as Possible. It now has one empty part. A
`fmt.Sprintf` with only a format gives the text of the format.

- Accepted limit: with four unknown parts that need different samples, the search can end at its limit. The answer is then Unclear.
- Accepted limit: base64, certificates, and XML have no samples, so a constant part always gives Unclear.

**The zero value of a field.** After `var h holder; if flag { h.fn = open }`, the field is nil if `flag` is false. The list of the possible values had only
`open`, so a call of `h.fn` with `!flag` had a proof, although it always panics. The list now has the zero value if a run gets from the start of the
object to the call without a store. A constructor can also give such an object.

- The zero value does not count after `if h.fn != nil`, and if the conditions around the call are also those of a store.
- These conditions must read the same state of the same object, and nothing may change it between them. After `if flag { h.fn = open }; *p = true`, a
  call in `if flag` can find nil, if `p` is the address of `flag`. The conditions of the call also exclude stores: after `if a || b { h.fn = open }`,
  a call in `if !a && !b` always finds nil.
- Two conditions are equal if they do the same calculation, as in two times `n == 1`, `n > 0`, or `case 1`. One pass over the function finds the last
  change of the state before each block. A search for each pair of conditions took more than a minute for a function with 200 equal conditions.
- Accepted limit: each call counts as a change of a package variable, or of a field of an object that other code has. A real leak is then only `likely`.
- Accepted limit: if the conditions are related in a different way, such as `n == 1` and `n > 0`, a real leak is only `likely`.
- In a loop, the search for the last store asked for the same call again in each iteration, and had no end in a minute. Such an inner question now
  has no answer, so the finding can stay `likely`.

**A store before a call.** The caller sets `c := &config{on: false}` and then calls `open(c)`. This told the function `open` that the field is false, also if
`if flag { c.on = true }` or a call of a method that sets the field comes between them. Such a change now makes the answer Unclear, and a finding that
needs the field is `likely`.

- Rejected: a proof from the values that the field can have at the call. Each store and each field was examined alone, but the stores and the conditions
  of one run depend on each other. This gave false proofs in five forms, with `c.on` false before the code and a leak in `open` if it is true:
  - Two stores have the same condition: `if flag { c.on = true }; if flag { c.on = false }; open(c)`.
  - The condition of the store is in a method: `c.enable(flag); if !flag { open(c) }`.
  - The condition of the call is in a function between them: `if flag { c.enable() }; middle(c, flag)`, and `middle` calls `open` if `!flag`.
  - The leak needs two fields: `if flag { c.a = true; c.b = true }; open(c)`, and the condition is `c.a && !c.b`.
  - Both branches of a method store the same value: `c.on` is true, and `c.set(flag)` always makes it false.
- A correct version needs one search for a complete run. No project of the scans showed a gain from such a proof.
- Accepted limit: a real leak of this form is only `likely`.

**Functions with many callers.** gotcha knew at most 64 chains of calls to a function. If these did not permit a way, the finding was `likely`, also if the
next caller permits it. It now looks at up to 1024 chains, but only if none of the first 64 permits the way. So there is almost no cost.

- The list never hides a finding. It only adds a doubt, so a list that is not complete gives no false proof.
- Accepted limit: if none of the first 1024 chains permits the way, the finding is `likely`.

**A value that the code replaces soon.** After `p.on = true; fmt.Println(p); p.on = false`, no code of the package seems to see `true`. But `Println` calls the
method `String` of `p`, which can read the field. A library function that gets an object in an interface now counts as code that sees the value, if the
interface has methods, or if the object has a method that libraries call for each value, such as `String` or `MarshalJSON`.

- Not changed: a load between the two stores in the same function. No example showed a wrong level because of it.
- Accepted limit: a store to the complete object through an alias in an array, and `fmt.Println([]*T{p})`, do not count. Both are rare, and only the
  level is then too low.

## Uses of a field near its lock

A scan of `internal/locks` found wrong and missing findings for a function that uses a field with the lock and also without it.

- `unlocked-field-access` reported a read before the lock, although only a goroutine that starts after the read writes the field. The rule now ignores
  such a write. It uses the same test as the proof of a finding (`startsLater`). The finding stays if a different function also writes the field, if
  the package can run the function two times, or if the function is an HTTP handler. It also stays if the package gives the function to other code as a
  value, as in `router.GET("/", w.Handle)`. So the rule needs no names of frameworks.
- Accepted limit: code outside of the package can call an exported function such as `Start` many times. The rule assumes one run, as it does elsewhere.
- After a release, the same rule accepts a read that runs only if the field has a value, and no code removes this value. It also accepted the other
  side, as in `if b.n == 0 { b.mu.Unlock(); return b.n }`, and missed a real race. Now only the side with a value counts. One function (`zeroTest`)
  knows all the forms of such a test, which were in three places before. A finding of this form can now be proven.
- On the side without a value, the field keeps its value only if each write needs a value, as in `if b.n != 0 { b.n = 0 }`. This gives no proof.
- `protected-data` reported a write before the lock, although each caller of the function holds the lock of the object that contains the data. Two calls
  then cannot run at the same time. The check now uses the search for a second lock (`ordered`), and not only the locks that the function takes.
  One caller with some lock is not sufficient: each read and each write of the data must hold this lock. So the finding stays if a method reads the
  data with only its own lock, if one caller has no lock, if the callers hold a read lock, or if two containers can have the same object.
- `ordered` now also compares a write with each read, for all the checks of this rule. Before, it compared it only with the other writes.
- Accepted limit: a container that gets the object from a parameter of its constructor keeps the finding, because two containers can have it.
- `protected-data` reported a goroutine that reads a field which its starter replaces, although the starter waits for the end of the old goroutine
  first, as in `if s.old != nil { s.old.Close(); <-s.done }`. The rule now accepts this if the goroutine closes the channel or calls `Done` after the
  read, the starter keeps one lock from the wait to the replacement, and each way without a wait has no old value. No other code may change the field:
  a method that stores nil can otherwise hide an old goroutine.
- Accepted limit: a goroutine that gets its channel as a parameter, as in `go func(done chan struct{}) { defer close(done) ... }(s.done)`, keeps the
  finding.
- Rejected: a finding for an unlocked write after the release of the lock, as in `b.mu.Unlock(); b.x = 2`. The check that each write holds the lock also
  counts this write itself, so there is no finding. A trial did not count it. It gave 3 new findings in 16 projects, all of `unlocked-access-outlier`, and
  none of `unlocked-field-access`. Only 1 of 3 is a real bug: `CAManager.Stop` in consul does not wait for the goroutine that also writes
  `primaryRoots`. The other two are correct: a flag stops all the other writers (`GatedWriter.Flush` in consul), and the callers permit only one
  writer (`LogWriter.err` in pebble). The limit was half.

## Values that one run of a way can have

A search for a run compares the conditions of one way. A scan of this code found five problems. Each one had a wrong proof, a proof that was not in
each analysis, or a real bug with a finding that was too low or missing.

- Two loads of one field were the same expression, also for two different objects. After `len(a.Items) > 0`, the list of `b := &Box{}` thus had an
  element, and a loop over it had a wrong proof. gotcha now also compares the objects. The names of the places in the index stay without an object.
- This comparison of the objects first lost real bugs. In `if c.on { open(c) }`, the `c` of the caller and the `c` of `open` are different values in
  the code, and a leak behind a second test of `c.on` in `open` was only `likely`. gotcha now uses the argument of the call for a parameter, also as
  the object of a field, and through more than one call. `if a.on { open(b) }` still tells nothing about `b`. Two calls of `newConfig()` make two
  objects.
- What a caller knows is not true if the field can change before the second test. This was not examined, and gave wrong proofs. A change is now also a
  store to the complete struct, a store through a pointer to the field, a decoder such as `json.Unmarshal`, and a new object in the pointer that leads
  to the field. This also removes wrong proofs in one function.
- A review found more such changes: a function of `sync/atomic`, `reflect`, and a pointer to the field that comes from a result, a map, or a channel.
  Each use of the address of a field now counts, except a load, a store to it, and the selection of a part. A deferred call runs at the end, so each
  change after the `defer` statement is before it.
- Accepted limit: gotcha does not follow the argument through a generic function, as in `func helper[T *box](b T) { open(b) }`. Such a finding is `likely`.
- Accepted limit: code that makes a different object of the type also counts as a change, because gotcha knows a field only by its name there. And for
  `if a.on { open(b) }`, a leak that needs `b.on` is `likely`, also if it is real.
- Two pointers can have the same object. So a search that needs two different values still asks if the expressions are possibly the same.
- The same field of two pointer parameters can have two different values, as in `a.On && !b.On`. This is now proven if code of other modules can call
  the function and can set the field. The function must not compare the two pointers, or change the field before. It must also not give both of them,
  or addresses in both, to other functions: after `remember(a)`, a call of `isLast(b)` can tell that both are one object.
- Accepted limits: such fields without an exported name, and a function that first asks `a != b`, still have a `likely` finding.
- The search for package variables that always have an error read its own results in the random order of a map. With `var errOld = errNew`, a finding was
  proven in one analysis and `likely` in the next one. The search now repeats until it finds no other variable.
- The search used the text of a type as its name. With `type Alias = Mode`, `x == Mode(1)` and `x != Alias(1)` were possible together, and
  `x == Mode(1)` and `x == Alias(1)` were not. Identical types now have one name, also as a part of a different type, as in `[]Alias`.
- The same text was the key of a function value. A function with the parameter `m Alias`, or only with a different name for the parameter, was thus not the
  callee of a call through `func(m Mode)`. gotcha then assumed that unknown code calls it with each argument, and gave a wrong proof.
- Accepted limit: gotcha does not compare two type assertions of one value, or two comparisons with a nil pointer in an interface. Such a finding is
  `likely`, also without an alias.
- For `n+1 > limit`, the search asked for `n > limit-1` and did not know that a sum can be too large for its type. So `n+1 > math.MaxInt64` had a wrong
  proof. The search now examines the numbers that start again at the other end of the type separately. Thus `n+1 == 0` for a `uint8` is proven.
- The sum of a length and a small constant is never too large, because no memory has place for such a list. So `len(list)+1 < 0` is never true. gotcha
  uses 1<<48 as the end of the lengths on a platform with 64 bits. Accepted limit: a longer list of elements without a size, such as `struct{}`.
- Accepted limit: `n+1 < n` compares two values from the same data. This finding stays `likely`.
- The largest `int64` also stood for each larger number. So `n > math.MaxInt64` and `n <= math.MaxInt64` were possible together for a `uint64` in a
  field. The search for values now calculates with the exact numbers of the type. The sets of numbers that a walk uses stay as they are, because they
  exclude no number that is possible.
- Accepted limit: a walk does not keep a comparison of a parameter with a number above the largest `int64`. Two such conditions have a `likely` finding.

## Request races that an unrelated fact hid

Six small programs showed races that gotcha did not report, or reported with a wrong level or line. In each of them, gotcha used a fact about a
different object, path, or package.

- A lock around `r.Run()`, where the interface `r` holds a handler and `Run` starts a server, counted as a lock around the handler. Now only a method
  that gets a request calls the handler. The name of the method is not important, and the
  object can be the handler or hold it, as in middleware.
- For a package path such as `gopkg.in/yaml.v3`, gotcha cut the path at the first dot of the last part. So it did not see that a file for a different
  build uses the package, and hid its proven findings. The name of a function or a type has no dot, so the last dot is the correct one.
- A function that closes a channel of its object can run only one time for this object. But a function without a return had no end that the close must
  come before, so a close in a branch before `os.Exit` was sufficient. For such a function, a close now counts only if no run can get without it to
  an exit or to a loop that possibly never ends. A loop that counts or reads a map ends. Accepted limit: a close in each of two branches does not count.
- `lazy-init-race`: a store in one branch counted as a store before each use, if the only use was a call such as `s.start()`. Now each way to a call
  after the construction needs a store. Two branches that both have a store are sufficient. Accepted limit: a call on a way that never has a store
  does not count, because it is often `s.Close()` after an error. Accepted limit: a call also does not count if a store can follow it, for example
  in a branch after `s.start()`, or in the next round of a loop. Rejected: to count the call if the later store does not always run. A constructor
  that can fail before its last store, as in `if err := s.read(); err != nil { return nil }; s.cache = make(...)`, then gets a wrong finding.
- `http.ServeTLS(l, nil, cert, key)` has its handler in the second argument. gotcha looked at the last one, and gave a proven race the assumption
  that a server uses `http.DefaultServeMux`.
- `lock-order-inversion`: a function that locks `s.A.Mu` and then `s.B.Mu` recorded only the first place, because both have the same type and field.
  The path of the object is now a part of the key. If no order is proven, the finding shows two orders that can have the same objects.
  There is still at most one finding for two locks.
- A handler with a type parameter, such as `*server[T]`, stopped gotcha with a nil pointer, because SSA has no method value for it. gotcha now
  examines the declared method.

## Faster warm runs

- `driver.(*run).settle` called `Suite.Finish` and then `Suite.Undecided`, which discarded the `reach.Program`, joined all summaries a second time,
  and ran the complete `finish` pass again only to observe calls to `Program.doubts`. Recording each different function and doubt of an access once during
  `Finish` and reusing the same `Program` cut warm-run user instructions by 11.1 % on `syncthing`, 8.9 % on `moby ./daemon/...`, and 7.5 % on
  `consul`, with peak RSS down 12 to 23 %.
- `diskCache.get` decoded 12 to 57 MB of JSON root cache entries (`pkgResult`) on every warm run. Replacing `call.Args []*claim.Object` with a value
  slice `[]callArg` and encoding `pkgResult` with `encoding/gob` (clearing `json:"-"` fields before storing) cut warm-run user instructions by a
  further 11.0 % on `nats-server`, 8.1 % on `consul`, 6.6 % on `moby ./daemon/...`, and 5.2 % on `syncthing`, and reduced root cache entry sizes by
  9 to 12 %.

## Faster search for request races

- The search for a request race examined each pair of runs that come to a write, up to 64 x 64 for each write, and made a complete finding for each
  pair. Now it first compares only the assumptions of the pairs, and makes one finding for the best pair.
- `Program.pairs` leaves out a pair if an earlier one is equal in all that decides the assumptions. This occurs if handlers of different types lead to
  one object. The names of the doubts are not a part of this comparison, but each doubt is in at least one pair: gotcha asks questions about it.
- A program with 200 handlers and 1600 methods needed 13.7 s of CPU time for the two passes of a round, then 0.6 s with one pass. The findings and the
  questions of each round are identical for it, and for `consul`, `moby` and `syncthing`.
- Two arrivals at a place cannot be equal in all properties of `object`, because the bindings of a function are different. Thus the code that selected
  one of two such arrivals had no effect.
- Some searches read all the callers of a function for each caller, or all the entries of the program for each function: `findServing`, `waysTo` and
  `ask`. Their time was quadratic for a helper method that thousands of handlers call. Now they use counters and an index. For such a program with
  2000 handlers, one pass needed 1.5 s and needs 0.14 s. With 8000 handlers it needs 0.9 s. The searches for support and for the change of a goroutine
  in `meet` stayed below 1 s in programs with thousands of runs, so they did not change.

## Time for one large function or package

- Generated programs of 48 kinds, with the sizes 100, 200 and 400, showed which parts need more than linear time. Most of the slow parts asked
  the same question again for each pair of statements, for example for the paths between two blocks. Now they keep the answer. The findings are
  identical.
- Two parts stay slow, but only in unusual code. 400 locks, one in the other, need 4 GB of memory. 400 goroutines that leak in a function with 400
  return statements need 35 s.
- Rejected shortcut for `WayToReturn` (#734): a second walk with `sources` checked whether all reached returns were forced, skipping per-return walks.
  Random testing (900 functions, 5,100 queries) found 14 wrong results from two causes: setting `sources` unconditionally caused `startsLoop` to change
  `Loop` nodes to `All` (marking extra returns as forced), and skipping `w.starts()` turned an open finding into a false proof after the blind walk.
  Because real projects rarely hit this path, any future shortcut must reuse the graph built by `Walk` for the same query rather than run a second walk.

## Content-hash cache cutoff after an edit

- Editing one file in a widely imported package previously invalidated the source-based cache key of every transitive importer (for example, 40 s for
  one file in `kubernetes` `pkg/apis/core/types.go`).
- Now each package also has a position-free content key built from its own inputs plus its dependencies' transitive position-free exported types
  (`hashPkgTypesNoPos`) and transitive `.facts` hashes. A run uses the root result of a content key only when a reflection walk (`hasDepPosition`)
  confirms no string in the result cites a foreign `.go`/`.s` file or foreign `<file>.go:<line>`. Content-key hits never load `.types`: leaf roots
  skip all work, while intermediate packages rebuild fresh `.types` with exact positions via the existing types-only path without running analyzers.
- Measurement across 2,098 real roots (`moby ./daemon/...` 260/260, `consul ./...` 356/356, `kubernetes ./...` 1,482/1,482) showed 100 % have no
  dependency position in `pkgResult`. First-edit line moves save 69.4 % of instructions on `pebble` (`internal/base/internal.go`, 6.55 s to 1.77 s),
  54.2 % on `syncthing` (`lib/protocol/protocol.go`, 2.34 s to 1.24 s), and 32.3 % on `kubernetes ./...` (`pkg/apis/core/types.go`, 40.05 s to 27.62 s),
  with cold-run overhead of -0.2 % on `bbolt`, +1.0 % on `syncthing`, and +1.5 % on `kubernetes ./...`.
- Skipping `gcexportdata.Write` in `storeTypes` on content-key hits (recording only `hashPkgTypesNoPos` and the already-loaded `.facts` bytes in
  memory, since importers in the same run use `n.tpkg` directly and later runs either hit `rootCacheKey` or rebuild types via `typesOnly`) removes
  another 29.0 % to 44.9 % of instructions on `kubernetes ./...` after an edit to `pkg/apis/core/types.go` (`edit1`: 286.7 B to 203.5 B, 34.5 s to
  23.2 s; `edit2`: 313.9 B to 173.0 B, 29.0 s to 15.4 s; subsequent edit to `pkg/scheduler/scheduler.go`: 259.7 B to 251.6 B, 25.8 s to 19.4 s),
  5.6 % on `pebble`, and 4.7 % to 5.6 % on `syncthing`. The second analysis (`decide`) also needs the `.types` of the direct dependencies. Without more
  work it would analyze all dependencies again (consul: 1.83 s to 2.53 s). Thus `loadOrCheckTypes` loads the nearest `.types` below, and type-checks
  only the missing packages. Cost: a scan after a later edit in a different package can need up to 9 % more instructions (consul, `agent/agent.go`).
- Rejected earlier form with positions in the key (`typesPosHash` for direct dependencies): it gave no gain for edits that move lines on `pebble`
  (+0.2 %), and could miss a line move in an indirect dependency `Y` whose type appeared in a direct dependency `X`. Calling `gcexportdata.Write` a
  second time without a `FileSet` was also rejected because it added 22.6 % cold overhead on `kubernetes ./...` (re-exporting transitive API types in
  every importer) and differed between `compactPackage` and `gcexportdata.Read` on `k8s.io/apimachinery/pkg/apis/meta/internalversion`.
- Rejected: keeping slimmed `reach.Summary.doubts` (`engine.Program`, `outcome.Results`, `noted`, `data.instrs`) in memory between `analyze` and
  `settle` so `decide` would not re-analyze large packages. Even when bounded to at most 6 roots >= 256 KB, keeping the 3 qualifying roots on
  `moby ./daemon/...` raised peak RSS by +40.3 % (1204 MB to 1689 MB) for -2.28 % instructions, and on `consul ./agent/...` raised peak RSS by
  +7.1 % (2863 MB to 3066 MB) for -3.44 % instructions, because `outcome.Results.pass` retains `facts.imported` and `ssa.Program` stubs across phases.
- Rejected (`faster-arrival-keys`): replacing `fmt.Sprintf("%q", ...)` in `findArrivals` and `waysTo` with direct length-prefixed encoders cut
  warm `tailscale ./...` instructions by -4.5 %, but median warm wall time improved only from 2.66 s to 2.59 s (-2.6 %) for +53 lines.
- Rejected (`faster-findshared`): caching `p.shared[s.fn][s.binding]` and `p.turns[fnName]` in `findShared` and scanning `known` when `len(known)`
  was smaller than the loop combinations in `knows` gave -3.5 % instructions but only -0.9 % warm wall time (2.71 s to 2.68 s) on `tailscale ./...`
  for +41 lines.

- The cache had a limit of 512 MB, and a run removed the files above this limit before it settled the findings. A part of kubernetes
  (`./pkg/...`) already needs 511 MB. In a larger project, a run thus removed the types and the facts that it just stored, and then analyzed the
  dependencies again to settle the findings. With a limit that is too small for it (64 MB, and 224 MB of files), the first run of consul needed 98 s
  and not 55 s, with the same findings. The limit is now 10 GB, and the run removes files only after it settled the findings.

## Runs on a machine where opening a file is slow

- On some machines, software examines each file that a program opens. There, 12 workers need 6 to 10 s to read about 70,000 source files, but less than 0.1 s to ask for
  the size and the times of all of them. A run with a full cache opened each source file to hash it.
- The cache now has one file for each source root with the hash of each source file, and with its size, modification time, change time, inode and device.
  If all are equal, the run does not open the file. As in git, a hash counts only if the file was already 2 s old at the start of the run that read it.
  The change time finds a tool that writes new content and then sets the old modification time.
- Windows gives the change time only for an open file. Without it, such a tool can hide a change. So there the hashes live only as long as the process.
- On `kubernetes ./...`, a run with a full cache opened 13,841 source files after the list of the packages, and now opens none. On `syncthing`, such a run
  needs 20 % fewer instructions (6.0 B to 4.7 B), and a cold run the same number (128.3 B and 127.8 B).
- The cache opens 40 files at the same time, also with fewer processors. On Linux with the files in memory, 6, 16, 40 and 80 workers need the same time
  (0.16 to 0.18 s for 9,442 files). On the slow machine, 40 workers need 2.3 s and not 6 to 10 s.
- Rejected: a list of numbers for each field, and not a map of structures, in the file of the hashes. It reads 70,000 hashes in 65 ms and not in 114 ms, for
  20 more lines.
- `go list` opens each source file to read its imports. The cache now keeps the list of the packages, and the stamp of each file and directory that
  the go command read for it (`pkglist.go`). If a stamp changed, the run reads the file, and compares only the part that the go command uses. For packages
  with C code or with errors, and for tests with `go:embed`, a run asks the go command each time, but only about them and with `go list -find`.
- Runs with a full cache, all rules, 6 processors, median of 5, and the source files that gotcha and the go command open:

  | Project | Time before | Time now | Files before | Files now |
  | --- | --- | --- | --- | --- |
  | `tailscale` | 3.5 s | 2.1 s | 21,574 | 494 |
  | `kubernetes` | 4.4 s | 2.1 s | 47,027 | 339 |
  | `cockroach` | 4.5 s | 2.2 s | 46,079 | 360 |

  A cold run needs 0.1 % more instructions on `kubernetes` (805.8 B to 806.9 B).
- Learned about the go command: An empty directory `vendor` changes the list. With tests, the list also depends on the names of the test functions,
  because the main package of a test is a file that the go command makes. For some wrong files, the error text depends on whether the file is 2 s old.
  Without tests, a changed test file does not change the list, so such a change does not need a new one. If an import has an error, the go command does
  not run cgo for the package, but `-find` does.
- Package `gob` gives numbers to types in the order of their first use in a process, and these numbers are in the keys of the results. When only some
  runs read a list, the keys changed, and the second run analyzed all again. Now all types of the cache get their numbers at the same place.
- A list is for the cache only if each file was 2 s old at the start of `go list`. So the run directly after a new import makes the list, and the next run
  makes it again. A change of a function in a file with C code also needs a new list.
- Rejected: to predict the result of cgo, of `pkg-config` or of a missing module without the go command. The `-find` question needs 0.1 s for 300 packages with
  C code. Also rejected: lists for patterns that are import paths, for `-mod=mod`, `-modfile`, `-overlay` and `-toolexec`, and for other package drivers.

## Time and memory after the analysis of a very large program

The findings of a program are settled after the analysis of its packages. In a program with 10,000 packages, this step took minutes and many gigabytes.
A generated program has 10,040 packages and 3,000 findings. It ran with an empty cache and 4 processors:

| | Before | After |
| --- | --- | --- |
| Time to settle the findings | 88.3 s | 4.3 s |
| Bytes allocated in this step | 21.7 GB | 0.66 GB |
| Memory in use after the analysis | 551 MB | 411 MB |
| Largest memory of the process | 4,952 MB | 3,690 MB |
| Complete run | 144.5 s | 53.3 s |

- Most of the time (80 s) came from one question: does the program have a call of this method? The code read all calls again for each finding, and made a
  new string for each call. Now it reads the calls once for all findings.
- The tables of the program had their own copies of the calls, and a call has 376 bytes. Now they have pointers, and one index of the callers. On
  `kubernetes ./...`, this step allocates 234 MB and not 637 MB.
- Code that needs a set of names does not sort them (234 MB to 205 MB).
- A first run kept all code of 857 packages of `kubernetes ./...`, because a global table still had their first program (350 MB to 252 MB in use).
  A run without the race rules kept the code of each package, because nothing asked for it and thus nothing freed it. On `moby ./daemon/...` with only
  the leak rules, the largest memory goes from 1,388 MB to 784 MB.
- The summaries of `kubernetes ./...` have 96 MB of text, but only 15 MB of it is different. Each summary now keeps one copy of equal texts
  (251 MB to 180 MB in use with a full cache). A run with a full cache needs about 6 % more instructions, on all processors.
- The check for 32-bit platforms looks at the imports of each command once, and not once for each package with a finding.
- During an analysis with an empty cache, the program of the table keeps 640 MB at most, and `kubernetes ./...` 437 MB. The parts are the summaries (49 % and
  35 %), the facts for the importers (about 33 %), and the types (13 % and 19 %). The largest memory of the process is 5 to 7 times larger: the rest is the work on the
  current packages, and memory that the collector did not free yet. With `GOGC`, the work of the collector depends on the allocated bytes, and only a little on the
  memory in use.
- Writing the types of the packages to the cache makes 34 % of all allocated bytes of a run of `kubernetes ./...` with an empty cache, and 18 % of the generated
  program. The next section removes most of it.
- Rejected: the join of the summaries uses the lists of names of a summary without a copy. It saves 6 of 205 MB, and no clear time.
- Rejected: one table of texts for all summaries. It needs a lock, and it saves only 17 MB more.
- Rejected: a list of the fields with text, in place of a walk through the types of a summary. It needs twice the code, a new field is easy to forget, and
  it saved less.
- Rejected: one copy of equal tests of fields (180 MB to 170 MB).
- Rejected: the second round uses parts of the first program again. Each table depends on the names and calls of all packages. A complete round now needs about
  3.5 s for 10,000 packages, and at most 1.5 s of it is for the parts that could stay.

## The types of the packages in the cache

- The cache keeps the types of each package for the packages that import it. `gcexportdata` also writes all types of other packages that the package can
  reach. In `kubernetes ./...`, about 99 % of the written data was such copies, and the write needed 23 % of the CPU time of a run with an empty cache.
- Now each file has only the declarations of its own package, and the names of the other types. `decodeTypes` finds them in the packages that gotcha read before.
  The public interface of `gcexportdata` has no option for this. So `encodeTypes` gives it a copy of the package in which each type of another package has only
  its name, its type parameters, and its kind. The kind is necessary: with a structure in place of an interface, `go/types` puts each constraint into one more
  interface, and the package gets a different hash.
- A package now needs the files of all its dependencies, and not only of its direct ones. The second analysis (`decide`) thus reads more files, but small ones.
- The findings are identical. In kubernetes, consul, and pebble, the types of each package are the same after a round trip in the old and in the new format.

| Instructions | Before | After |
| --- | --- | --- |
| `kubernetes ./...`, empty cache | 811 B | 616 B |
| lines move in `pkg/apis/core/types.go` | 90 B | 67 B |
| then an edit in `pkg/scheduler/scheduler.go` | 139 B | 53 B |
| a new type in `pkg/apis/core/types.go` | 367 B | 263 B |
| `consul ./...`, empty cache | 578 B | 553 B |
| lines move in `agent/structs/structs.go` | 149 B | 142 B |
| `syncthing ./...`, empty cache | 128 B | 127 B |

The files with the types have 11 MB and not 855 MB on kubernetes, and the complete cache has 203 MB and not 1,009 MB.

## A test for the growth of the work

- `internal/growth` scans 12 kinds of generated programs with the sizes n and 4n. It counts the executed statements of gotcha with the counters of
  `go build -cover`. The counts change by about 2 % between two runs, and the normal binary has no counters.
- Some searches still need quadratic or cubic work. Thus each program has its usual growth and its usual work, and the test fails if a result is much
  larger.
- The old code of #727 and of each commit of #729 makes the test fail. The package `slices` needs counters too: without them, the test did not find
  the old comparison of two instructions, which calls `slices.Index`. The test does not see loops in other packages, for example `go/ssa`, and it does
  not see memory.

## False findings in test code

Version ccf8bfed ran with the default rules and `--include-tests` on 13 projects. It gave 484 findings in `_test.go` files, and the ledger had none of
them. A sample of 60, by rule and spread over the projects, was read in the source. Harmless means that the message is correct, but that the defect has
no effect in a test, such as a file that stays open until the test program ends.

| Rule | All | Read | Real | Harmless | False |
| --- | --- | --- | --- | --- | --- |
| `resource-leak` | 102 | 8 | 0 | 8 | 0 |
| `test-fatal-in-goroutine` | 65 | 5 | 5 | 0 | 0 |
| `use-after-error` | 64 | 8 | 8 | 0 | 0 |
| `http-body-leak` | 63 | 6 | 0 | 2 | 4 |
| `unchecked-iteration-error` | 39 | 5 | 0 | 5 | 0 |
| `header-after-reply` | 26 | 4 | 0 | 4 | 0 |
| `use-before-error-check` | 23 | 4 | 4 | 0 | 0 |
| `nil-error-use` | 20 | 4 | 2 | 0 | 2 |
| `reply-after-error` | 10 | 2 | 2 | 0 | 0 |
| `short-read` | 9 | 2 | 1 | 0 | 1 |
| Other rules | 63 | 12 | 7 | 5 | 0 |
| All | 484 | 60 | 29 | 24 | 7 |
| Estimate for all, by weight | | | 44 % | 44 % | 12 % |

All 170 `proven` findings were read too, and 9 of them are false:

- In 5, the server of the test sends only a status. The body is then `http.NoBody`, and no connection waits for a close. Usually, the server is a part
  of the same program, and gotcha does not examine what it sends. `http-body-leak` now gives no proof in a `_test.go` file if the code never reads the
  body.
- In 1, the code sets the scheme of the URL to `https` after it made the request for a server without TLS, so the call always fails. There is now no
  proof if the code possibly changes the scheme or the host of this URL. The field `Host` of the request does not matter: the server still answers.
- In 2, no code calls the function; see the next section.
- In 1, `db.Prepare` gets a constant text that is not correct SQL (go-sqlite3). This stays: gotcha does not know the syntax of SQL.

Three causes of false `likely` findings stay:

- The message prints the error that is nil, and also the error that is not nil, as in `t.Fatalf("%v %v", err, resp.Error())`: 7 findings, all in vault.
- A short read from a reader in memory: 3 findings, all in moby.
- A transport of the test makes the response, so there is no connection: at least 5 findings in 4 projects. A safe correction needs about 60 to 100
  lines and removes only 2 of them.

A status check with `require.Equal(t, 204, resp.StatusCode)` also does not tell gotcha that there is no body. A direct comparison does.

## Functions in tests that no code uses

- A finding in a function that no code calls is not proven, and gotcha hides it by default. But it did not do this for functions in `_test.go` files:
  the summaries do not have the code of tests. So 2 `endless-marshal` proofs of tailscale were false. A generator writes these functions only so that
  the compiler examines a type. All other rules had the same problem, for example `resource-leak`.
- gotcha now finds the functions of a package in `_test.go` files that no code of the package uses, and treats them in the same way. This is for
  functions without an exported name and without a receiver.
- Known gaps: two unused functions that call each other, and a package with a file that this build ignores.

## False findings in code that is not test code

Version b4e1b3a1 ran with the default rules and without tests on 39 projects that no earlier measurement used. It gave 35 `proven` and 96 `likely`
findings. All the `proven` ones and a random sample of 40 `likely` ones were read with the code that they call. Harmless means that the message is
correct, but that the defect has no practical effect.

| Level | Read | Real | Harmless | False |
| --- | --- | --- | --- | --- |
| `proven` | 35 | 31 | 4 | 0 |
| `likely` | 40 | 22 | 14 | 4 |

With 0 of 35, the true part of false proofs can still be up to about 8 %.

The 4 false `likely` findings have 4 different causes, so there is no correction:

- `index-past-check` in go-ora: the code examines a length of 10, but the function itself always adds 15 elements.
- `lost-once-error` in go-containerregistry: the error comes from a hash of a `bytes.Reader`, which cannot fail.
- `protected-data` in swarmkit: the function takes the read lock, and the goroutine that it starts releases it. The goroutine holds the lock for its read.
- `resource-leak` in client-go: the return needs a parse error for the port of `listener.Addr()`, which is always a number.

The projects:

- Servers: swarmkit, runc, nri.
- Command-line tools: mc, atlas, go-containerregistry, buildtools, ent.
- Cloud services: go-tfe, godo, madmin-go, spanner, gophercloud, bce-sdk-go, scaleway-sdk-go, hcloud-go.
- Databases: aerospike-client-go, gocbcore, gocb, go-ora, go-mssqldb, mongo-driver, bleve, influxdb-client-go.
- Libraries: go-git, ebpf, wazero, compress, dockertest, webauthn, controller-runtime, client-go, gomedia, goupnp, go-diameter, netlink, gopsutil, fhttp,
  gopacket.

The sample has limits. Most projects ran with other versions of their dependencies, because only these were on the computer. Packages that did not load
were not scanned, and there are only 3 servers.

### Known gap: a variable that is still nil after an error

`OpenChainIndex` of go-git declares `var index Index` and sets it in a loop. If the first file does not open, the code calls `index.Close()` and panics.
`use-after-error` does not find this: it examines only the value that the failed call itself gives, and here the nil value comes from the declaration.

A trial version also looked for such variables. It finds a small copy of this bug. With uses only after an error, it has 2 new findings, both at one
place in moby, in 6 sets of packages, 7 projects of the list above, and parts of etcd, caddy, kubernetes, and VictoriaMetrics. Both are wrong: an
earlier check excludes the nil value. Without this condition it has findings at many more places. At 8 places that were read, all are wrong, because a
flag, a limit of a loop, or a rule of the project excludes the nil value. So this stays a gap.

## Findings that have no effect in a test

Decided on 2027-01-02: a run with `--include-tests` hides the findings in `_test.go` files that usually have no practical effect there, also the
proven ones. They are `unsupported`, and the summary counts them. `--confidence=unsupported`, or the name of the rule in `--enable`, shows them.

- This applies to `resource-leak`, `http-body-leak`, `unchecked-iteration-error`, and `header-after-reply`; see `RuleInfo.HarmlessInTests`. In the
  section "False findings in test code", 23 findings of these rules were read: 19 are harmless, 4 are false, and none is real.
- Only the name of the file counts. A helper for tests in a file with a different name keeps its findings.
- On etcd (server), syncthing, pebble, and consul (agent), the findings in tests go from 80 to 47. No finding in another file changes, and none of
  another rule. 16 of the 33 hidden findings were read, and all are harmless.

| Rule | Before | After |
| --- | --- | --- |
| `header-after-reply` | 16 | 0 |
| `resource-leak` | 11 | 0 |
| `http-body-leak` | 6 | 0 |
| `use-after-error` | 19 | 19 |
| `test-fatal-in-goroutine` | 13 | 13 |
| `use-before-error-check` | 7 | 7 |
| Other rules | 8 | 8 |
| All | 80 | 47 |

Accepted limit: a test that opens many files in a loop can reach the limit of the system, and a test for leaks can fail because of an open connection.
gotcha hides these findings too.
