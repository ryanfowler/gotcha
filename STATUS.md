# Status and next tasks

Date: 2026-12-23.

The current goal is to find more real data races, and to keep reports of correct
code near zero.

## Summary

- gotcha is precise. In the reviewed projects, 5 of 306 default findings are in
  correct code.
- gotcha misses most races in code that it was not developed on. It finds 16 of
  the 75 benchmark races outside the development set (21%).
- `unlocked-access-outlier` and `protected-data` now run by default, but a default run reports only the findings that
  the whole program supports. `shutdown-without-wait`, `use-before-error-check`, `reply-after-error`,
  `header-after-reply`, `unchecked-iteration-error`, `unchecked-commit-error`, `stale-error-check`,
  `nil-error-return`, `short-read`, `wait-before-read`, `lost-once-error`, `missing-signal`, `use-after-cancel`,
  `request-use-after-return`, `wait-with-lock`, `nil-error-use`, `use-after-error`, `missing-truncate`,
  `outside-transaction`, `spin-after-done`, `unflushed-writer`, `drained-reader`, `lost-deferred-error`,
  `overwritten-element`, `ended-context`, `deferred-nil-error`, `lost-field-write`, `trim-cutset`,
  `unitless-duration`, `lost-result`, `time-layout`, `random-misses-last`, `swapped-error-target`, `removal-in-loop`,
  `index-past-check`, `append-after-zeros`, `closed-result`, `unchecked-walk-error`, `nil-result-use`,
  `fresh-error-compare`, `swapped-arguments`, `busy-wait`, `decimal-file-mode`, `wait-before-receive`,
  `transport-per-call`, `lost-fraction`, `unhashed-data`, `copy-to-empty`, `failed-retry`, `useless-recover`,
  `unparsed-flag`, `endless-marshal`, `impossible-not-found`, `joined-url`, `useless-count`, `local-time-as-utc`,
  `shell-syntax`, `command-with-arguments`, `fatal-in-handler`, `error-as-json`, `write-to-read-only-file`,
  `ignored-tag-option`, `sql-count`, `no-content-body`, `wrong-letter-case`, `reply-after-bind`,
  `middleware-without-abort`, `early-env-read`, `wrong-token-key`, `wrong-address`, `ignored-zero-field`,
  `request-in-sql`, `request-in-path`, `count-after-offset`, `request-in-command`, `constant-token-key`,
  `archive-path-escape`, `plain-password`, `weak-password-hash`, `insecure-none-cookie`, `mixed-time-units`, and
  `wrong-token-time` also run by default. The other opt-in rules stay opt-in.
- On independent projects, the default rules find 2 of 57 races (4%). With the
  opt-in rules of the benchmark, gotcha finds 12 of 57 (21%).

## Measurements

| Measurement | Result |
| --- | --- |
| Benchmark races found, all | 37 of 106 |
| Benchmark races found, development set (the first 31) | 21 of 31 |
| Benchmark races found, other races | 16 of 75 |
| Independent races found, default rules | 2 of 57 |
| Independent races found, benchmark rules | 12 of 57 |
| Default findings in the reviewed projects | 306 |
| Of these, in correct code | 5 |

The two tests use different rules. The benchmark (`TestRaceBench`) also names these
rules: `protected-data`, `mixed-atomic-access`, `unlocked-access-outlier`,
`pool-put-after-failed-request`, `write-through-shallow-copy`, and
`append-to-package-slice`. A rule that the user names reports all its findings. The
precision test (`TestPrecision`) is a default run. Thus a default run can find fewer
races than the benchmark shows, and the precision result does not apply to a rule that
the user names.

These named rules find 27 of the 37 races in `racefixes.json` that have a `found`
rule. The default rules find 10.

### Findings that the whole program supports

Each rule has one of three selections:

- By default: a default run reports all the findings.
- If supported: a default run reports a finding only if the whole program supports or
  proves it. These rules are `unlocked-access-outlier`, `protected-data`, and
  `mixed-atomic-access`.
- On request: the rule runs only if the user names it.

The program supports a finding if two different runs can use the same object: one makes
the access, and the other one changes the data. A run is a request or a goroutine. There
is no support if the code can put the runs in an order, or if a caller can hold a lock.
`internal/reach/support.go` gives the complete list.

In the 15 local corpus projects, support keeps 7 findings, and all 7 are real defects.
The complete rules give 101 findings there, and 28 are real. Thus support removes all the
known reports of correct code, but it also hides 21 real defects. Name the rules to see
them.

The rules also ran on about 200 projects that are not in a ledger. Each finding was read
in the source:

| Result | Findings |
| --- | --- |
| First run on projects that the rules had not seen, real defects | 52 |
| First run on projects that the rules had not seen, correct code | 14 |
| Go standard library, correct code | 5 |

Thus about 1 of 4 findings was in correct code at the first run. Each cause then got a
correction, and the corrected version reports none of these 19 findings. The last correction (a
callback can run under a lock) also hides 2 real defects, in vitess and flipt. The last
31 new projects gave only one finding, and it was in correct code. Thus the
precision of the final version on new projects is not known. There is no proof that it
meets the target of 95%.

### First run on unseen projects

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

A rule for a semaphore slot or a `WaitGroup` count that one path does not give back had 1
finding on about 180 local and unseen projects, and it was in correct code. Thus gotcha
does not have this rule.

`shutdown-without-wait` now runs by default. The rule finds a call of `Shutdown` that does
not wait for the active requests or for other work: the context of the call is already done,
or the main function returns first. It has 23 reviewed findings from more than 14 projects: 21 in the
first runs on unseen projects, and 2 in the local corpus (prometheus and tailscale). 1 of
the 23 was in correct code (4%), and that pattern got a correction.

Eighty-one more rules now also run by default:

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
- `weak-password-hash`: a password in a database has a fast hash, such as MD5 or SHA-256. The rule knows a password by
  the name of a field or a column, and a hash by the function that calculates it, or by its name, such as `Md5Hex`. On
  the candidate projects of a code search, it has 58 findings in 25 projects, and all are real defects.
- `plain-password`: a query or a condition compares the stored password with the password of a request, so the
  database has the passwords without a hash. The rule is silent if the statement or the code calculates a hash. On the
  candidate projects of two code searches, it had 60 findings in 49 projects, and all are real defects. Some of these
  projects are examples. The rule now gives one finding for each function.
- `archive-path-escape`: the code extracts a file of a zip or tar archive to a path with the name from the archive.
  The rule is silent if the code possibly examines the name or the path. On the candidate projects of a code search,
  it has 106 findings in 92 projects. A review of one finding for each project found no examination of the name in any
  of them. Two projects tell in a comment that their archive comes from a trusted source.
- `constant-token-key`: the key that signs or examines a token or a session cookie is a constant in the source code.
  The rule is silent if other code can change the variable of the key, and in code for tests. On the candidate
  projects of code searches, it has 109 findings in 91 projects, and in each one the source code contains the key.
  Some of these projects are examples. Two earlier findings were in code for tests, and the rule got a correction.
- `request-in-command`: a text of a request becomes a part of a command for a shell, as in `exec.Command("sh", "-c",
  "ping -c 1 "+host)`. The rule is silent if the code possibly examines the text, and if the client selects the
  program on purpose, as in a web shell. On the candidate projects of a code search, it has 24 findings in 12
  projects, and in each one a client can add a command. 5 of these projects contain the defect on purpose, as an
  example. The three rules about a text of a request (SQL, path, and command) also know the fields of a struct that a
  request fills. In the same scan this gave 8 new findings for paths and 6 for SQL, and all are correct.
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
  tools.
- `request-in-sql`: a text of a request becomes a part of an SQL statement, as in `db.First(&user, c.Param("id"))`. A
  test with gorm v1.31.2 shows that the text `1 OR 1=1` gives `WHERE 1 OR 1=1`, and that a UUID gives incorrect SQL.
  The rule is silent if the code gives the text to a different function first, or compares it with a different text.
  It does not know the packages gorilla/mux and chi, because their routes can limit the form of the text. On 45
  candidate projects of a code search, the rule has 246 findings in 31 projects. A script compared the code before
  each finding with the usual forms of a check, and 28 findings with such a form or an unusual call got a manual
  review. In no case does the code examine the text.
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
- `impossible-not-found`: code compares an error with `sql.ErrNoRows` or a similar value after a call that never gives
  this error, for example `db.Query` or `Find` of gorm. The failure for a missing record then never occurs. The first
  version also reported branches that do no damage: `return nil, nil` in a function with a deferred call, and a branch
  that only writes a log. Both patterns got a correction. On unseen projects the rule then has 33 findings in 16
  projects. 32 are real defects, and 1 is doubtful, because the branch returns the same error (dcrdata).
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

These rules of this work are opt-in:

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
- `timing-mac-compare`: the code compares a message authentication code with `==` or `bytes.Equal`, and not with
  `hmac.Equal`. The rule is silent if the code calculated both values. It is also silent if the key has the name of a
  salt. On the candidate projects of a code search, it has 37 findings in 23 projects. The rule stays opt-in, because
  about 5 of 33 reviewed statements are in code that an attacker cannot time, for example in a tool that searches a
  key offline.
- `request-in-html`: a text of a request becomes a part of an HTML page. The rule is silent if the code possibly
  examines the text, and if the response is possibly not an HTML page. It is also silent if the code stores the HTML,
  because the author of a page can write HTML on purpose. On the candidate projects of a code search, it has 20
  findings in 17 projects, and all are correct. The rule stays opt-in, because 7 of them are copies of one exercise
  from a book, and others are deliberate examples.
- `predictable-secret`: a function such as `newToken` makes its result with `math/rand`, and the package selects the
  seed. The rule is silent without a seed, because Go then uses a random one. On the candidate projects of a code
  search, it has 45 findings in 44 projects. The rule stays opt-in, because in about 8 of them the token protects
  nothing: it is for example a part of a short link, or the name of a lock.
- `reflected-origin`: a CORS answer permits credentials for the origin of each request. The rule is silent if the code
  possibly examines the origin. On the candidate projects of a code search, it had 12 findings in 12 projects. 2 of
  them were in correct code, where a function gets the full request and examines the origin, and the rule got a
  correction. The rule stays opt-in, because many servers know their users by a header such as `Authorization`, and
  not by a cookie.
- `constant-iv`: an encryption uses the same initialization vector or nonce for each message. The first scan gave 13
  findings in 13 projects. In approximately 5 of them, a different system needs this constant, such as the server of a
  car manufacturer, so the author cannot change it. The rule cannot see this difference.
- `refused-command`: an `exec.Cmd` runs a second time, or `Output` runs after the code set `Stdout`. The reviewed
  projects have no finding. On 84 projects of a code search it has 1 finding, a real defect (dce-go).
- `untrimmed-line`: the code compares a line from `ReadString('\n')` with a text without a newline, or converts it to a
  number. The rule is silent if a test for `io.EOF` can lead to the use, because the last line can have no newline. The
  reviewed projects have no finding.
- `recursive-glob`: a pattern for `filepath.Glob` has `**`, which Go treats as `*`. The reviewed projects have no finding.
- `empty-json`: the code writes or reads JSON with a struct that has no exported field.
- `target-without-pointer`: a call such as `rows.Scan(id)` gets a value and not a pointer, so it always fails.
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

### Rules that the user names

`TestPrecisionOptIn` names each opt-in rule, and the rules that a default run reports only with
support, on 15 corpus projects. The file `cmd/gotcha/testdata/precision_optin.json` records the
review of each finding. The 2 findings whose review was not certain count as correct code.
The rules without a line in the table have no finding there.

| Rule | Findings | Real defects |
| --- | --- | --- |
| `protected-data` | 30 | 10 |
| `unlocked-access-outlier` | 71 | 18 |
| `mixed-atomic-access` | 8 | 0 |
| `lock-order-inversion` | 1 | 1 |
| `lazy-init-race` | 0 | 0 |
| `pool-put-after-failed-request` | 1 | 1 |
| `write-through-shallow-copy` | 0 | 0 |
| `append-to-package-slice` | 0 | 0 |
| `lost-map-entry` | 1 | 1 |

The counts are of distinct ledger entries. Thus about 2 of 3 of these findings are
in correct code. This is the reason that a default run needs support.

A default run reports `mixed-atomic-access` findings only with support. All the findings
of the complete rule are in correct code here: copies of structs, generated code,
and statistics. Support removes them. In the second first run on unseen projects, support
kept 4 findings, and all 4 are real defects (git-lfs, nps).

The other opt-in rules are not ready to become defaults:

- `lock-order-inversion` has too few findings, and about half of them are in correct
  code. See the next section.
- The other rules have too few findings to measure.

#### `lock-order-inversion`

An earlier count of 92 findings said nothing about this rule. All 92 were in generated
mocks of one project (fabric), and the rule now ignores generated code.

The rule reported nothing else, because it did not see most lock orders. It ignored a
function if a caller held a lock without a name in that function, and it did not see a
second lock that a called function takes. The rule now follows calls in one package. It
names a lock by the type that contains it, and it accepts two orders if all the known
callers hold one common lock, at least one side exclusively.

The new version ran on 104 projects. It gave 8 findings, and 4 are real deadlocks:

| Project | Finding | Result |
| --- | --- | --- |
| moby | `(*nodeRunner).Stop` and `AttachNetwork` | Real |
| rclone | `(*Fs).findRoot` and `purgeCheck` (mega) | Real |
| telegraf | `(*endpoint).collect` and `discover` (vsphere) | Real |
| perkeep | `(*importerAcct).start` and `finishArchive` | Real |
| vitess | `changeTabletType` and `createKeyspaceShard` | Correct: one order occurs only at the start |
| openbao | `SetupCluster` and `newTransaction` | Not certain: one order occurs at the start |
| nats-streaming-server | `topologyChanged` and `Shutdown` | Correct: only tests run the call |
| mosn | `(*Conn).Read` and `Handshake` | Correct: a flag separates the two orders |

The Go standard library gives 2 more findings. The one in `crypto/tls` is the same as in
mosn. The one in `net/http` needs a wrong use of the API, and the code then panics. Neither
one counts as a defect.

A ninth finding, in erigon, was in correct code: a bool argument told the function that its
caller already holds the lock. The rule now reads such arguments.

The rule stays opt-in. A default needs at least 20 findings with at most 5% in correct
code. The two orders at the start show the next step: the whole program must show that
both orders can occur at the same time.

The precision of `protected-data` depends on the check that makes the finding.
`TestPrecisionOptIn` logs the check of each finding and these totals:

| Check | Findings | Real defects |
| --- | --- | --- |
| After release: code reads a reference under the lock and uses it later | 10 | 4 |
| Wrong lock: the access holds a different lock | 6 | 1 |
| No lock: the access holds no lock | 13 | 4 |
| Handout: a writer changes an object that a function returned | 1 | 1 |

These totals apply only when all the opt-in rules run. Only one rule
reports each place, and the outlier rule runs first. If `protected-data` runs alone, it
also reports `(*RaftLock).Unlock` and `handleTidyLeases` in vault, and `MapResponse` in
tailscale. The no-lock check makes all three findings. The opt-in ledger contains
them as outlier findings.

The after-release check needs support, as all the checks of the rule do. To report without
support, a check needs at least 20 reviewed findings from 5 projects, with at most 5% in correct code. This check has 10
findings, and 6 of them are in correct code. All 6 are in moby, and the analysis cannot
remove them (see below). Thus the check needs at least 120 findings, all the new ones
real.

Three rules are new. Each one has one benchmark race, and no finding in correct code:

- `pool-put-after-failed-request` finds a buffer that goes back to its pool after an
  HTTP request that uses it failed. The transport can still read the buffer. This finds
  VictoriaMetrics `7ba71f7f65`. The corpus revision has the same race, because the
  project removed its correction. The project accepts the race: only the data of a failed
  request can be wrong.
- `write-through-shallow-copy` finds a function that copies a struct to change the copy,
  but then writes through a pointer, a map, or a slice that the original also has. This
  finds kubernetes `317c96a062`.
- `append-to-package-slice` finds an append to the slice of a package variable, if the
  function does not assign the result to the variable. The package must show that the
  slice can have spare capacity. This finds moby `5ef9e2632f`.

The whole-program proof is precise. Two outlier findings are `proven`, and both are
real defects. A default run reports them.

These are the most frequent reasons for reports of correct code:

- The code writes the data before other goroutines can see the object. The write is
  in an exported method or in a helper of the constructor, so the analysis of one
  package cannot prove this.
- A caller serializes the code: a lock of a higher level, one reconcile worker, the
  `database/sql` driver contract, or a type that its documentation calls unsafe for
  concurrent use.
- No code calls the method at the same time, or only tests call it.
- For `mixed-atomic-access`: the atomic operations also hold a lock, the struct is a
  copy, or two different objects of one type are mixed up.

These changes removed reports of correct code:

- An outlier read needs a proof of the whole program if the one run that executes
  the read also does every write to the field. This removed 13 findings. All were
  correct code. The proof keeps the real defect in syncthing `retryAfterS`, which
  two requests run at the same time. A goroutine is one run only if the package
  starts it once: not in a loop, not by recursion, not from a callback, and not
  from other code unless each call makes a new object. A go statement through an
  interface or a function value can start a function many times.
- `unlocked-access-outlier` does not report code that a program wrote, such as
  mocks. This removed 12 findings. All were correct code.
- The whole program can show that an outlier access is to a private object. The
  access must be to a field of the object that a parameter of its function gets,
  before the object can reach another goroutine. An object that the new object
  points to does not count. Every call of the function in the program must pass a
  new object there, or a parameter of the caller that is still private at the
  call. A go or defer statement passes no new object. The function must have a
  call, and it must not be a value, an entry, a wrapper's method, a method of a
  type argument of generic code, a method that the program converts to an
  interface, or a function that skipped code (tests, mocks) calls. This removed 7
  findings in vault and pebble. All were correct code. The proof assumes that the
  analyzed packages are the complete program.
- `protected-data` accepts a second lock that the callers hold. Every run of the
  access and of each known write must hold it, at least one side exclusively. The lock
  must be a package variable, or belong to the one object that contains the data. All
  the callers must be known: the function has no exported name, is not a value, does
  not start as a goroutine, and cannot be the target of an interface call. This
  removed no finding in the corpus.
- A struct type with a second name (`type devices Client`) now has the same lock as
  the first type. This removed 1 finding in tailscale, which was correct code.

- The outlier rule separates a field from the data behind it. It accepts a load of a
  map, slice, or pointer without the lock if the field never changes after
  construction and each use of the data holds the lock. It also accepts:
  - a pointer to a type of another package, if no change to the object holds the lock,
  - a write to an object that a function of the package made and returned,
  - a field that a helper gives a value one time, if the code called the helper before
    with the lock held,
  - an access in a `Start` method, before the method starts a goroutine, if no other
    code assigns the field.

  This removed 17 findings in 8 projects. All were correct code.

The 6 wrong after-release findings in moby stay. The analysis cannot prove that the
callers hold one lock. `updateGateway` runs with the lock of a sandbox, and drivers in
other packages write the endpoint through an interface. The sandbox and the endpoint
are separate arguments, so the calls do not show that one endpoint always has the same
sandbox. The other cases have the same form, or a caller that is not known: any code
can marshal a `Network`. Thus the lock identity is not in the summaries of the whole
program: it would not remove any of these findings.

The no-lock check also reports a read of the elements of a map or a slice, if every
known write of the elements holds the lock and the function also reads the field with
the map or slice without it. This added 4 findings in the corpus. 2 of them are real
defects (syncthing `ChildErrors` and `ScanFolders`). `protected-data` now also ignores
a write to an object that a function of the package made and returned. This found the
benchmark race etcd `836bd6bc3a`. The benchmark also did not have the line where gotcha
already reported kubernetes `66d4bd3206`.

One more change corrects a defect. The locks module took each file of a cgo package
for generated code, so `protected-data` and the outlier rule did not report it.
This added 4 `protected-data` findings in go-sqlite3. All are correct code under
the `database/sql` driver contract.

### Default findings in correct code

The default ledger marks 5 findings as wrong:

- nats-server, `goroutine-race` for `se.rtmr` in `server/accounts.go`. The branch that
  reads the field cannot run. A check on 2026-12-21 at the reviewed commit shows that
  gotcha still reports it. The constructor invariants suppress only a reduced version
  of this code.
- kubernetes, `http-body-leak` in `extractRT.RoundTrip`. The response of the test has no
  body.
- kubernetes, `resource-leak` in `(*closeWaitClient).Run`. The test keeps the connection
  open on purpose.
- tailscale, `resource-leak` in `NewFileServer`. The error path cannot run, because
  `crypto/rand.Read` does not return an error in Go 1.24 and later.
- prometheus, `unchecked-iteration-error` in `(*WL).Repair`. The function repairs a damaged
  file, and expects the error at the end of the loop.

### The races that gotcha misses

This table contains only the 75 races outside the development set.

| Class | Found | Missed | What the code does wrong |
| --- | --- | --- | --- |
| `escape` | 3 of 19 | 16 | It gets shared data correctly, and then uses it without protection |
| `guard` | 10 of 26 | 16 | It does not hold the lock that protects the data in other places |
| `none` | 2 of 18 | 16 | Nothing protects the data |
| `append` | 1 of 5 | 4 | `append` writes into a buffer that other code shares |
| `order` | 0 of 5 | 5 | A goroutine starts too early or ends too late |
| `atomic` | 0 of 2 | 2 | It mixes atomic and plain accesses |

The file `cmd/gotcha/testdata/racefixes.json` describes each race.

## What the latest work changed

The analysis changed in these ways:

- gotcha trusts the callers of an interface method that it can see, unless other code
  can call the method while a lock is held.
- If gotcha does not see all the callers of a method named `...Locked`, it assumes
  that they hold the main mutex of the receiver.
- `request-race` also reports data that a background goroutine changes again and
  again while requests use it.
- `write-under-rlock` also reports a function that reads a field and then writes it
  under only a read lock.
- A write that completes a new object does not hide the lock that protects the data.

The benchmark is also more exact. It had missed three races
that gotcha already found, so the real gain of that work was 29 to 31 races. The
benchmark expected 32 after that work.

## Limits of the evidence

- **The benchmark is not independent.** Many of the 75 other races were studied
  during this work. Use the independent races to estimate the rate on new code.
- **The independent set is small.** It has 57 races, and only 3 of class `order`. It
  has only small fixes, so it does not represent all races.
- **There are few findings on new projects.** The final version gave 12 new findings
  on 16 other projects (argo-cd, cubefs, and seaweedfs). All are real, but they are
  about only 8 different fields. The target was 20 findings before new behavior
  became a default.
- **One project supports the background-goroutine check.** All four of its findings
  on new projects are in cubefs.
- **The comparison is not complete.** An earlier version ran on about 50 projects.
  The final version ran on only 16 of them.
- **Two projects are not measured.** `TestPrecision` skips cockroach and gvisor,
  because they do not load.

## Recommended next tasks

Do the tasks in this order.

### 1. Find more `guard` races

gotcha finds 10 of 26. These are the causes of all the misses. The pebble case is in the
development set.

| Cause | Races |
| --- | --- |
| The code does not show which lock protects the data: some writes hold no lock, or no function takes the lock only to read | kubernetes `7632fe7a9b`, `8e0be64b8f`; moby `a88e13f4f9`; prometheus `b49d143595`; VictoriaMetrics `317a273c6d`; sqlite `129378c6d1`; tailscale `514e50bd1b`; vault `418082d3d3`, `28537ef63e`, `e2c4f2d382`, `6d66990cb6` |
| The data is in an object of another package, or a caller holds a lock that has no name in the called function | kubernetes `bfc60b39f7`; moby `c9b01e0c4c` |
| The write under the lock runs in a callback of another package | moby `ec65f2d21b` |
| The lock belongs to an object that the code cannot reach from the data | pebble `7d6390ed10` |
| The callers of a read before the lock are not known | prometheus `003a2270e9` |
| Only a run that races with itself shows the defect | tailscale `cae6edf485` |

The first cause is the most frequent one. A rule for it must guess the lock, and such
a rule reports much correct code. Thus the next step here is the second cause.

Do not bring back the wider rule that lets one run of the code race with itself. It
found one more race (tailscale `cae6edf485`), but it also reported correct code in
badger, where all writes stop first.

### 2. Find `escape` races

This class has many misses, but it needs new analysis. These are the patterns that
gotcha does not find:

- A buffer gets the response of a request that failed (VictoriaMetrics `ad0b71699c`).
  The request runs behind a function in a field, so the analysis does not see it.
- A function logs an object after it adds the object to the queue of another
  goroutine (kubernetes `c098c6272c` and `d952a85cb8`).
  The analysis must show that the other goroutine writes to the object.
- A function changes a cached or shared object in place (kubernetes `3532789fdb` and
  `55ec09d377`). The change is in another function or package.

Make each new check opt-in until it has enough reviewed findings.

### 3. Get more evidence for the new defaults

Run the supported findings of `unlocked-access-outlier` and `protected-data` on projects
that no earlier version saw. Count the findings of the first run only. If more than 1 of
20 is in correct code, find the general cause or make the rule opt-in again.

Run the final version on more servers that have background goroutines. Review each
new finding until there are at least 20, from several projects. If the
background-goroutine check reports correct code that you cannot exclude, make it
opt-in.

### Make the opt-in rules more exact

Use `TestPrecisionOptIn` for each change. Review each new finding and add it to
the opt-in ledger. Do not lose a real defect. Possible next steps:

- Use the whole-program proof of a private object also for `protected-data`.
- A helper of a constructor that lets the object escape through a call, such as
  `json.Decode(&store)` in moby, is not proven private.
- Use support also for `lock-order-inversion`: look for two different runs, one for
  each order. Follow calls into other packages too.
- For `mixed-atomic-access`, tell the objects of one type apart, as for the private
  `Tx.stats` and the shared `DB.stats` in bbolt.

### Later

- Find the other `append` races (4 missed). The code of each one does not show that
  another goroutine uses the array: a caller gives the slice to a builder (kubernetes
  `af36d192c3`), the expression comes from a cache (VictoriaMetrics `449b22a757`), a
  function value returns a shared certificate (tailscale `bf7d815631`), or the code sorts
  a list in place after the append (prometheus `50ef0dc954`).
- Correct the nats-server finding.
- Make cockroach and gvisor load, so that `TestPrecision` can include them.

## How to measure a change

CI runs `TestPrecision` on only nine projects. Run it on the complete corpus before a
release.

`GOTCHA_CORPUS` is a directory of Git repositories. The benchmark needs their
history.

```sh
go test ./...

# Precision. The script gets the projects at their reviewed commits.
cmd/gotcha/testdata/corpus.sh /path/to/corpus
GOTCHA_CORPUS=/path/to/corpus go test -run 'TestPrecision$' -v -timeout 2h ./cmd/gotcha

# Missed races. Use full clones of the repositories in racefixes.json.
GOTCHA_CORPUS=/path/to/repos go test -run TestRaceBench -v -timeout 110m ./cmd/gotcha
```

Both tests need much disk space. If the disk becomes full, packages fail to load and
the benchmark reports "the analysis did not complete". This is not a defect in
gotcha.

For each change to a rule:

1. Run both tests.
2. Compare the old and new versions on projects that are not in the corpus.
3. Read the code of each finding that is new or lost.

### Independent race fixes

`TestRaceHoldout` measures gotcha on projects that did not help to develop it. The
file `cmd/gotcha/testdata/holdout.json` lists 57 race fixes from 20 repositories.
None of these repositories is in another ledger; `TestHoldoutList` checks this.
Independence is by repository. memberlist, serf, minio-go, nats.go, and ristretto
have the same organization as a project in another ledger.

The class and both conflicting accesses of each race were recorded before gotcha
ran on it. The fixes come from commits that mention a data race and change little
code. Thus races with large fixes are not in the set.

Three more fixes were recorded before the first measurement. The set does not contain
them, because their revisions do not load with the current version of Go.

| Class | Default rules | Benchmark rules |
| --- | --- | --- |
| `guard` | 2 of 25 | 9 of 25 |
| `none` | 0 of 22 | 0 of 22 |
| `escape` | 0 of 7 | 3 of 7 |
| `order` | 0 of 3 | 0 of 3 |
| All | 2 of 57 | 12 of 57 |

The fix removes the report in all cases but one. The read of protected elements without
a lock added one race of class `guard`. The rules `pool-put-after-failed-request`,
`write-through-shallow-copy`, and `append-to-package-slice` added none.

Do not use the misses to develop rules. If you must use a case, move it to the
regression tests and add a different case. Do not change the class or the lines of a
case after a measurement.

```sh
mkdir -p /tmp/gotcha-eval
jq -r '.repos | to_entries[] | "\(.value) \(.key)"' cmd/gotcha/testdata/holdout.json |
  while read -r url name; do
    git clone --filter=blob:none --no-checkout "$url" "/tmp/gotcha-eval/$name"
  done
GOTCHA_HOLDOUT=/tmp/gotcha-eval go test -count=1 -run '^TestRaceHoldout$' -v -timeout 2h ./cmd/gotcha
```

The test runs default and extended race benchmark selections separately,
without test files. Each run checks the parent and fixed revision at the
recorded lines. It counts each matching race or guard rule once per case,
including matches through conflict evidence. A hit is a candidate for review. A report that remains
after a fix may be another defect. Missing repositories and analysis errors
fail the test.
