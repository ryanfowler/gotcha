# Status and next tasks

Date: 2027-01-01.

The current goal is to report less correct code on new projects. The limit for a default
rule is 10% wrong findings on new projects.

## Summary

- **In a usual new project, about 5% to 15% of the default findings are wrong.** This is an estimate.
  In the last test, on 192 projects that no correction used, 10.1% of the judged findings were wrong.
  The tests before had 7.5% and 21.7%. See
  [Default findings on new projects](#default-findings-on-new-projects).
- In the reviewed projects, 7 of 307 default findings (2%) are in correct code. These
  projects were used to correct gotcha. Thus this figure shows only that known errors do
  not come back. It says nothing about new code.
- **Most `proven` findings are correct, but not all:** in the last two tests, 6 of 87 (6.9%) and 2 of 145
  (1.4%) were wrong. Each is a bug, and the causes of all 8 are corrected. Of the `likely` findings,
  11% were wrong in the last test, 8% in the one before, and 28% in the test of 2026-12-29. They stay
  visible by default for now, by a decision of the user.
- gotcha misses most races in code that it was not developed on. It finds 16 of
  the 75 benchmark races outside the development set (21%).
- The table of rules in [docs/rules.md](docs/rules.md) shows which rules run by default. A default
  run reports the findings of `unlocked-access-outlier`, `protected-data`, and
  `mixed-atomic-access` only if the whole program supports them.
- On independent projects, the default rules found 3 of 57 races (5%) in the last
  independent measurement. With the opt-in rules of the benchmark, gotcha found 12
  of 57 (21%). These 57 races are now a development set. See
  [Last independent measurement](#last-independent-measurement).

## Measurements

| Measurement | Result |
| --- | --- |
| Benchmark races found, all | 37 of 106 |
| Benchmark races found, development set (the first 31) | 21 of 31 |
| Benchmark races found, other races | 16 of 75 |
| Last independent measurement, default rules (f4f129a6) | 3 of 57 |
| Last independent measurement, benchmark rules (f4f129a6) | 12 of 57 |
| The same races as a development set, default rules (5e6b1e4a) | 7 of 57 |
| The same races as a development set, benchmark rules (b062a84e) | 12 of 57 |
| **Default findings on 192 new projects (158b61b9 with #651), judged and wrong** | **31 of 307 (10.1%, 6.4% to 14.7%)** |
| The same projects, `likely` findings that are wrong | 25 of 220 (11.4%, 7.2% to 16.4%) |
| The same projects, `proven` findings that are wrong | 6 of 87 (6.9%, 1.5% to 14.3%); now 0 of the same 6 |
| **Default findings on 120 new projects (6779378c), wrong** | **2.4% (0.9% to 7.6%)** |
| The same, at most 5 findings for each project and rule | **7.5% (4.2% to 11.4%)** |
| The same projects, `likely` findings that are wrong | 7.6% (4.3% to 12.7%) |
| The same projects, `proven` findings that are wrong | 2 of 145 (1.4%, 0.2% to 4.9%) |
| Default findings on 150 new projects (26e78d37), wrong | 21.7% (14% to 31%) |
| The same projects, `likely` findings that are wrong | 27.6% (19% to 39%) |
| The same projects, `proven` findings that are wrong | 1 of 91 (1.1%, 0% to 6%) |
| Default findings in the reviewed projects, which are known | 304 |
| Of these, in correct code | 7 |
| Default findings that are `proven` | 86 |
| Of these, in correct code | 0 |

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

`--confidence=unsupported` also reports the findings that have no support. The JSON output and
the SARIF output give them the confidence `unsupported`.

In the 15 local corpus projects, support keeps 7 findings, and all 7 are real defects.
The complete rules give 101 findings there, and 28 are real. Thus support removes all the
known reports of correct code, but it also hides 21 real defects. Name the rules, or use
`--confidence=unsupported`, to see them.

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
precision of that version on new projects was not known. The measurements of 2026-12-29 now
give it for all default rules together.

### Default findings on new projects

### The test on 192 projects

On 2026-12-31, 400 new repositories were divided into two halves. The open half showed the causes of wrong
findings. Seven corrections (#650 to #656) came from it. Nobody read the closed half before these were
complete. It has 192 projects with a report. Two readers then judged 307 of its findings, one reader for
each finding, with at most 3 findings of one project and rule and at most 20 of one rule.

| | Judged | Wrong | Wrong, with weights |
| --- | --- | --- | --- |
| All | 307 | **10.1% (6.4% to 14.7%)** | 8.9% |
| `likely` | 220 | 11.4% (7.2% to 16.4%) | 10.4% |
| `proven` | 87 | 6.9% (1.5% to 14.3%) | 6.3% |

182 of the 307 findings are real, and 94 are real without a practical effect.
Thus 59.3% have a practical effect: 139 of the 220 `likely` findings (63.2%) and 43 of the 87 `proven` ones
(49.4%), without weights. A proof shows that the defect can occur, and not that it is important.

- **The corrections did not help on new projects.** They removed about 30 wrong findings in the open half and
  in older projects, but only 1 of the 584 findings of the closed half.
- **The 6 wrong proofs have four causes**, and all are corrected (#658, #659, #661). A new scan of the same
  projects still gives none of them as `proven`: 3 are gone, and 3 are `likely`. No finding with the verdict
  "real" is gone, and one is `likely` now. There is one new `proven` finding, and it is real. This does not
  show the rate on new code.
- No rule should hide its `likely` findings because of this test. In `index-past-check` and `spin-after-done`,
  about half of the judged `likely` findings of all tests are wrong. In each other rule with at least 8 judged
  findings, this would hide more correct findings than wrong ones.

These projects are now known too.

### The test of 2026-12-31

Version 6779378c ran with the default rules on 120 new projects: 95 applications and 25 libraries. The
rules of the test were fixed before the scan. 117 projects have a report. 57 of them have the 911
findings, and 553 findings are `proven`. 328 findings were judged.

| | Judged | Wrong, all findings | Wrong, at most 5 for each project and rule |
| --- | --- | --- | --- |
| All | 240 | **2.4% (0.9% to 7.6%)** | **7.5% (4.2% to 11.4%)** |
| `likely` | 183 | 7.6% (4.3% to 12.7%) | 9.9% (5.5% to 15.3%) |
| `proven` | 145 | 2 findings, 1.4% (0.2% to 4.9%), without weights | |

81.9% of all findings are real, and 15.5% are real without a practical effect. One of the two wrong
proofs describes no defect. The other one has a real defect, but a run that is not possible. Both are
corrected.

These numbers have limits:

- One project has 362 of the 911 findings, and all of them have one cause. Without this project, 4.1%
  of the findings are wrong.
- Only one reader judged 130 of the 328 findings. One reader finds fewer wrong ones than two.
- The corrections since the test of 2026-12-29 explain only about 3 points of the difference. The
  present version still gives 18.7% wrong findings (11% to 29%) on the projects of that test.
- A test on 150 other new projects on 2026-12-30 had 17.2% (11% to 26%).

The rate thus depends much on the group of projects. For a usual new project, use **5% to 15%**. This
is an estimate from the four tests, and not a calculated interval. All these projects are now known.

### The test of 2026-12-29

On 2026-12-29, version 26e78d37 ran with the default rules on two groups of projects:

- **The known projects:** 200 projects that version 0887e108 examined first. gotcha was corrected
  with their findings, so their new rate is too good.
- **The new projects:** 150 projects, selected in the same way, that no version had seen. This is
  the result that counts.

The rules of the test were fixed before the new projects were scanned. A finding is wrong if no real
run has the described bug. Two readers judged each finding, and a third reader decided if they did
not agree. The rates of all findings and of the `likely` ones have weights for the findings that
nobody judged.

| | Known projects, 0887e108 | Known projects, 26e78d37 | New projects, 26e78d37 |
| --- | --- | --- | --- |
| Findings, and `proven` ones | 836, 211 | 795, 200 | 405, 91 |
| All, wrong | 20.5% (13% to 29%) | 15.6% (9% to 24%) | **21.7% (14% to 31%)** |
| `likely`, wrong | 25.2% | 20.8% | 27.6% |
| `proven`, wrong | 8 of 150 | 4 of 150 | **1 of 91** |

A default rule needs at least 20 judged `likely` findings from 5 projects, and at least 5 of them
must be in the new projects. At most 10% can be wrong, in both groups together and in the new
projects alone. A wrong `proven` finding is always a bug. 78 rules have a judged `likely` finding.
The numbers are for both groups together:

| Result | Rules, with wrong and judged `likely` findings |
| --- | --- |
| Pass | `http-body-leak` (1 of 40) |
| Fail, 20 or more judged | `request-race` (3 of 49), `unchecked-iteration-error` (16 of 40), `nil-result-use` (16 of 39), `atomic-align-32` (7 of 34), `nil-error-use` (5 of 29), `resource-leak` (5 of 23), `unlocked-field-access` (8 of 23), `lost-deferred-error` (8 of 22), `use-after-error` (4 of 21) |
| Fail, fewer judged, but too many wrong in the new projects | `index-past-check` (8 of 16), `unlocked-access-outlier` (7 of 12), `protected-data` (2 of 11), `fatal-in-handler` (5 of 10), `self-deadlock` (4 of 10), `use-before-error-check` (4 of 10), `write-under-rlock` (8 of 10), `unchecked-commit-error` (2 of 5) |
| Not known, too few findings | 60 rules. Together, 45 of 203 are wrong (22%) |

`request-race` is at the limit: 3 of 26 are wrong in the new projects, and it passes with 2.

By these results, a default run would show only the `proven` findings and the `likely` ones of
`http-body-leak`. On the new projects, this gives 0.71 findings for each project, not 2.76, and 1% of
them are wrong. But it also hides about 147 real findings, and about 66 real ones without a practical
effect. The user decided on 2026-12-29 that the `likely` findings stay visible for now. The next work
is to prove more findings, and to remove wrong ones.

[HISTORY.md](HISTORY.md) has the method and the limits of this measurement. All 350 projects are
now known.

### First runs on unseen projects

[HISTORY.md](HISTORY.md) has the result of each first run on projects that no earlier
version had seen, the causes of the findings in correct code, and the corrections. Add the
result of a new first run there, at the end.

### Rules that the user names

`TestPrecisionOptIn` names each opt-in rule, and the rules that a default run reports only with
support, on 15 corpus projects. The file `internal/eval/testdata/precision_optin.json` records the
review of each finding. The 3 findings whose review was not certain count as correct code.
The rules without a line in the table have no finding there.

| Rule | Findings | Real defects |
| --- | --- | --- |
| `protected-data` | 28 | 10 |
| `unlocked-access-outlier` | 78 | 18 |
| `mixed-atomic-access` | 8 | 0 |
| `lock-order-inversion` | 1 | 1 |
| `lazy-init-race` | 0 | 0 |
| `pool-put-after-failed-request` | 1 | 1 |
| `write-through-shallow-copy` | 0 | 0 |
| `append-to-package-slice` | 0 | 0 |
| `lost-map-entry` | 1 | 1 |

The counts are of distinct ledger entries. Thus about 3 of 4 of these findings are
in correct code. This is the reason that a default run needs support.

A default run reports `mixed-atomic-access` findings only with support. All the findings
of the complete rule are in correct code here: copies of structs, generated code,
and statistics. Support removes them. In the second first run on unseen projects, support
kept 4 findings, and all 4 are real defects (git-lfs, nps).

The other opt-in rules are not ready to become defaults:

- `lock-order-inversion` has too few findings, and about half of them are in correct
  code. See the next section.
- `unrelated-wait-race` has 40 findings in 100 unseen projects, and 7 of them (18%) are
  in correct code. The 95% interval is 7% to 33%, and the limit was 5% then. The wrong
  findings have many different causes. A first form for a default reports only the
  findings that assume nothing about a condition or a value. It failed in 300 other
  unseen projects: 3 of its 38 findings (8%) are in correct code. A second form with
  corrections for these causes failed in 350 more unseen projects: 5 of its 35 findings
  (14%) are in correct code, with four causes. The corrections did not lower the rate
  on new code. Together, the two forms have 8 wrong findings of 73 (11%), so the rule also does not
  meet the new limit of 10%. It stays opt-in. See [HISTORY.md](HISTORY.md).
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

The rule can now prove a deadlock: two runs take the same two locks, and no caller holds a
lock. In 12 local corpus projects, the rule gives only the finding in moby. It is `likely`,
because no request handler that gotcha knows leads to the two functions. Thus the rule stays opt-in.

A ninth finding, in erigon, was in correct code: a bool argument told the function that its
caller already holds the lock. The rule now reads such arguments.

A channel with room for one value can work as a mutex: a send gets the turn, and a receive
releases it. The rule accepts two orders if both functions have the turn of one channel.
This channel must be an unexported field of the object that contains both locks. The package
must show that each such channel has room for exactly one value, that no code replaces it,
and that each receive comes from a goroutine that has the turn. The rule does not follow a
channel that the code gives to a function, a method that gets or releases the turn for its
caller, a conversion to a type with the same fields, or a channel in a package variable.

Two parameters can be any objects, so the orders of two functions such as `swap1(x, y)` and
`swap2(y, x)` show nothing alone. The rule compares them only if one function starts both
runs with the same two objects. The first run is a `go` statement or a call of
`(*sync.WaitGroup).Go`. The second one is the same, or the function itself. The rule follows
only the code that surely runs first: from the first start to the second one, and in each
run up to its second lock. A branch, a receive, a send, an unlock, a deferred call that
runs, or an unknown call ends the search. So does a different lock before the second one. A
lock that the starter holds only delays the runs, so it does not count. If both locks are the same field of two objects, the function must make
the objects itself. The finding is `likely`. The rule does not follow an object that comes
from a pointer field, a map, or a slice.

The rule stays opt-in. A default needs at least 20 findings with at most 10% in correct
code. The two orders at the start show the next step: the whole program must show that
both orders can occur at the same time.

The precision of `protected-data` depends on the check that makes the finding.
`TestPrecisionOptIn` logs the check of each finding and these totals:

| Check | Findings | Real defects |
| --- | --- | --- |
| After release: code reads a reference under the lock and uses it later | 7 | 4 |
| Wrong lock: the access holds a different lock | 6 | 1 |
| No lock: the access holds no lock | 14 | 4 |
| Handout: a writer changes an object that a function returned | 1 | 1 |

These totals apply only when all the opt-in rules run. Only one rule
reports each place, and the outlier rule runs first. If `protected-data` runs alone, it
also reports `(*RaftLock).Unlock` and `handleTidyLeases` in vault, and `MapResponse` in
tailscale. The no-lock check makes all three findings. The opt-in ledger contains
them as outlier findings.

The after-release check needs support, as all the checks of the rule do. To report without
support, a check needs at least 20 reviewed findings from 5 projects, with at most 10% in correct code. This check has 7
findings, and 3 of them are in correct code. All 3 are in moby, and the analysis cannot
remove them (see below). Thus the check needs at least 30 findings, all the new ones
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

The default ledger marks 7 findings as wrong:

- nats-server, `goroutine-race` for `se.rtmr` in `server/accounts.go`. The branch that
  reads the field cannot run. The constructor invariants suppress only a reduced version
  of this code. The finding is `likely`: a goroutine that needs a nil field is no proof.
- kubernetes, `http-body-leak` in `extractRT.RoundTrip`. The response of the test has no
  body.
- kubernetes, `resource-leak` in `(*closeWaitClient).Run`. The test keeps the connection
  open on purpose. The finding is `likely`: only one mode of the test gets there.
- minio, two `request-sized-memory` findings in `(*storageRESTServer)`. Only a different
  node of the cluster can send these requests.
- prometheus, `unchecked-iteration-error` in `(*WL).Repair`. The function repairs a damaged
  file, and expects the error at the end of the loop.
- vault, `write-under-rlock` for `purgeInterval` in `(*RateLimitQuota).purgeBlockedClients`.
  The write cannot run: the function that starts the goroutine first sets this private field.

A client with a time limit ends the leak of a response body. The verdicts do not agree about this:
4 findings with a known limit are marked as real, but 9 findings of evcc in the unseen projects are
marked as wrong because of a limit of 10 seconds. The verdicts of these measurements stay as they are. The
measurement of 2026-12-29 has one definition: such a leak is real, but has no practical effect.

### Why a finding is not proven

`TestPrecision` logs which part of a proof is missing (see `Gap` in `internal/report/impact.go`).
In moby, minio, tailscale, and syncthing, the package rules give 177 candidates for a race.
They include the ones that a default run hides:

| Result | Candidates |
| --- | --- |
| Proven | 2 |
| Two runs meet, but a condition is open | 5 |
| Two runs get the object, but not at the same time | 3 |
| No known run, or no known object, for one or both accesses | 167 |

Thus the knowledge of the runs limits the proofs, and not their conditions.

Package `internal/callbacks` closes a part of this gap. It reads how a library runs the functions
that it gets. A default run then reports three more real defects in tailscale: the probes in
`prober/derp.go` read `lastDERPMap` without its lock. A function that a library runs in only one
goroutine, such as a reconciler with one worker, gives no proof.

gotcha also uses the goroutines to show that a race is not possible, and then removes the finding; see
`internal/reach/phases.go`. This removed the wrong finding of moby in `(*logdriverFactory).list`: only `init`
functions change the map.

If the program makes only one object of a type, all the paths of fields to an object of this type lead to the same one; see
`nearest` in `internal/reach/instances.go`. This does not count for an object from a queue or a channel: possibly, only one
run has it at a time. This proves the two findings of tailscale in `cmd/k8s-nameserver`. An object of
which the program makes many, such as one for each container, still needs a name that leads from the run to the object.

gotcha also knows the names of the locks that the callers hold; see `claim.Locks`. Two runs with different locks are a
proof. A name has the fields of the struct that has the mutex, and the field. Before, many functions looked as if they
can return with a lock: `syscall.ForkLock` in the standard library, and types whose methods `Lock` and `Unlock` do nothing if the
user disables the lock, as in logrus. In moby, the number of functions that possibly return with a lock without a name went from 4310 to 1062.
The others often come from a transaction of bbolt, which really keeps its locks.

A package variable is the one object of its type if the program makes no other one. In minio, the 8 findings of `self-deadlock` about two
read locks thus name both runs: the goroutine that heals the other sites, and a request that adds or removes a site. They stay `likely`,
because both runs also wait for a channel or for other goroutines, and gotcha does not know if this gives an order.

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

The file `internal/eval/testdata/racefixes.json` describes each race.

### Bugs outside data races

`internal/eval/testdata/missedbugs.json` lists 118 corrected bugs of 89 public projects that no ledger names. Each entry describes the
code before the correction. The measurement of 2026-12-29 used bc27d2dc on that code. 11 bugs did not load. The first
measurement (85a4d309) found 4 bugs of the development half and the same 2 bugs of the closed half.

| Half | Found | Missed | Found by default |
| --- | --- | --- | --- |
| Development | 5 of 54 | 49 | 5 |
| Closed | 2 of 53 | 51 | 2 |
| All | 7 of 107 (7 %) | 100 | 7 |

All rules with `--confidence=unsupported` find no more of them. The file gives the reason of each miss of the development half. Do not
examine the misses of the closed half: it measures the effect of new rules. See [HISTORY.md](HISTORY.md#a-benchmark-of-bugs-outside-data-races)
for the method and its limits.

## Limits of the evidence

- **The benchmark is not independent.** Many of the 75 other races were studied
  during this work.
- **There is no independent set now.** On 2026-12-27, the misses of the 57 other races
  were examined to develop rules. Until there is a new set, no measurement shows the
  rate of a newer version on new code.
- **The last independent set was small.** It has 57 races, and only 3 of class `order`.
  It has only small fixes, so it does not represent all races.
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

### 0. Report less correct code on new projects

The frequent causes of wrong findings are corrected. The other ones are almost all different, and a correction
from one case helps almost no new project. Thus do not do one more round of such corrections.

- Correct each wrong `proven` finding. It is a bug, also if it is the only one of its kind.
- To measure a later version, use new projects. All projects of the four tests are known.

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
that no earlier version saw. Count the findings of the first run only. If more than 2 of
20 are in correct code, find the general cause or make the rule opt-in again.

Run the final version on more servers that have background goroutines. Review each
new finding until there are at least 20, from several projects. If the
background-goroutine check reports correct code that you cannot exclude, make it
opt-in.

### Make the opt-in rules more exact

Use `TestPrecision` for each change. It also runs the opt-in rules. Use `TestPrecisionOptIn` too for a change of
`unlocked-access-outlier`, `protected-data`, or `mixed-atomic-access`. Review each new finding and add it to
the opt-in ledger. Do not lose a real defect. Possible next steps:

- Use the whole-program proof of a private object also for `protected-data`.
- A helper of a constructor that lets the object escape through a call, such as
  `json.Decode(&store)` in moby, is not proven private.
- Report a `lock-order-inversion` in a default run if it is `proven`. First, find 20 such
  findings in other projects and review them.
- Prove a cycle of three or more locks. This needs a run for each lock.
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

# Proofs. The tests run small programs with the race detector.
go test -v ./internal/prooftest

# Precision. The script gets the projects at their reviewed commits.
internal/eval/testdata/corpus.sh /path/to/corpus
GOTCHA_CORPUS=/path/to/corpus go test -run 'TestPrecision$' -v -timeout 2h ./internal/eval

# Missed races. Use full clones of the repositories in racefixes.json.
GOTCHA_CORPUS=/path/to/repos go test -run TestRaceBench -v -timeout 110m ./internal/eval
```

Both tests need much disk space. If the disk becomes full, packages fail to load and
the benchmark reports "the analysis did not complete". This is not a defect in
gotcha.

For each change to a rule:

1. Run both tests.
2. Compare the old and new versions on projects that are not in the corpus.
3. Read the code of each finding that is new or lost.
4. If the change is for a rule with proofs, add a server to `TestProofsOccur`: one in which
   the defect occurs, or one in which it cannot occur. For a defect that needs only one run, add
   the program to `pathCases` and `repairs`. The tests then write its variants.
5. Do not use a name that the author of the code selected as evidence. `analyzertest.Run` analyzes each test
   program again with names that have no meaning, and each finding of a default run must stay. If a finding needs
   such a name, call `claim.Finding.Guess`. It is then `unsupported`.

### Measure the practical effect

A correct finding can have no practical effect. An example is a file that stays open in a process that ends
at once. The evaluation thus keeps two questions separate: is the finding correct, and does the defect have a
practical effect? It counts each finding in one of these columns, for each rule and confidence:

| Column | Ledger | Verdict file | Meaning |
| --- | --- | --- | --- |
| practical | `"effect": "practical"` | `real` | Correct, with a practical effect |
| no effect | `"effect": "none"` | `minor` | Correct, without a practical effect |
| effect unknown | no `effect` | `correct` | Correct, but the review does not tell the effect |
| wrong | `"wrong": true` | `wrong` | No real run has the defect |
| unsure | not possible | `unsure` | The reader could not decide if the finding is correct |
| unjudged | no entry | no line | Nobody read the finding |

The shares are parts of the judged findings. If some answers are not known, a share is a range, for example
"10.0% to 95.0%". The range shows what the missing answers can change. It is not a statistical interval.

**Reviewed projects.** `TestPrecision` and `TestPrecisionOptIn` log the table. The entries from before this
field have no `effect`. Add it only after a new look at the code, and not from the text in `why`.

**New projects.** `TestReviewEffect` reads the findings and the verdicts from files. It does not run gotcha.

1. Run gotcha on each project, and add the name of the project to its findings:

   ```sh
   gotcha --config= --format=json --out=report.json ./...
   jq -c --arg project NAME '.findings[] + {project: $project}' report.json >> all.jsonl
   ```

2. Give each finding that you select for the review a number in `no`. Keep the other findings in the file,
   without a number. The table then shows them as unjudged. This command selects all findings:

   ```sh
   jq -s 'to_entries | map(.value + {no: (.key + 1)})' all.jsonl > findings.json
   ```

3. Read the code of each selected finding. Do not show the confidence to the reader. Write one line for each
   finding, with tabs between the columns:

   | Column | Content |
   | --- | --- |
   | 1 | The number of the finding. Zeros at the start are permitted |
   | 2 | The verdict, as in the table above |
   | 3, optional | Is the run possible exactly as gotcha describes it? `yes`, `no`, or `unsure`. An empty or omitted column means that there is no answer |
   | Others, optional | Free text, for example the reason. The test ignores them |

   If two readers judge a finding, give only the final verdict to the test.
4. Log the table. `GOTCHA_REVIEW_VERDICTS` can name more than one file, with `:` between them:

   ```sh
   GOTCHA_REVIEW_FINDINGS=/path/findings.json GOTCHA_REVIEW_VERDICTS=/path/a.tsv:/path/b.tsv \
     go test -count=1 -run 'TestReviewEffect$' -v ./internal/eval
   ```

The test always logs the table, but it fails if the files have one of these errors:

| Error | Effect on the table |
| --- | --- |
| No number in column 1, or no known verdict in column 2 | The line does not count, so its finding is unjudged |
| A different value in column 3, for example `No` | The verdict counts, and the answer about the run does not |
| A second line for a number | Only the first line counts |
| Two findings with one number | The verdict counts for the first finding, and the other one is unjudged |
| A number that no finding has | The verdict does not count |

An empty line is not an error. If `GOTCHA_REVIEW_VERDICTS` is empty or not set, all findings are unjudged, and
the test does not fail. Use this to see the number of findings before the review. The test stops without a
table if it cannot read a file.

The test also logs each `proven` finding with `no` in column 3, if its verdict is not `wrong`. Its described
run is not possible, so the proof is wrong. This does not tell if the finding is correct: the code can have the
defect in a different run, and with the verdict `unsure`, this is not known. The table counts only the
verdict, so it does not count these findings as wrong. `unsure` or no answer in column 3 gives no such line.

The table has no weights and no intervals. If the selection has a limit for each project or rule, the shares
of the judged findings are not the shares of all findings. Keep the review files out of the repository.

### Last independent measurement

`TestRaceHoldout` measures gotcha on 57 race fixes. They were independent until
2026-12-27. Then their misses were examined to find the most frequent causes. From now
on, they are a development set. A result of a version after f4f129a6 is not independent,
so do not record it here. The table has the results of f4f129a6, before any change that
used the misses. An independent measurement needs a new set.

The file `internal/eval/testdata/holdout.json` lists 57 race fixes from 20 repositories.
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
| `guard` | 3 of 25 | 9 of 25 |
| `none` | 0 of 22 | 0 of 22 |
| `escape` | 0 of 7 | 3 of 7 |
| `order` | 0 of 3 | 0 of 3 |
| All | 3 of 57 | 12 of 57 |

The fix removes the report in all cases but one. The read of protected elements without
a lock added one race of class `guard`. The rules `pool-put-after-failed-request`,
`write-through-shallow-copy`, and `append-to-package-slice` added none.

Do not use the misses of a new independent set to develop rules. Do not change the
class or the lines of a case after a measurement.

```sh
mkdir -p /tmp/gotcha-eval
jq -r '.repos | to_entries[] | "\(.value) \(.key)"' internal/eval/testdata/holdout.json |
  while read -r url name; do
    git clone --filter=blob:none --no-checkout "$url" "/tmp/gotcha-eval/$name"
  done
GOTCHA_HOLDOUT=/tmp/gotcha-eval go test -count=1 -run '^TestRaceHoldout$' -v -timeout 2h ./internal/eval
```

The test runs default and extended race benchmark selections separately,
without test files. Each run checks the parent and fixed revision at the
recorded lines. It counts each matching race or guard rule once per case,
including matches through conflict evidence. A hit is a candidate for review. A report that remains
after a fix may be another defect. Missing repositories and analysis errors
fail the test.
