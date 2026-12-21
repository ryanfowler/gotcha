# Status and next tasks

Date: 2026-12-21.

The current goal is to find more real data races, and to keep reports of correct
code near zero.

## Summary

- gotcha is precise. In the reviewed projects, 4 of 148 default findings are in
  correct code.
- gotcha misses most races in code that it was not developed on. It finds 11 of
  the 75 benchmark races outside the development set (15%).

## Measurements

| Measurement | Result |
| --- | --- |
| Benchmark races found, all | 32 of 106 |
| Benchmark races found, development set (the first 31) | 21 of 31 |
| Benchmark races found, other races | 11 of 75 |
| Default findings in the reviewed projects | 148 |
| Of these, in correct code | 4 |

The two tests use different rules. The benchmark (`TestRaceBench`) also runs three
opt-in rules: `protected-data`, `mixed-atomic-access`, and
`unlocked-access-outlier`. The precision test (`TestPrecision`) runs only the
default rules. Thus a default run can find fewer races than the benchmark shows,
and the precision result does not apply to the opt-in rules.

The opt-in rules find 22 of the 32 races in `racefixes.json` that have a `found`
rule. The default rules find 10.

### Opt-in rules

`TestPrecisionOptIn` measures the five opt-in rules on 15 corpus projects. The
file `cmd/gotcha/testdata/precision_optin.json` records the review of each
finding. The 2 findings whose review was not certain count as correct code.

| Rule | Findings | Real defects |
| --- | --- | --- |
| `protected-data` | 26 | 8 |
| `unlocked-access-outlier` | 74 | 18 |
| `mixed-atomic-access` | 8 | 0 |
| `lock-order-inversion` | 0 | 0 |
| `lazy-init-race` | 0 | 0 |

The counts are of distinct ledger entries. Thus about 3 of 4 opt-in findings are
in correct code. The opt-in rules are not ready to become defaults.

The precision of `protected-data` depends on the check that makes the finding.
`TestPrecisionOptIn` logs the check of each finding and these totals:

| Check | Findings | Real defects |
| --- | --- | --- |
| After release: code reads a reference under the lock and uses it later | 10 | 4 |
| Wrong lock: the access holds a different lock | 6 | 1 |
| No lock: the access holds no lock | 9 | 2 |
| Handout: a writer changes an object that a function returned | 1 | 1 |

These totals apply only when all the opt-in rules run. Only one rule
reports each place, and the outlier rule runs first. If `protected-data` runs alone, it
also reports `(*RaftLock).Unlock` and `handleTidyLeases` in vault, and `MapResponse` in
tailscale. The no-lock check makes all three findings. The opt-in ledger contains
them as outlier findings.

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

One more change corrects a defect. The locks module took each file of a cgo package
for generated code, so `protected-data` and the outlier rule did not report it.
This added 4 `protected-data` findings in go-sqlite3. All are correct code under
the `database/sql` driver contract.

### Default findings in correct code

The default ledger marks 4 findings as wrong:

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

### The races that gotcha misses

This table contains only the 75 races outside the development set.

| Class | Found | Missed | What the code does wrong |
| --- | --- | --- | --- |
| `escape` | 1 of 19 | 18 | It gets shared data correctly, and then uses it without protection |
| `guard` | 8 of 26 | 18 | It does not hold the lock that protects the data in other places |
| `none` | 2 of 18 | 16 | Nothing protects the data |
| `append` | 0 of 5 | 5 | `append` writes into a buffer that other code shares |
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
benchmark now expects 32.

## Limits of the evidence

- **The benchmark is not independent.** Many of the 75 other races were studied
  during this work. The real rate on new code can be lower than 15%.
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

### 1. Build an independent benchmark

Collect race fixes from projects that are not in `racefixes.json` or
`precision.json`. Classify each race before you run gotcha on it. Aim for at least 50
races.

Keep this set separate, and use it only to measure. Do not read its missed races
to develop a rule. Report the result for the default rules and for the benchmark
rules.

This task comes before new rules, because the current benchmark cannot show
whether a new rule helps on new code.

### 2. Find more `guard` races

This class is the best place to start. gotcha already finds 8 of 26, and the code
itself shows which lock is necessary.

First, record why gotcha misses each of the 18 races. Then correct the most common
cause. One known cause is data that the lock of an outer struct protects.

Do not bring back the wider rule that lets one run of the code race with itself. It
found one more race (tailscale `cae6edf485`), but it also reported correct code in
badger, where all writes stop first.

### 3. Find `escape` races

This class has the most misses, but it needs new analysis. Start with the narrow
patterns that occur more than once in the benchmark:

- A buffer goes back to a pool while the HTTP transport can still read it
  (VictoriaMetrics `ad0b71699c` and `7ba71f7f65`).
- A function logs an object after it adds the object to the queue of another
  goroutine (kubernetes `c098c6272c` and `d952a85cb8`).
- A function changes a cached or shared object in place (kubernetes `317c96a062`,
  `3532789fdb`, and `55ec09d377`).

Make each new check opt-in until it has enough reviewed findings.

### 4. Get more evidence for the new defaults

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
- For `mixed-atomic-access`, tell the objects of one type apart, as for the private
  `Tx.stats` and the shared `DB.stats` in bbolt.

### Later

- Find `append` races that go through function arguments (5 missed).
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

TestRaceHoldout is a small pilot. Its six fixes, from two repositories, are too few to estimate
recall. Grow the set toward 50 fixes from independent projects. Freeze each
classification and both conflicting accesses in both revisions before
measuring. The pilot uses small fixes selected by inspecting commits that
mention data races in projects outside both ledgers. Independence is by
repository. The NATS client shares an organization with nats-server. Do not use the
misses to develop rules.

```sh
mkdir -p /tmp/gotcha-eval
git clone --no-checkout https://github.com/nats-io/nats.go /tmp/gotcha-eval/nats.go
git clone --no-checkout https://github.com/open-telemetry/opentelemetry-go /tmp/gotcha-eval/opentelemetry-go
GOTCHA_HOLDOUT=/tmp/gotcha-eval go test -count=1 -run '^TestRaceHoldout$' -v -timeout 20m ./cmd/gotcha
```

The test runs default and extended race benchmark selections separately,
without test files. Each run checks the parent and fixed revision at the
recorded lines. It counts each matching race or guard rule once per case,
including matches through conflict evidence. A hit is a candidate for review. A report that remains
after a fix may be another defect. Missing repositories and analysis errors
fail the test.
