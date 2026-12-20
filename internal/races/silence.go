package races

import (
	"encoding/json"
	"fmt"
	"go/token"
	"os"

	"golang.org/x/tools/go/ssa"
)

// This file measures where the analysis stays silent. The numbers tell
// which rule to improve; they do not change a report.
//
// Set the environment variable GOTCHA_RACES_STATS to a file name. Each
// package then appends one line of JSON to that file; see Stats.

// silence is the reason why two accesses that use the same memory are
// not a finding.
type silence uint8

const (
	racy silence = iota
	// silentLock: the two goroutines hold a common lock.
	silentLock
	// silentClaim: at most one of the goroutines makes the access.
	silentClaim
	// silentJoin: the code that starts later waits for an event that
	// the first goroutine signals after its access, such as its end.
	silentJoin
	// silentWait: the access of a goroutine comes after a wait for an
	// event that the other code signals after its own access.
	silentWait
	// silentReturn: a return statement reads the variable and waits.
	silentReturn
	// silentSplit: a value divides the work between the goroutines.
	silentSplit
	// silentOneCall: one call starts both goroutines. The check of the
	// callee decides.
	silentOneCall
	// silentReported: the memory already has a finding.
	silentReported
)

var silenceNames = [...]string{
	racy: "racy", silentLock: "lock", silentClaim: "claim", silentJoin: "join", silentWait: "wait",
	silentReturn: "return", silentSplit: "split", silentOneCall: "one-call", silentReported: "reported",
}

// Stats is what one package appends to the file of GOTCHA_RACES_STATS.
type Stats struct {
	Package string `json:"package"`
	// Pairs counts the pairs of accesses that use the same memory, one
	// in each of two goroutines, by the result of the check for a data
	// race. The key "racy" counts the pairs that are a finding. Each
	// other key is a reason for silence. A pair counts once, also if
	// several functions see it; "racy" wins over a reason for silence.
	// The checks of sync.WaitGroup calls are not part of the count.
	Pairs map[string]int `json:"pairs"`
	// Conditional counts the accesses that a caller dropped because
	// they depend on the state of the program.
	Conditional int `json:"conditional"`
	// UnknownGo counts the go statements whose function is not known.
	UnknownGo int `json:"unknownGo"`
	// InterfaceCalls and FuncValueCalls count the calls whose callee is
	// not known, in the functions that the analysis follows.
	InterfaceCalls int `json:"interfaceCalls"`
	FuncValueCalls int `json:"funcValueCalls"`
	// TruncatedAccesses, TruncatedSpawns, and TruncatedFacts count where
	// summary or fact size bounds omitted evidence. RefinedSummaries counts
	// truncated starter summaries re-analyzed with a larger budget.
	TruncatedAccesses int `json:"truncatedAccesses,omitempty"`
	TruncatedSpawns   int `json:"truncatedSpawns,omitempty"`
	TruncatedFacts    int `json:"truncatedFacts,omitempty"`
	RefinedSummaries  int `json:"refinedSummaries,omitempty"`
}

// meter collects the numbers of Stats for one package. A nil meter
// collects nothing.
type meter struct {
	guarded            map[token.Pos]bool
	pairs              map[pairKey]silence
	conditional        map[token.Pos]bool
	unknownGo          map[token.Pos]bool
	interfaces         map[token.Pos]bool
	funcValues         map[token.Pos]bool
	truncatedAccesses  map[token.Pos]bool
	truncatedSpawns    map[token.Pos]bool
	truncatedFacts     map[token.Pos]bool
	refinedSummaries   map[token.Pos]bool
	recoveredAccesses  map[token.Pos]bool
	unresolvedAccesses map[token.Pos]bool
	recoveredSpawns    map[token.Pos]bool
	unresolvedSpawns   map[token.Pos]bool
}

// newMeter returns a meter if the measurement is on, and nil if not.
// A package that the analysis reads only for its facts has no reports to
// measure.
func newMeter(cfg Config) *meter {
	if cfg.FactsOnly || cfg.Trace == nil && os.Getenv("GOTCHA_RACES_STATS") == "" {
		return nil
	}
	return &meter{
		guarded:            make(map[token.Pos]bool),
		pairs:              make(map[pairKey]silence),
		conditional:        make(map[token.Pos]bool),
		unknownGo:          make(map[token.Pos]bool),
		interfaces:         make(map[token.Pos]bool),
		funcValues:         make(map[token.Pos]bool),
		truncatedAccesses:  make(map[token.Pos]bool),
		truncatedSpawns:    make(map[token.Pos]bool),
		truncatedFacts:     make(map[token.Pos]bool),
		refinedSummaries:   make(map[token.Pos]bool),
		recoveredAccesses:  make(map[token.Pos]bool),
		unresolvedAccesses: make(map[token.Pos]bool),
		recoveredSpawns:    make(map[token.Pos]bool),
		unresolvedSpawns:   make(map[token.Pos]bool),
	}
}

// pairKey identifies two accesses for each function that sees them. One
// position can make several accesses, such as a call; the paths and the
// kinds tell them apart.
type pairKey struct {
	first, second           token.Pos
	firstPath, secondPath   string
	use                     use
	firstWrite, secondWrite bool
}

// pair records the result of the check of two accesses.
func (m *meter) pair(x, y access, why silence) {
	if m == nil {
		return
	}
	if y.pos < x.pos {
		x, y = y, x
	}
	key := pairKey{x.pos, y.pos, x.loc.Path, y.loc.Path, x.use, x.write, y.write}
	if old, seen := m.pairs[key]; !seen || why == racy || old == silentReported {
		m.pairs[key] = why
	}
}

// dropped records an access that a caller does not get.
func (m *meter) dropped(a access) {
	if m != nil {
		m.conditional[a.pos] = true
	}
}

func (m *meter) truncatedAccess(pos token.Pos) {
	if m != nil && pos.IsValid() {
		m.truncatedAccesses[pos] = true
	}
}

func (m *meter) truncatedSpawn(pos token.Pos) {
	if m != nil && pos.IsValid() {
		m.truncatedSpawns[pos] = true
	}
}

func (m *meter) truncatedFact(pos token.Pos) {
	if m != nil && pos.IsValid() {
		m.truncatedFacts[pos] = true
	}
}

func (m *meter) refined(pos token.Pos) {
	if m != nil && pos.IsValid() {
		m.refinedSummaries[pos] = true
	}
}

func (m *meter) resolveAccessTruncation(positions []token.Pos, recovered bool) {
	if m == nil {
		return
	}
	for _, pos := range positions {
		if !pos.IsValid() {
			continue
		}
		if recovered {
			m.recoveredAccesses[pos] = true
		} else {
			m.unresolvedAccesses[pos] = true
		}
	}
}

func (m *meter) resolveSpawnTruncation(positions []token.Pos, recovered bool) {
	if m == nil {
		return
	}
	for _, pos := range positions {
		if !pos.IsValid() {
			continue
		}
		if recovered {
			m.recoveredSpawns[pos] = true
		} else {
			m.unresolvedSpawns[pos] = true
		}
	}
}

// unknownCall records a call whose callee is not known.
func (m *meter) unknownCall(call ssa.CallInstruction, isGo bool) {
	if m == nil {
		return
	}
	common := call.Common()
	switch common.Value.(type) {
	case *ssa.Function, *ssa.MakeClosure, *ssa.Builtin:
		if !common.IsInvoke() {
			return // a function of another package
		}
	}
	switch {
	case isGo:
		m.unknownGo[call.Pos()] = true
	case common.IsInvoke():
		m.interfaces[call.Pos()] = true
	default:
		m.funcValues[call.Pos()] = true
	}
}

// write appends the numbers of the package to the file. A failure must
// not change the result of the analysis: write only tells the user.
func (m *meter) write(pkg string) {
	if m == nil {
		return
	}
	if os.Getenv("GOTCHA_RACES_STATS") == "" {
		return
	}
	if err := m.append(pkg); err != nil {
		fmt.Fprintf(os.Stderr, "gotcha: GOTCHA_RACES_STATS: %v\n", err)
	}
}

func (m *meter) append(pkg string) error {
	stats := Stats{
		Package:           pkg,
		Pairs:             make(map[string]int),
		Conditional:       len(m.conditional),
		UnknownGo:         len(m.unknownGo),
		InterfaceCalls:    len(m.interfaces),
		FuncValueCalls:    len(m.funcValues),
		TruncatedAccesses: len(m.truncatedAccesses),
		TruncatedSpawns:   len(m.truncatedSpawns),
		TruncatedFacts:    len(m.truncatedFacts),
		RefinedSummaries:  len(m.refinedSummaries),
	}
	for _, why := range m.pairs {
		stats.Pairs[silenceNames[why]]++
	}
	line, err := json.Marshal(stats)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(os.Getenv("GOTCHA_RACES_STATS"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	// One write call keeps the line whole when packages finish at the
	// same time.
	_, err = f.Write(append(line, '\n'))
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}
