package races

import (
	"fmt"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// Trace collects the decisions at one source line across package workers.
type Trace struct {
	file     string
	info     os.FileInfo
	analyzed bool
	general  bool
	matches  sync.Map
	line     int
	mu       sync.Mutex
	entries  map[string]string // formatted line -> reason
}

func NewTrace(at string) (*Trace, error) {
	return NewTraceWithFlag("-explain-race", at)
}

func NewTraceWithFlag(flagName, at string) (*Trace, error) {
	i := strings.LastIndexByte(at, ':')
	if i > 0 {
		if line, err := strconv.Atoi(at[i+1:]); err == nil && line > 0 {
			file, err := filepath.Abs(at[:i])
			if err != nil {
				return nil, err
			}
			info, err := os.Stat(file)
			if err != nil {
				return nil, err
			}
			if info.IsDir() {
				return nil, fmt.Errorf("%s is a directory", file)
			}
			return &Trace{
				file:    file,
				info:    info,
				general: flagName == "-explain",
				line:    line,
				entries: make(map[string]string),
			}, nil
		}
	}
	return nil, fmt.Errorf("%s expects file:line, got %q", flagName, at)
}

// Category constants name why an analysis did not report a defect at a traced line.
const (
	CategoryDispatch       = "dispatch"
	CategoryAlias          = "alias"
	CategoryBranch         = "branch"
	CategoryLifetime       = "lifetime"
	CategoryOwnership      = "ownership"
	CategorySync           = "synchronization"
	CategorySummaryLimits  = "summary-limits"
	CategoryMissingFacts   = "missing-facts"
	CategoryMissingEffects = "missing-effects"
)

// ClassifyReason maps a recorded trace reason (without the leading file:line
// prefix) to a miss-classification category, or "" if the reason represents a
// reported finding or an unclassified note.
func ClassifyReason(reason string) string {
	switch {
	case strings.Contains(reason, "unresolved goroutine target"),
		strings.Contains(reason, "unresolved interface call"),
		strings.Contains(reason, "unresolved function value"):
		return CategoryDispatch
	case strings.Contains(reason, "conditional access omitted"),
		strings.Contains(reason, "guard is false or cannot be resolved"),
		strings.Contains(reason, "constructor invariant:"),
		strings.Contains(reason, "no proven feasible success path"):
		return CategoryBranch
	case strings.Contains(reason, "ownership handed to unknown use"),
		strings.Contains(reason, "every feasible path releases or transfers ownership"),
		strings.Contains(reason, "deferred release registered"):
		return CategoryOwnership
	case strings.Contains(reason, "analysis assumes the return waits"),
		strings.Contains(reason, "analysis assumes an order or no overlap"),
		strings.Contains(reason, "private or init-only"),
		strings.Contains(reason, "detached or caller-owned"),
		strings.Contains(reason, "reference removed from container"):
		return CategoryLifetime
	case strings.Contains(reason, "possible common lock"),
		strings.Contains(reason, "access follows a wait for a signal"),
		strings.Contains(reason, "only one goroutine can claim"),
		strings.Contains(reason, "preceding signal"),
		strings.Contains(reason, "ordered by wait before access"),
		strings.Contains(reason, "local unknown lock held"),
		strings.Contains(reason, "silent (holds "),
		strings.Contains(reason, "silent (may hold "):
		return CategorySync
	case strings.Contains(reason, "goroutines work on separate values"):
		return CategoryAlias
	case strings.Contains(reason, "summary truncated"),
		strings.Contains(reason, "path-state budget exceeded"):
		return CategorySummaryLimits
	case strings.Contains(reason, "imported package fact was truncated"),
		strings.Contains(reason, "file not analyzed"):
		return CategoryMissingFacts
	case strings.Contains(reason, "no goroutine race decision recorded"),
		strings.Contains(reason, "no analysis decision recorded"):
		return CategoryMissingEffects
	}
	return ""
}

// AggregateSuppressions groups recorded trace reasons by rule prefix (or
// "goroutine-race" when unprefixed) and miss-classification category.
func AggregateSuppressions(reasons []string) map[string]map[string]int {
	out := make(map[string]map[string]int)
	for _, r := range reasons {
		cat := ClassifyReason(r)
		if cat == "" {
			continue
		}
		rule := "goroutine-race"
		if prefix, _, ok := strings.Cut(r, ":"); ok && !strings.ContainsAny(prefix, " \t") {
			rule = prefix
		}
		if out[rule] == nil {
			out[rule] = make(map[string]int)
		}
		out[rule][cat]++
	}
	return out
}

// Categories returns the sorted, deduplicated miss categories observed in this trace.
func (t *Trace) Categories() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.analyzed && len(t.entries) == 0 {
		return []string{CategoryMissingFacts}
	}
	if len(t.entries) == 0 {
		return []string{CategoryMissingEffects}
	}
	cats := make(map[string]bool)
	for _, reason := range t.entries {
		if cat := ClassifyReason(reason); cat != "" {
			cats[cat] = true
		}
	}
	return slices.Sorted(maps.Keys(cats))
}

func (t *Trace) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.analyzed && len(t.entries) == 0 {
		return t.file + ": file not analyzed"
	}
	if len(t.entries) == 0 {
		if t.general {
			return fmt.Sprintf("%s:%d: no analysis decision recorded", t.file, t.line)
		}
		return fmt.Sprintf("%s:%d: no goroutine race decision recorded", t.file, t.line)
	}
	return strings.Join(slices.Sorted(maps.Keys(t.entries)), "\n")
}

var reasons = [...]string{
	racy:           "potential race before report filters",
	silentLock:     "possible common lock",
	silentClaim:    "only one goroutine can claim the access",
	silentJoin:     "analysis assumes an order or no overlap",
	silentWait:     "access follows a wait for a signal",
	silentReturn:   "analysis assumes the return waits for the goroutine",
	silentSplit:    "goroutines work on separate values",
	silentOneCall:  "checked in the callee",
	silentReported: "already reported for this memory",
}

func (t *Trace) collect(fs *token.FileSet, m *meter) {
	if t == nil || m == nil {
		return
	}
	record := func(at, other token.Pos, why string) {
		p := fs.Position(at)
		if p.Line != t.line || !t.sameFile(p.Filename) {
			return
		}
		msg := p.String() + ": " + why
		if other.IsValid() {
			msg += " (other access at " + fs.Position(other).String() + ")"
		}
		t.mu.Lock()
		t.entries[msg] = why
		t.mu.Unlock()
	}
	for key, why := range m.pairs {
		record(key.first, key.second, reasons[why])
		record(key.second, key.first, reasons[why])
	}
	for p := range m.conditional {
		record(p, 0, "conditional access omitted from caller summary")
	}
	for p := range m.unknownGo {
		record(p, 0, "unresolved goroutine target")
	}
	for p := range m.interfaces {
		record(p, 0, "unresolved interface call")
	}
	for p := range m.funcValues {
		record(p, 0, "unresolved function value")
	}
	for p := range m.guarded {
		record(p, 0, "guard is false or cannot be resolved at launch")
	}
	for p := range m.truncatedAccesses {
		if m.recoveredAccesses[p] && !m.unresolvedAccesses[p] {
			record(p, 0, "summary refined after access limit reached")
		} else {
			record(p, 0, "summary truncated: access limit reached")
		}
	}
	for p := range m.truncatedSpawns {
		if m.recoveredSpawns[p] && !m.unresolvedSpawns[p] {
			record(p, 0, "summary refined after goroutine spawn limit reached")
		} else {
			record(p, 0, "summary truncated: goroutine spawn limit reached")
		}
	}
	for p := range m.truncatedFacts {
		record(p, 0, "imported package fact was truncated")
	}
}

func (t *Trace) sameFile(name string) bool {
	if name == t.file {
		return true
	}
	if hit, ok := t.matches.Load(name); ok {
		return hit.(bool)
	}
	info, err := os.Stat(name)
	hit := err == nil && os.SameFile(t.info, info)
	t.matches.Store(name, hit)
	return hit
}

// MarkFile records that file name was analyzed by a module.
func (t *Trace) MarkFile(name string) {
	if t != nil {
		t.markFile(name)
	}
}

func (t *Trace) markFile(name string) {
	if t.sameFile(name) {
		t.mu.Lock()
		t.analyzed = true
		t.mu.Unlock()
	}
}

// Record adds a decision from another check at the requested source line.
func (t *Trace) Record(p token.Position, reason string) {
	if p.Line == t.line && t.sameFile(p.Filename) {
		t.mu.Lock()
		t.entries[p.String()+": "+reason] = reason
		t.mu.Unlock()
	}
}
