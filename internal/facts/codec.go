package facts

import (
	"bytes"
	"cmp"
	"encoding/gob"
	"go/types"
	"slices"

	"golang.org/x/tools/go/analysis"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// ExportLockSummary attaches s to fn as an object fact. The summary is
// normalized first. An empty summary is not exported: an absent fact and
// an empty fact mean the same thing, and a smaller fact set keeps the
// driver fast.
//
// The call does nothing if fn is nil or belongs to another package,
// because the analysis framework panics on such an export.
func ExportLockSummary(pass *analysis.Pass, fn *types.Func, s *LockSummary) {
	if !exportable(pass, fn) || s == nil {
		return
	}
	s.Normalize()
	if s.IsZero() {
		return
	}
	pass.ExportObjectFact(fn, s)
}

// ImportLockSummary returns the summary of fn, if a fact exists for it.
func ImportLockSummary(pass *analysis.Pass, fn *types.Func) (*LockSummary, bool) {
	if fn == nil {
		return nil, false
	}
	s := new(LockSummary)
	if !pass.ImportObjectFact(fn.Origin(), s) {
		return nil, false
	}
	return s, true
}

// ExportUnsafeSummary attaches s to fn as an object fact. It follows the
// same rules as ExportLockSummary.
func ExportUnsafeSummary(pass *analysis.Pass, fn *types.Func, s *UnsafeSummary) {
	if !exportable(pass, fn) || s == nil {
		return
	}
	s.Normalize()
	if s.IsZero() {
		return
	}
	pass.ExportObjectFact(fn, s)
}

// ImportUnsafeSummary returns the summary of fn, if a fact exists for it.
func ImportUnsafeSummary(pass *analysis.Pass, fn *types.Func) (*UnsafeSummary, bool) {
	if fn == nil {
		return nil, false
	}
	s := new(UnsafeSummary)
	if !pass.ImportObjectFact(fn.Origin(), s) {
		return nil, false
	}
	return s, true
}

func exportable(pass *analysis.Pass, fn *types.Func) bool {
	return fn != nil && fn.Pkg() == pass.Pkg && fn.Origin() == fn
}

// Normalize puts the summary into canonical form: every list is sorted and
// has no duplicates, and empty lists are nil. Two summaries with the same
// meaning then encode to the same bytes, which keeps fact files
// deterministic.
//
// If one lock appears with two modes, the list keeps the mode that is safe
// for the reader. A list of held locks keeps the weaker mode: the reader
// may rely only on what holds in every case. RequiredLocks keeps the
// stronger mode: a caller must satisfy every requirement.
func (s *LockSummary) Normalize() {
	s.Acquires = normalizeTransitions(s.Acquires, weakest)
	s.Releases = normalizeTransitions(s.Releases, weakest)
	slices.SortFunc(s.Uncertain, func(a, b LockEffect) int {
		return cmp.Or(CompareLockKeys(a.Lock, b.Lock), cmp.Compare(a.Bits, b.Bits), cmp.Compare(a.Mode, b.Mode))
	})
	s.Uncertain = slices.Compact(s.Uncertain)
	if len(s.Uncertain) == 0 {
		s.Uncertain = nil
	}
	s.RequiredLocks = normalizeTransitions(s.RequiredLocks, strongest)
	s.WrapperLocks = normalizeTransitions(s.WrapperLocks, weakest)
	if !s.IsLockWrapper {
		s.WrapperParam, s.WrapperLocks = 0, nil
	}
	for i := range s.FieldTouches {
		s.FieldTouches[i].normalize()
	}
	slices.SortFunc(s.FieldTouches, compareTouches)
	s.FieldTouches = slices.CompactFunc(s.FieldTouches, func(a, b FieldTouch) bool {
		return compareTouches(a, b) == 0
	})
	if len(s.FieldTouches) == 0 {
		s.FieldTouches = nil
	}
	slices.SortFunc(s.ReturnedAliases, compareReturnAliases)
	s.ReturnedAliases = slices.Compact(s.ReturnedAliases)
	if len(s.ReturnedAliases) == 0 {
		s.ReturnedAliases = nil
	}
}

func cmpBool(a, b bool) int {
	if a == b {
		return 0
	}
	if !a {
		return -1
	}
	return 1
}

func compareReturnAliases(a, b ReturnAlias) int {
	return cmp.Or(
		cmp.Compare(a.ResultIdx, b.ResultIdx),
		cmp.Compare(a.ParamIdx, b.ParamIdx),
		cmp.Compare(a.FieldPath, b.FieldPath),
		cmp.Compare(a.Datum, b.Datum),
		cmp.Compare(a.GuardLock, b.GuardLock),
		cmpBool(a.Mutated, b.Mutated),
		cmpBool(a.Shallow, b.Shallow),
	)
}

// IsZero reports whether the summary carries no information.
func (s *LockSummary) IsZero() bool {
	return len(s.Acquires) == 0 && len(s.Releases) == 0 && len(s.Uncertain) == 0 &&
		len(s.RequiredLocks) == 0 && len(s.FieldTouches) == 0 &&
		len(s.ReturnedAliases) == 0 &&
		!s.UnknownAcquired && !s.UnknownReleased &&
		!s.IsLockWrapper && !s.ReturnsFresh && !s.MaybeFresh && !s.MutatesRecv && !s.MutatesChanOrWhole && !s.Opaque
}

// Normalize sorts and deduplicates the index lists, and makes the two
// booleans agree with their lists.
func (s *UnsafeSummary) Normalize() {
	for _, list := range []*[]int{&s.DerivedResults, &s.ReadOnlyResults, &s.ForeignResults, &s.MutatesByteSliceParam} {
		slices.Sort(*list)
		*list = slices.Compact(*list)
		if len(*list) == 0 {
			*list = nil
		}
	}
	// A summary that only sets a boolean is about the first result.
	if s.ReturnsDerivedUintptr && s.DerivedResults == nil {
		s.DerivedResults = []int{0}
	}
	if s.ReturnsReadOnlyBytes && s.ReadOnlyResults == nil {
		s.ReadOnlyResults = []int{0}
	}
	s.ReturnsDerivedUintptr = s.DerivedResults != nil
	s.ReturnsReadOnlyBytes = s.ReadOnlyResults != nil
}

// IsZero reports whether the summary carries no information.
func (s *UnsafeSummary) IsZero() bool {
	return !s.ReturnsDerivedUintptr && !s.ReturnsReadOnlyBytes &&
		len(s.DerivedResults) == 0 && len(s.ReadOnlyResults) == 0 && len(s.ForeignResults) == 0 &&
		len(s.MutatesByteSliceParam) == 0 && !s.Opaque
}

// normalize sorts the held locks, keeps the modes parallel, and merges
// duplicate locks into the weaker mode. HeldLocks and HeldModes must have
// the same length; a lock without a mode is dropped, because a missing
// mode is not evidence that the lock is held.
func (t *FieldTouch) normalize() {
	n := min(len(t.HeldLocks), len(t.HeldModes))
	held := make([]LockTransition, n)
	for i := range n {
		held[i] = LockTransition{Lock: t.HeldLocks[i], Mode: t.HeldModes[i]}
	}
	held = normalizeTransitions(held, weakest)
	t.HeldLocks, t.HeldModes = nil, nil
	for _, h := range held {
		t.HeldLocks = append(t.HeldLocks, h.Lock)
		t.HeldModes = append(t.HeldModes, h.Mode)
	}
}

// modeChoice selects which mode survives when a lock appears twice.
type modeChoice bool

const (
	weakest   modeChoice = false
	strongest modeChoice = true
)

// normalizeTransitions sorts ts by lock key and keeps one entry per lock.
func normalizeTransitions(ts []LockTransition, keep modeChoice) []LockTransition {
	if len(ts) == 0 {
		return nil
	}
	slices.SortFunc(ts, func(a, b LockTransition) int {
		if c := CompareLockKeys(a.Lock, b.Lock); c != 0 {
			return c
		}
		// Put the surviving mode first: CompactFunc keeps the first entry.
		if keep == strongest {
			return cmp.Compare(b.Mode, a.Mode)
		}
		return cmp.Compare(a.Mode, b.Mode)
	})
	return slices.CompactFunc(ts, func(a, b LockTransition) bool { return a.Lock == b.Lock })
}

// CompareLockKeys orders lock keys for deterministic output.
func CompareLockKeys(a, b engine.LockKey) int {
	return cmp.Or(
		cmp.Compare(a.Origin, b.Origin),
		cmp.Compare(a.ParamIdx, b.ParamIdx),
		cmp.Compare(a.PkgPath, b.PkgPath),
		cmp.Compare(a.Symbol, b.Symbol),
		cmp.Compare(a.FieldPath, b.FieldPath),
	)
}

// compareTouches is a total order over normalized touches: it returns 0
// only for touches that are equal in every field.
func compareTouches(a, b FieldTouch) int {
	return cmp.Or(
		cmp.Compare(a.File, b.File),
		cmp.Compare(a.PosOffset, b.PosOffset),
		cmp.Compare(a.Field.PkgPath, b.Field.PkgPath),
		cmp.Compare(a.Field.TypeName, b.Field.TypeName),
		cmp.Compare(a.Field.FieldName, b.Field.FieldName),
		cmp.Compare(a.Kind, b.Kind),
		slices.CompareFunc(a.HeldLocks, b.HeldLocks, CompareLockKeys),
		slices.Compare(a.HeldModes, b.HeldModes),
		compareBool(a.InInit, b.InInit),
		compareBool(a.Atomic, b.Atomic),
		compareBool(a.Once, b.Once),
		compareBool(a.Ambiguous, b.Ambiguous),
	)
}

func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case b:
		return -1
	}
	return 1
}

// Encode serializes a fact with gob, the encoding that analysis drivers
// use for facts.
func Encode(fact analysis.Fact) ([]byte, error) {
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(fact); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Decode fills fact from data produced by Encode. fact must be a pointer
// to a zero value: gob does not clear fields that are absent from data.
func Decode(data []byte, fact analysis.Fact) error {
	return gob.NewDecoder(bytes.NewReader(data)).Decode(fact)
}
