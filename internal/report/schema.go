// Package report defines the unified finding format of goguard and its
// machine-readable encodings.
package report

import (
	"go/token"

	"golang.org/x/tools/go/analysis"
)

// Severity levels of a finding.
const (
	SeverityError   = "error"
	SeverityWarning = "warning"
)

// Rule identifiers.
const (
	RuleUnlockedFieldAccess = "unlocked-field-access"
	RuleWriteUnderRLock     = "write-under-rlock"
	RuleUintptrSafepoint    = "uintptr-safepoint"
	RuleUnsafeAlign         = "unsafe-align"
	RuleAtomicAlign32       = "atomic-align-32"
	RuleReadonlyMutation    = "readonly-mutation"
	RuleLegacyHeader        = "legacy-header"
	RuleCgoNestedPtr        = "cgo-nested-ptr"
	RuleGoroutineRace       = "goroutine-race"
	RuleCloseRace           = "close-send-race"
	RuleMixedAtomic         = "mixed-atomic-access"
	RuleTestEnd             = "test-use-after-end"
)

// Module names, as used by the -enable and -disable flags.
const (
	ModuleLocks  = "locks"
	ModuleUnsafe = "unsafe"
	ModuleRaces  = "races"
)

// RuleInfo describes one rule for documentation and for SARIF output.
type RuleInfo struct {
	ID       string
	Module   string
	Severity string
	Summary  string
	Help     string
}

// Rules lists every rule that goguard can report.
var Rules = []RuleInfo{
	{RuleUnlockedFieldAccess, ModuleLocks, SeverityWarning,
		"Struct field accessed without its inferred guard",
		"Most accesses to this field hold one mutex. This access does not. Hold the mutex here, or make the field safe to use without it."},
	{RuleWriteUnderRLock, ModuleLocks, SeverityError,
		"Struct field written while only a read lock is held",
		"A read lock lets other readers run at the same time. Take the write lock before you change the field."},
	{RuleUintptrSafepoint, ModuleUnsafe, SeverityError,
		"uintptr derived from a Go pointer is live across a GC safepoint",
		"The garbage collector does not treat a uintptr as a reference. Convert to uintptr and back to unsafe.Pointer in one expression, or use unsafe.Add."},
	{RuleUnsafeAlign, ModuleUnsafe, SeverityWarning,
		"unsafe.Pointer cast that accesses memory after an object, or misaligns a pointer",
		"The object is too small, or not aligned, for the target type. Make the object with the target type, or use encoding/binary to read and write its bytes."},
	{RuleAtomicAlign32, ModuleUnsafe, SeverityWarning,
		"64-bit atomic operation on a field that is not 64-bit aligned on 32-bit platforms",
		"Move the field to the start of the struct, or use atomic.Int64 or atomic.Uint64."},
	{RuleReadonlyMutation, ModuleUnsafe, SeverityError,
		"Write to a byte slice that aliases a string",
		"String memory is immutable. Copy the string to a new byte slice before you change it."},
	{RuleLegacyHeader, ModuleUnsafe, SeverityWarning,
		"Use of reflect.SliceHeader or reflect.StringHeader",
		"These types are deprecated. Use unsafe.Slice and unsafe.SliceData, or unsafe.String and unsafe.StringData."},
	{RuleCgoNestedPtr, ModuleUnsafe, SeverityError,
		"Go memory that contains Go pointers is passed to C",
		"The cgo rules forbid this. Copy the data to C memory, or pass a runtime/cgo.Handle."},
	{RuleGoroutineRace, ModuleRaces, SeverityError,
		"Variable shared between goroutines without synchronization",
		"Two goroutines can use this variable at the same time, and one of them writes it. Hold one mutex for both accesses, send the value on a channel, or wait for the goroutine before the next access."},
	{RuleCloseRace, ModuleRaces, SeverityError,
		"Channel closed while another goroutine can send on it or close it",
		"A send on a closed channel panics, and so does a second close. Close the channel in the goroutine that sends, or wait for all the senders first."},
	{RuleMixedAtomic, ModuleRaces, SeverityWarning,
		"Struct field accessed both with and without sync/atomic",
		"An atomic access does not protect against a plain access at the same time. Use sync/atomic for every access, or give the field a type of sync/atomic, such as atomic.Int64."},
	{RuleTestEnd, ModuleRaces, SeverityWarning,
		"Goroutine can use a test after the test ends",
		"A call such as t.Log panics after the test ends, and the panic can stop another test. Wait for the goroutine before the test returns."},
}

// LookupRule returns the description of a rule.
func LookupRule(id string) (RuleInfo, bool) {
	for _, r := range Rules {
		if r.ID == id {
			return r, true
		}
	}
	return RuleInfo{}, false
}

// EvidenceStep is one source location that explains a finding.
type EvidenceStep struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Column int    `json:"column"`
	Label  string `json:"label"` // e.g. "converted to uintptr", "GC safepoint: call to fmt.Sprintf"
}

// Finding is the structured form of one diagnostic.
type Finding struct {
	ID       string `json:"id"`       // stable fingerprint for baselines
	Rule     string `json:"rule"`     // e.g. "unlocked-field-access", "uintptr-safepoint"
	Severity string `json:"severity"` // "error" | "warning"
	Message  string `json:"message"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Column   int    `json:"column"`
	Package  string `json:"package"`
	Symbol   string `json:"symbol"` // enclosing function or struct.field
	// Struct is the struct type that a finding of the lock module is
	// about. Together with Package it names a LockMatrixReport.
	Struct   string         `json:"struct,omitempty"`
	Evidence []EvidenceStep `json:"evidence,omitempty"`
	// Pos is the position in the file set of the analysis pass that
	// made the finding. Only code in the same run can use it.
	Pos token.Pos `json:"-"`
}

// Evidence is one step of an evidence chain before position resolution.
type Evidence struct {
	Pos   token.Pos
	Label string
}

// Emit reports a finding through the analysis pass and returns its
// structured form. The diagnostic carries the rule as its category and
// the evidence chain as related information, so every analysis driver
// can show them. The returned Finding has no ID.
func Emit(pass *analysis.Pass, rule string, pos token.Pos, symbol, message string, evidence []Evidence) Finding {
	diag := analysis.Diagnostic{Pos: pos, Category: rule, Message: message}
	p := pass.Fset.Position(pos)
	f := Finding{
		Rule:     rule,
		Severity: SeverityWarning,
		Message:  message,
		File:     p.Filename,
		Line:     p.Line,
		Column:   p.Column,
		Package:  pass.Pkg.Path(),
		Symbol:   symbol,
		Pos:      pos,
	}
	if info, ok := LookupRule(rule); ok {
		f.Severity = info.Severity
	}
	for _, e := range evidence {
		if !e.Pos.IsValid() {
			continue
		}
		diag.Related = append(diag.Related, analysis.RelatedInformation{Pos: e.Pos, Message: e.Label})
		ep := pass.Fset.Position(e.Pos)
		f.Evidence = append(f.Evidence, EvidenceStep{File: ep.Filename, Line: ep.Line, Column: ep.Column, Label: e.Label})
	}
	pass.Report(diag)
	return f
}

// Cell status values of a LockMatrixReport.
const (
	CellLock       = "lock"        // guard held exclusively
	CellRLock      = "rlock"       // guard held shared, for a read
	CellRLockWrite = "rlock-write" // write-under-rlock finding
	CellUnlocked   = "unlocked"    // unlocked-field-access finding
	CellExempt     = "exempt"      // not counted: constructor, atomic, immutable, ...
	CellNone       = "none"        // the field has no inferred guard
)

// LockMatrixReport describes the locking of one struct type: for every
// field, each access and whether the inferred guard was held.
type LockMatrixReport struct {
	Package  string        `json:"package"`
	Struct   string        `json:"struct"`
	File     string        `json:"file"`
	Line     int           `json:"line"`
	Skipped  string        `json:"skipped,omitempty"` // reason why the struct has no inference
	Outliers int           `json:"outliers"`          // number of findings on this struct
	Methods  []string      `json:"methods"`           // every accessing function, sorted
	Fields   []MatrixField `json:"fields"`
}

// MatrixField is one row of the matrix.
type MatrixField struct {
	Name      string       `json:"name"`
	Type      string       `json:"type"`
	Guard     string       `json:"guard,omitempty"` // inferred guard, e.g. "Store.mu"
	Protected int          `json:"protected"`       // accesses that hold the guard
	Total     int          `json:"total"`           // accesses counted for the inference
	Cells     []MatrixCell `json:"cells"`
}

// MatrixCell is one access to a field.
type MatrixCell struct {
	Method string `json:"method"`
	Kind   string `json:"kind"`   // "read" | "write"
	Status string `json:"status"` // one of the Cell* constants
	Reason string `json:"reason,omitempty"`
	Held   string `json:"held,omitempty"` // locks held at the access
	File   string `json:"file"`
	Line   int    `json:"line"`
	Column int    `json:"column"`
}
