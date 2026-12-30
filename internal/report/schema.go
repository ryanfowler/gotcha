// Package report defines the unified finding format of gotcha and its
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

// Kinds of an evidence step. A step without a kind gives context, such
// as the start of a goroutine.
const (
	// StepConflict is an operation that is part of the defect, such as
	// one of the two accesses of a data race.
	StepConflict = "conflict"
	// StepCall is a call on the way to the next step.
	StepCall = "call"
)

// EvidenceStep is one source location that explains a finding.
type EvidenceStep struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Column int    `json:"column"`
	Label  string `json:"label"`          // e.g. "converted to uintptr", "GC safepoint: call to fmt.Sprintf"
	Kind   string `json:"kind,omitempty"` // one of the Step* constants, or empty
}

// TextEdit replaces the byte range [Start, End) in File with NewText.
type TextEdit struct {
	File    string `json:"file"`
	Start   int    `json:"start"`
	End     int    `json:"end"`
	NewText string `json:"new_text"`
	// FileHash is the ContentHash of the text that the analysis read. The edit is correct only
	// for this text. If it is empty, the edit fits no text.
	FileHash string `json:"file_hash"`
}

// SuggestedFix is a mechanical source edit that resolves a finding.
type SuggestedFix struct {
	Message string     `json:"message"`
	Edits   []TextEdit `json:"edits"`
}

// Finding is the structured form of one diagnostic.
type Finding struct {
	ID       string `json:"id"`       // stable fingerprint for baselines
	Rule     string `json:"rule"`     // e.g. "unlocked-field-access", "readonly-mutation"
	Severity string `json:"severity"` // "error" | "warning"
	Message  string `json:"message"`
	// Title is a short form of Message for output that also shows the
	// evidence, such as "data race on total". It does not repeat the
	// positions that the evidence gives. It can be empty.
	Title   string `json:"title,omitempty"`
	File    string `json:"file"`
	Line    int    `json:"line"`
	Column  int    `json:"column"`
	Package string `json:"package"`
	Symbol  string `json:"symbol"` // enclosing function or struct.field
	// Struct is the struct type that a finding of the lock module is
	// about. Together with Package it names a LockMatrixReport. For the
	// modules leaks and security, it is the declaration with the finding.
	Struct   string         `json:"struct,omitempty"`
	Evidence []EvidenceStep `json:"evidence,omitempty"`
	Fixes    []SuggestedFix `json:"fixes,omitempty"`
	Impact
	// Write is set for RuleWriteUnderRLock until Group combines the writes.
	Write *ReadLockWrite `json:"write,omitempty"`
	// Field is set for RuleAtomicAlign32 until the driver examines the builds for 32-bit platforms.
	Field *StructField `json:"field,omitempty"`
	// Pos is the position in the file set of the analysis pass that
	// made the finding. Only code in the same run can use it.
	Pos token.Pos `json:"-"`

	// Func is the full name of the declared function that has the defect, or
	// "". Only code in the same run can use it.
	Func string `json:"-"`
}

// StructField names a field of a struct type that has a name in its package.
type StructField struct {
	Package string   `json:"package"`
	Type    string   `json:"type"`
	Path    []string `json:"path"` // the names of the fields that lead to it
}

// Evidence is one step of an evidence chain before position resolution.
type Evidence struct {
	Pos   token.Pos
	Label string
	Kind  string // one of the Step* constants, or empty
}

// Emit reports a finding through the analysis pass and returns its
// structured form. The diagnostic carries the rule as its category and
// the evidence chain as related information, so every analysis driver
// can show them. The returned Finding has no ID and no Title.
func Emit(pass *analysis.Pass, rule string, pos token.Pos, symbol, message string, evidence []Evidence) Finding {
	return EmitWithFixes(pass, rule, pos, symbol, message, evidence, nil)
}

// EmitWithFixes reports a finding with optional suggested fixes.
func EmitWithFixes(pass *analysis.Pass, rule string, pos token.Pos, symbol, message string, evidence []Evidence, fixes []analysis.SuggestedFix) Finding {
	diag := analysis.Diagnostic{Pos: pos, Category: rule, Message: message, SuggestedFixes: fixes}
	meta := packageMeta(pass)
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
		Func:     meta.declaredAt(pos),
	}
	positions := []token.Pos{pos}
	for _, e := range evidence {
		if e.Pos.IsValid() {
			positions = append(positions, e.Pos)
		}
	}
	f.Impact = impactOfMeta(meta, rule, positions)
	if info, ok := LookupRule(rule); ok {
		f.Severity = info.Severity
	}
	for _, e := range evidence {
		if !e.Pos.IsValid() {
			continue
		}
		diag.Related = append(diag.Related, analysis.RelatedInformation{Pos: e.Pos, Message: e.Label})
		ep := pass.Fset.Position(e.Pos)
		f.Evidence = append(f.Evidence, EvidenceStep{File: ep.Filename, Line: ep.Line, Column: ep.Column, Label: e.Label, Kind: e.Kind})
	}
	for _, fix := range fixes {
		sf := SuggestedFix{Message: fix.Message}
		valid := len(fix.TextEdits) > 0
		for _, te := range fix.TextEdits {
			if !te.Pos.IsValid() || !te.End.IsValid() {
				valid = false
				break
			}
			tf := pass.Fset.File(te.Pos)
			if tf == nil || pass.Fset.File(te.End) != tf {
				valid = false
				break
			}
			// Skip edits on cgo-generated cache files or //line-remapped files.
			if pass.Fset.Position(te.Pos).Filename != tf.Name() {
				valid = false
				break
			}
			start, end := tf.Offset(te.Pos), tf.Offset(te.End)
			if start < 0 || end < start {
				valid = false
				break
			}
			sf.Edits = append(sf.Edits, TextEdit{
				File:    tf.Name(),
				Start:   start,
				End:     end,
				NewText: string(te.NewText),
			})
		}
		if valid {
			f.Fixes = append(f.Fixes, sf)
		}
	}
	pass.Report(diag)
	return f
}

// Cell status values of a LockMatrixReport.
const (
	CellLock       = "lock"        // guard held exclusively
	CellRLock      = "rlock"       // guard held shared, for a read
	CellRLockWrite = "rlock-write" // write-under-rlock finding
	CellUnlocked   = "unlocked"    // access without the guard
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
