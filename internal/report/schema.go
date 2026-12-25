// Package report defines the unified finding format of gotcha and its
// machine-readable encodings.
package report

import (
	"go/ast"
	"go/token"
	"go/types"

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
}

// SuggestedFix is a mechanical source edit that resolves a finding.
type SuggestedFix struct {
	Message string     `json:"message"`
	Edits   []TextEdit `json:"edits"`
}

// Finding is the structured form of one diagnostic.
type Finding struct {
	ID       string `json:"id"`       // stable fingerprint for baselines
	Rule     string `json:"rule"`     // e.g. "unlocked-field-access", "uintptr-safepoint"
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
	// about. Together with Package it names a LockMatrixReport.
	Struct   string         `json:"struct,omitempty"`
	Evidence []EvidenceStep `json:"evidence,omitempty"`
	Fixes    []SuggestedFix `json:"fixes,omitempty"`
	Impact
	// Pos is the position in the file set of the analysis pass that
	// made the finding. Only code in the same run can use it.
	Pos token.Pos `json:"-"`

	// Func is the full name of the declared function that has the defect.
	// The output does not show it.
	Func string `json:"func,omitempty"`
	// Claim is what the code of other packages can prove. It is nil after
	// the analysis of the whole program, and the output does not show it.
	Claim *Claim `json:"claim,omitempty"`
	// Repeats is the full name of a function that the program must run many times for
	// the defect. The finding is dropped if the whole program does not show this. The
	// output does not show it.
	Repeats string `json:"repeats,omitempty"`
}

// Claim states that code uses an object while other code changes it.
type Claim struct {
	Use     Access   `json:"use"`
	Changes []Access `json:"changes"` // one of them is sufficient
	// Writers names all the functions that change the data after its object is
	// complete. Changes holds only the changes that agree on a lock.
	Writers []string `json:"writers,omitempty"`
	// Ordered is true if the function of Use shows that a change possibly cannot
	// come at the same time: the function can wait before the use, for example.
	Ordered bool `json:"ordered,omitempty"`
	// Atomic is true if the changes are atomic operations. The author of such a
	// change expects that other goroutines use the data.
	Atomic bool `json:"atomic,omitempty"`
	// Needs tells to drop the finding if the whole program does not give this
	// evidence for the claim.
	Needs Need `json:"needs,omitempty"`
	// Private names a parameter of a function, as Func and Object.Param. The
	// use happens before the object that the function gets there can reach
	// another goroutine. If every call of the function in the program passes a
	// new object there, the use cannot race, and the finding is dropped.
	Private *Access `json:"private,omitempty"`
}

// NeedSupport marks a claim that its finding depends on, as for a rule with the
// selection IfSupported. It returns false if there is no claim: nothing can then
// support the finding.
func (c *Claim) NeedSupport() bool {
	if c == nil {
		return false
	}
	c.Needs = max(c.Needs, NeedsSupport)
	return true
}

// Need is the evidence that a claim needs from the whole program.
type Need int

const (
	NeedsNothing Need = iota
	// NeedsSupport: two separate runs of the program, such as a request and a
	// goroutine, make the use and one of the changes.
	NeedsSupport
	// NeedsProof: two such runs do this for the same object.
	NeedsProof
)

// Access is a use of an object by a function. The function has its full name,
// with the path of the package.
type Access struct {
	Func   string `json:"func"`
	Object Object `json:"object"`
}

// Object names an object in the frame of a function: a parameter or a package
// variable, and the fields that lead from there to the object.
type Object struct {
	Param  int    `json:"p,omitempty"`
	Global string `json:"g,omitempty"` // the package variable, or "" for a parameter
	Path   string `json:"f,omitempty"`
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
		Func:     declaredAt(pass, pos),
	}
	positions := []token.Pos{pos}
	for _, e := range evidence {
		if e.Pos.IsValid() {
			positions = append(positions, e.Pos)
		}
	}
	f.Impact = impactOf(pass, rule, positions)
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

// declaredAt returns the full name of the declared function around pos, or "".
func declaredAt(pass *analysis.Pass, pos token.Pos) string {
	for _, file := range pass.Files {
		if pos < file.FileStart || file.FileEnd < pos {
			continue
		}
		for _, d := range file.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Pos() <= pos && pos < fd.End() {
				if fn, ok := pass.TypesInfo.Defs[fd.Name].(*types.Func); ok {
					return fn.FullName()
				}
			}
		}
	}
	return ""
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
