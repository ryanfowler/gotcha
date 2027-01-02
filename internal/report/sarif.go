package report

import (
	"encoding/json"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf16"

	"github.com/ryanfowler/gotcha/internal/tty"
)

// Report is the complete result of a run, as the JSON output, the UI
// data file, and the UI server give it.
type Report struct {
	Findings     []Finding          `json:"findings"`
	LockMatrices []LockMatrixReport `json:"lockMatrices,omitempty"`
	Summary      Summary            `json:"summary"`
	// Missing has the packages that the run could not analyze. If there are
	// some, the report is not complete.
	Missing []MissingPackage `json:"missingPackages,omitempty"`
	// Root is the directory that relative paths refer to.
	Root string `json:"root,omitempty"`
	// Packages is the number of packages that the run analyzed. Only
	// the run that made the report knows it.
	Packages int `json:"-"`
	// Unsupported is the number of findings that the run left out because they have
	// ConfidenceUnsupported, without those that HarmlessInTests counts. Only the run that made the report knows it.
	Unsupported int `json:"-"`
	// HarmlessInTests is the number of findings that the run left out because of
	// RuleInfo.HarmlessInTests. Only the run that made the report knows it.
	HarmlessInTests int `json:"-"`
}

// MissingPackage is a package that has no results because of an error, which
// can also be in a dependency.
type MissingPackage struct {
	Package string `json:"package"` // as the go command names it, for example "p [p.test]"
	Error   string `json:"error"`
}

// Summary counts the findings of a report.
type Summary struct {
	Total      int            `json:"total"`
	BySeverity map[string]int `json:"bySeverity"`
	ByRule     map[string]int `json:"byRule"`
	// ByConsequence and ByConfidence count the findings by their impact.
	ByConsequence map[string]int `json:"byConsequence,omitempty"`
	ByConfidence  map[string]int `json:"byConfidence,omitempty"`
	Structs       int            `json:"structs"` // structs with a lock matrix
}

// NewReport builds a report and its summary. The findings must be ready
// for output; see Prepare.
//
// The outlier count of each lock matrix becomes the number of the given
// findings of the lock module on its struct. A finding that a baseline accepts, or whose
// rule is off, is therefore not counted.
func NewReport(findings []Finding, matrices []LockMatrixReport, root string) *Report {
	type owner struct{ pkg, name string }
	outliers := make(map[owner]int)
	for _, f := range findings {
		if rule, ok := LookupRule(f.Rule); ok && rule.Module == ModuleLocks {
			outliers[owner{f.Package, f.Struct}]++
		}
	}
	matrices = slices.Clone(matrices)
	for i, m := range matrices {
		matrices[i].Outliers = outliers[owner{m.Package, m.Struct}]
	}
	r := &Report{
		Findings:     append([]Finding{}, findings...),
		LockMatrices: matrices,
		Root:         root,
		Summary: Summary{
			Total:      len(findings),
			BySeverity: map[string]int{},
			ByRule:     map[string]int{},
			Structs:    len(matrices),

			ByConsequence: map[string]int{},
			ByConfidence:  map[string]int{},
		},
	}
	for _, f := range findings {
		r.Summary.BySeverity[f.Severity]++
		r.Summary.ByRule[f.Rule]++
		if f.Confidence != "" {
			r.Summary.ByConsequence[f.Consequence]++
			r.Summary.ByConfidence[f.Confidence]++
		}
	}
	return r
}

// With returns a report of the same run with other findings and matrices.
func (r *Report) With(findings []Finding, matrices []LockMatrixReport) *Report {
	next := NewReport(findings, matrices, r.Root)
	next.Missing, next.Packages = r.Missing, r.Packages
	next.Unsupported, next.HarmlessInTests = r.Unsupported, r.HarmlessInTests
	return next
}

// WriteJSON writes the report as indented JSON.
func (r *Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// The SARIF 2.1.0 object model, limited to the properties that gotcha
// writes.
type (
	sarifLog struct {
		Schema  string     `json:"$schema"`
		Version string     `json:"version"`
		Runs    []sarifRun `json:"runs"`
	}
	sarifRun struct {
		Tool               sarifTool                `json:"tool"`
		Invocations        []sarifInvocation        `json:"invocations,omitempty"`
		ColumnKind         string                   `json:"columnKind"`
		OriginalURIBaseIDs map[string]sarifArtifact `json:"originalUriBaseIds,omitempty"`
		Results            []sarifResult            `json:"results"`
	}
	sarifInvocation struct {
		ExecutionSuccessful bool                `json:"executionSuccessful"`
		Notifications       []sarifNotification `json:"toolExecutionNotifications"`
	}
	sarifNotification struct {
		Level   string       `json:"level"`
		Message sarifMessage `json:"message"`
	}
	sarifTool struct {
		Driver sarifDriver `json:"driver"`
	}
	sarifDriver struct {
		Name           string      `json:"name"`
		Version        string      `json:"version,omitempty"`
		InformationURI string      `json:"informationUri,omitempty"`
		Rules          []sarifRule `json:"rules"`
	}
	sarifRule struct {
		ID               string              `json:"id"`
		Name             string              `json:"name"`
		ShortDescription sarifMessage        `json:"shortDescription"`
		FullDescription  sarifMessage        `json:"fullDescription"`
		Help             sarifMessage        `json:"help"`
		DefaultConfig    sarifConfig         `json:"defaultConfiguration"`
		Properties       sarifRuleProperties `json:"properties"`
	}
	// GitHub code scanning reads the tags and the severity of a rule.
	sarifRuleProperties struct {
		Module           string   `json:"module"`
		Tags             []string `json:"tags,omitempty"`
		SecuritySeverity string   `json:"security-severity,omitempty"`
	}
	sarifConfig struct {
		Enabled *bool  `json:"enabled,omitempty"` // nil is true, the default of SARIF
		Level   string `json:"level"`
	}
	sarifMessage struct {
		Text string `json:"text"`
	}
	sarifResult struct {
		RuleID              string            `json:"ruleId"`
		RuleIndex           int               `json:"ruleIndex"`
		Level               string            `json:"level"`
		Message             sarifMessage      `json:"message"`
		Locations           []sarifLocation   `json:"locations"`
		PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
		CodeFlows           []sarifCodeFlow   `json:"codeFlows,omitempty"`
		Fixes               []sarifFix        `json:"fixes,omitempty"`
		Properties          *Impact           `json:"properties,omitempty"`
	}
	sarifLocation struct {
		PhysicalLocation sarifPhysical  `json:"physicalLocation"`
		LogicalLocations []sarifLogical `json:"logicalLocations,omitempty"`
		Message          *sarifMessage  `json:"message,omitempty"`
	}
	sarifPhysical struct {
		ArtifactLocation sarifArtifact `json:"artifactLocation"`
		Region           sarifRegion   `json:"region"`
	}
	sarifArtifact struct {
		URI       string `json:"uri"`
		URIBaseID string `json:"uriBaseId,omitempty"`
	}
	sarifRegion struct {
		StartLine   int `json:"startLine"`
		StartColumn int `json:"startColumn,omitempty"`
		EndLine     int `json:"endLine,omitempty"`
		EndColumn   int `json:"endColumn,omitempty"` // the column after the last character
	}
	sarifLogical struct {
		FullyQualifiedName string `json:"fullyQualifiedName"`
		Kind               string `json:"kind,omitempty"`
	}
	sarifCodeFlow struct {
		ThreadFlows []sarifThreadFlow `json:"threadFlows"`
	}
	sarifThreadFlow struct {
		Locations []sarifFlowLocation `json:"locations"`
	}
	sarifFlowLocation struct {
		Location sarifLocation `json:"location"`
	}
	sarifFix struct {
		Description     sarifMessage          `json:"description"`
		ArtifactChanges []sarifArtifactChange `json:"artifactChanges"`
	}
	sarifArtifactChange struct {
		ArtifactLocation sarifArtifact      `json:"artifactLocation"`
		Replacements     []sarifReplacement `json:"replacements"`
	}
	sarifReplacement struct {
		DeletedRegion   sarifRegion  `json:"deletedRegion"`
		InsertedContent sarifContent `json:"insertedContent"`
	}
	sarifContent struct {
		Text string `json:"text"`
	}
)

const (
	sarifSchema = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
	// srcRoot is the SARIF name of the directory that relative paths
	// refer to.
	srcRoot = "SRCROOT"
)

// WriteSARIF writes the findings as a SARIF 2.1.0 log with one run.
// The run lists every rule of gotcha. A finding becomes a result; its
// evidence chain becomes a code flow, its identifier becomes a partial
// fingerprint, and its suggested fixes become fixes. version is the version of the tool.
//
// Paths below the directory base are relative to it. A code host reads
// relative paths from the root of the repository, so base is that root
// when there is one.
//
// If packages are missing, the log says that the run failed, and names them.
func (r *Report) WriteSARIF(w io.Writer, version, base string) error {
	run := sarifRun{
		Tool: sarifTool{Driver: sarifDriver{
			Name:           "gotcha",
			Version:        version,
			InformationURI: "https://github.com/ryanfowler/gotcha",
		}},
		ColumnKind: "utf16CodeUnits",
		Results:    []sarifResult{},
	}
	sources := make(sourceColumns)
	if base != "" {
		run.OriginalURIBaseIDs = map[string]sarifArtifact{srcRoot: {URI: tty.FileURL(base) + "/"}}
	}
	if len(r.Missing) > 0 {
		// SARIF defines that a run with a notification of the level "error" failed, and that its results are possibly not complete.
		failed := sarifInvocation{ExecutionSuccessful: false}
		for _, m := range r.Missing {
			text := "gotcha did not analyze the package " + m.Package + ": " + m.Error
			failed.Notifications = append(failed.Notifications, sarifNotification{Level: "error", Message: sarifMessage{text}})
		}
		run.Invocations = []sarifInvocation{failed}
	}
	for _, rule := range Rules {
		run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, sarifRule{
			ID:               rule.ID,
			Name:             rule.ID,
			ShortDescription: sarifMessage{rule.Summary},
			FullDescription:  sarifMessage{rule.Summary + ". " + rule.Help()},
			Help:             sarifMessage{rule.Help()},
			DefaultConfig:    sarifConfigOf(rule),
			Properties:       sarifPropertiesOf(rule),
		})
	}
	for _, f := range r.Findings {
		res := sarifResult{
			RuleID:    f.Rule,
			RuleIndex: ruleIndex(f.Rule),
			Level:     f.Severity,
			Message:   sarifMessage{f.Message},
			Locations: []sarifLocation{sarifLocate(base, f.File, f.Line, sources.utf16(f.File, f.Line, f.Column), "")},
		}
		if f.Confidence != "" {
			res.Properties = &f.Impact
		}
		if f.Symbol != "" {
			res.Locations[0].LogicalLocations = []sarifLogical{{FullyQualifiedName: f.Package + "." + f.Symbol}}
		}
		if f.ID != "" {
			res.PartialFingerprints = map[string]string{"gotcha/v1": f.ID}
		}
		if len(f.Evidence) > 0 {
			var flow sarifThreadFlow
			for _, e := range f.Evidence {
				flow.Locations = append(flow.Locations, sarifFlowLocation{sarifLocate(base, e.File, e.Line, sources.utf16(e.File, e.Line, e.Column), e.Label)})
			}
			res.CodeFlows = []sarifCodeFlow{{ThreadFlows: []sarifThreadFlow{flow}}}
		}
		for _, fix := range f.Fixes {
			if changes := sarifChanges(base, fix, sources); len(changes) > 0 {
				res.Fixes = append(res.Fixes, sarifFix{Description: sarifMessage{fix.Message}, ArtifactChanges: changes})
			}
		}
		run.Results = append(run.Results, res)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(sarifLog{Schema: sarifSchema, Version: "2.1.0", Runs: []sarifRun{run}})
}

// sarifConfigOf returns how a default run uses a rule.
func sarifConfigOf(rule RuleInfo) sarifConfig {
	config := sarifConfig{Level: rule.Severity}
	if rule.Selection == OnRequest {
		config.Enabled = new(bool)
	}
	return config
}

// sarifPropertiesOf returns the properties of a rule. GitHub shows a result as a security
// alert if its rule has the tag "security". It then takes the severity from a score from 0 to
// 10: a score of 7 or more is high, and a score below 4 is low.
func sarifPropertiesOf(rule RuleInfo) sarifRuleProperties {
	properties := sarifRuleProperties{Module: rule.Module}
	if rule.Module == ModuleSecurity {
		properties.Tags = []string{"security"}
		properties.SecuritySeverity = "3.0" // the code is wrong, but it gives an attacker nothing
		if rule.Consequence == ConsequenceVulnerability {
			properties.SecuritySeverity = "8.0"
		}
	}
	return properties
}

// sarifChanges returns the edits of a fix, with one change for each file. It returns nil if
// the source of an edit is not available: a part of a fix is not a fix.
func sarifChanges(base string, fix SuggestedFix, sources sourceColumns) []sarifArtifactChange {
	var changes []sarifArtifactChange
	file := ""
	for _, edit := range inFileOrder(fix.Edits) {
		if text, ok := sources.text(edit.File); !ok || !edit.fits(text) {
			return nil
		}
		region := sources.region(edit.File, edit.Start, edit.End)
		if len(changes) == 0 || edit.File != file {
			file = edit.File
			changes = append(changes, sarifArtifactChange{ArtifactLocation: sarifFile(base, file)})
		}
		last := &changes[len(changes)-1]
		last.Replacements = append(last.Replacements, sarifReplacement{DeletedRegion: region, InsertedContent: sarifContent{edit.NewText}})
	}
	return changes
}

// sarifFile returns the SARIF form of a path. A file below the directory base
// gets a URI relative to it.
func sarifFile(base, file string) sarifArtifact {
	if rel := RelPath(file, base); base != "" && !filepath.IsAbs(filepath.FromSlash(rel)) {
		return sarifArtifact{URI: (&url.URL{Path: rel}).EscapedPath(), URIBaseID: srcRoot}
	}
	return sarifArtifact{URI: tty.FileURL(file)}
}

// sarifLocate returns the SARIF form of a source position; see sarifFile.
func sarifLocate(base, file string, line, column int, label string) sarifLocation {
	loc := sarifLocation{PhysicalLocation: sarifPhysical{
		ArtifactLocation: sarifFile(base, file),
		Region:           sarifRegion{StartLine: max(line, 1), StartColumn: column},
	}}
	if label != "" {
		loc.Message = &sarifMessage{label}
	}
	return loc
}

// sourceColumns converts the columns of Go positions, which count
// bytes, to SARIF columns, which count UTF-16 code units. It keeps the
// files that it read.
type sourceColumns map[string]sourceText

// sourceText is the text of a file. It has no lines if the file is not available.
type sourceText struct {
	text  string
	lines []string
}

func (c sourceColumns) read(file string) sourceText {
	source, ok := c[file]
	if !ok {
		if data, err := os.ReadFile(file); err == nil {
			source.text = string(data)
			source.lines = strings.Split(source.text, "\n")
		}
		c[file] = source
	}
	return source
}

// text returns the text of a file. The result is false if the file is not available.
func (c sourceColumns) text(file string) (string, bool) {
	source := c.read(file)
	return source.text, source.lines != nil
}

// line returns a line of a file. The result is false if the file or
// the line is not available.
func (c sourceColumns) line(file string, line int) (string, bool) {
	lines := c.read(file).lines
	if line < 1 || line > len(lines) {
		return "", false
	}
	return lines[line-1], true
}

// region returns the SARIF form of the byte range [start, end), which the file must have.
func (c sourceColumns) region(file string, start, end int) sarifRegion {
	text, _ := c.text(file)
	position := func(offset int) (line, column int) {
		line = strings.Count(text[:offset], "\n") + 1
		return line, c.utf16(file, line, offset-strings.LastIndexByte(text[:offset], '\n'))
	}
	var r sarifRegion
	r.StartLine, r.StartColumn = position(start)
	r.EndLine, r.EndColumn = position(end)
	return r
}

// utf16 returns the SARIF column of the byte column in a line of a
// file. If the file or the line is not available, it returns column:
// the two are equal for ASCII text.
func (c sourceColumns) utf16(file string, line, column int) int {
	text, ok := c.line(file, line)
	if !ok || column < 1 || column-1 > len(text) {
		return column
	}
	return len(utf16.Encode([]rune(text[:column-1]))) + 1
}
