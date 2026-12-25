package report

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf16"
)

// Report is the complete result of a run, as the JSON output, the UI
// data file, and the UI server give it.
type Report struct {
	Findings     []Finding          `json:"findings"`
	LockMatrices []LockMatrixReport `json:"lockMatrices,omitempty"`
	Summary      Summary            `json:"summary"`
	// Root is the directory that relative paths refer to.
	Root string `json:"root,omitempty"`
	// Packages is the number of packages that the run analyzed. Only
	// the run that made the report knows it.
	Packages int `json:"-"`
	// Unsupported is the number of findings that the run left out because they have
	// ConfidenceUnsupported. Only the run that made the report knows it.
	Unsupported int `json:"-"`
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
// findings on its struct. A finding that a baseline accepts, or whose
// rule is off, is therefore not counted.
func NewReport(findings []Finding, matrices []LockMatrixReport, root string) *Report {
	matrices = slices.Clone(matrices)
	for i := range matrices {
		m := &matrices[i]
		m.Outliers = 0
		for _, f := range findings {
			if f.Struct == m.Struct && f.Package == m.Package {
				m.Outliers++
			}
		}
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

// WriteJSON writes the report as indented JSON.
func (r *Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// WriteText writes one line for each finding, in the form of a compiler
// message, and one indented line for each evidence step. Paths below
// the directory dir are relative to it.
func (r *Report) WriteText(w io.Writer, dir string) error {
	for _, f := range r.Findings {
		if _, err := fmt.Fprintf(w, "%s:%d:%d: %s: %s [%s]\n", RelPath(f.File, dir), f.Line, f.Column, f.Severity, f.Message, f.Rule); err != nil {
			return err
		}
		for _, e := range f.Evidence {
			if _, err := fmt.Fprintf(w, "\t%s:%d:%d: %s\n", RelPath(e.File, dir), e.Line, e.Column, e.Label); err != nil {
				return err
			}
		}
	}
	return nil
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
		ColumnKind         string                   `json:"columnKind"`
		OriginalURIBaseIDs map[string]sarifArtifact `json:"originalUriBaseIds,omitempty"`
		Results            []sarifResult            `json:"results"`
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
		ID               string            `json:"id"`
		Name             string            `json:"name"`
		ShortDescription sarifMessage      `json:"shortDescription"`
		FullDescription  sarifMessage      `json:"fullDescription"`
		Help             sarifMessage      `json:"help"`
		DefaultConfig    sarifConfig       `json:"defaultConfiguration"`
		Properties       map[string]string `json:"properties,omitempty"`
	}
	sarifConfig struct {
		Level string `json:"level"`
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
)

const (
	sarifSchema = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
	// srcRoot is the SARIF name of the directory that relative paths
	// refer to.
	srcRoot = "SRCROOT"
)

// WriteSARIF writes the findings as a SARIF 2.1.0 log with one run.
// The run lists every rule of gotcha. A finding becomes a result; its
// evidence chain becomes a code flow, and its identifier becomes a
// partial fingerprint. version is the version of the tool.
//
// Paths below the directory base are relative to it. A code host reads
// relative paths from the root of the repository, so base is that root
// when there is one.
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
	columns := make(sourceColumns)
	if base != "" {
		run.OriginalURIBaseIDs = map[string]sarifArtifact{srcRoot: {URI: fileURI(base) + "/"}}
	}
	for _, rule := range Rules {
		run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, sarifRule{
			ID:               rule.ID,
			Name:             rule.ID,
			ShortDescription: sarifMessage{rule.Summary},
			FullDescription:  sarifMessage{rule.Summary + ". " + rule.Help()},
			Help:             sarifMessage{rule.Help()},
			DefaultConfig:    sarifConfig{Level: rule.Severity},
			Properties:       map[string]string{"module": rule.Module},
		})
	}
	for _, f := range r.Findings {
		res := sarifResult{
			RuleID:    f.Rule,
			RuleIndex: ruleIndex(f.Rule),
			Level:     f.Severity,
			Message:   sarifMessage{f.Message},
			Locations: []sarifLocation{sarifLocate(base, f.File, f.Line, columns.utf16(f.File, f.Line, f.Column), "")},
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
				flow.Locations = append(flow.Locations, sarifFlowLocation{sarifLocate(base, e.File, e.Line, columns.utf16(e.File, e.Line, e.Column), e.Label)})
			}
			res.CodeFlows = []sarifCodeFlow{{ThreadFlows: []sarifThreadFlow{flow}}}
		}
		run.Results = append(run.Results, res)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(sarifLog{Schema: sarifSchema, Version: "2.1.0", Runs: []sarifRun{run}})
}

// sarifLocate returns the SARIF form of a source position. A file below
// the directory base gets a URI relative to it.
func sarifLocate(base, file string, line, column int, label string) sarifLocation {
	loc := sarifLocation{PhysicalLocation: sarifPhysical{Region: sarifRegion{StartLine: max(line, 1), StartColumn: column}}}
	if rel := RelPath(file, base); base != "" && !filepath.IsAbs(filepath.FromSlash(rel)) {
		loc.PhysicalLocation.ArtifactLocation = sarifArtifact{URI: (&url.URL{Path: rel}).EscapedPath(), URIBaseID: srcRoot}
	} else {
		loc.PhysicalLocation.ArtifactLocation = sarifArtifact{URI: fileURI(file)}
	}
	if label != "" {
		loc.Message = &sarifMessage{label}
	}
	return loc
}

// sourceColumns converts the columns of Go positions, which count
// bytes, to SARIF columns, which count UTF-16 code units. It keeps the
// lines of the files that it read.
type sourceColumns map[string][]string

// line returns a line of a file. The result is false if the file or
// the line is not available.
func (c sourceColumns) line(file string, line int) (string, bool) {
	lines, ok := c[file]
	if !ok {
		data, err := os.ReadFile(file)
		if err == nil {
			lines = strings.Split(string(data), "\n")
		}
		c[file] = lines
	}
	if line < 1 || line > len(lines) {
		return "", false
	}
	return lines[line-1], true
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

// fileURI returns the file: URI of a local path.
func fileURI(path string) string {
	path = filepath.ToSlash(path)
	if len(path) > 0 && path[0] != '/' {
		path = "/" + path // a Windows path such as C:/dir
	}
	return (&url.URL{Scheme: "file", Path: path}).String()
}
