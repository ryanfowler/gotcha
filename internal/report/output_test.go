package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/tty"
)

// sample returns findings as an analyzer gives them: without
// identifiers, in no special order, with one duplicate.
func sample(root string) []Finding {
	file := filepath.Join(root, "store", "store.go")
	racy := Finding{
		Rule: RuleUnlockedFieldAccess, Severity: SeverityWarning,
		Message: "field Store.items is read without Store.mu",
		File:    file, Line: 40, Column: 9, Package: "example.com/app/store", Symbol: "(*Store).Peek",
		Evidence: []EvidenceStep{
			{File: file, Line: 12, Column: 2, Label: "guard inferred from 9 of 10 accesses"},
			{File: file, Line: 40, Column: 9, Label: "access without the guard"},
		},
	}
	readOnly := Finding{
		Rule: RuleReadonlyMutation, Severity: SeverityError,
		Message: "write to a byte slice that shares the memory of a string",
		File:    filepath.Join(root, "mem", "a b.go"), Line: 7, Column: 3, Package: "example.com/app/mem", Symbol: "Walk",
	}
	outside := Finding{
		Rule: RuleUnsafeAlign, Severity: SeverityWarning, Message: "the address may not be aligned for the new type",
		File: filepath.Join(filepath.Dir(root), "other", "x.go"), Line: 3, Column: 1, Package: "example.com/other", Symbol: "F",
	}
	return []Finding{racy, readOnly, outside, racy}
}

func TestPrepare(t *testing.T) {
	root := t.TempDir()
	got := Prepare(sample(root))
	if len(got) != 3 {
		t.Fatalf("got %d findings, want 3 after the duplicate is removed", len(got))
	}
	for i, f := range got {
		if len(f.ID) != 16 {
			t.Errorf("finding %d has the identifier %q; want 16 hex digits", i, f.ID)
		}
		if i > 0 && got[i-1].File > f.File {
			t.Errorf("findings are not sorted by file: %s before %s", got[i-1].File, f.File)
		}
	}
}

func TestFingerprint(t *testing.T) {
	root := t.TempDir()
	base := sample(root)[0]
	id := Fingerprint(base)

	moved := base
	moved.Line += 10
	moved.Column = 1
	moved.Message = "another text"
	if Fingerprint(moved) != id {
		t.Error("the line, the column, and the message must not change the identifier")
	}
	// The same project in another directory.
	other := t.TempDir()
	elsewhere := base
	elsewhere.File = filepath.Join(other, "store", "store.go")
	if Fingerprint(elsewhere) != id {
		t.Error("the location of the project must not change the identifier")
	}
	for name, change := range map[string]func(*Finding){
		"rule":    func(f *Finding) { f.Rule = RuleWriteUnderRLock },
		"package": func(f *Finding) { f.Package += "2" },
		"symbol":  func(f *Finding) { f.Symbol = "(*Store).Get" },
		"file":    func(f *Finding) { f.File = filepath.Join(root, "store", "other.go") },
	} {
		f := base
		change(&f)
		if Fingerprint(f) == id {
			t.Errorf("a change of the %s must change the identifier", name)
		}
	}
	// The package path names the directory: the path of the directory on
	// the machine, and so the place of the module root, does not count.
	nested := base
	nested.File = filepath.Join(root, "deep", "er", "store.go")
	if Fingerprint(nested) != id {
		t.Error("the directory of the file must not change the identifier")
	}
	// The parts are hashed apart from each other.
	a, b := base, base
	a.Package, a.Symbol = "ab", "c"
	b.Package, b.Symbol = "a", "bc"
	if Fingerprint(a) == Fingerprint(b) {
		t.Error("the boundary between two parts must change the identifier")
	}
}

func TestBaseline(t *testing.T) {
	root := t.TempDir()
	findings := Prepare(sample(root))
	path := filepath.Join(root, "baseline.json")
	if err := NewBaseline(findings, root).Save(path); err != nil {
		t.Fatal(err)
	}
	baseline, err := LoadBaseline(path)
	if err != nil {
		t.Fatal(err)
	}
	if left := baseline.Filter(findings); len(left) != 0 {
		t.Errorf("the baseline must accept its own findings; left: %v", left)
	}

	// Ten blank lines above every finding: the lines change, the
	// identifiers do not.
	var moved []Finding
	for _, f := range sample(root) {
		f.Line += 10
		moved = append(moved, f)
	}
	if left := baseline.Filter(Prepare(moved)); len(left) != 0 {
		t.Errorf("findings that moved by 10 lines must stay accepted; left: %v", left)
	}

	// A second finding of the same rule in the same function is new.
	extra := sample(root)[0]
	extra.Line, extra.Message = 44, "field Store.items is written without Store.mu"
	left := baseline.Filter(Prepare(append(sample(root), extra)))
	if len(left) != 1 || left[0].Line != 44 {
		t.Errorf("want only the new finding at line 44, got %v", left)
	}

	// A finding in another function is new.
	fresh := sample(root)[0]
	fresh.Symbol = "(*Store).Drop"
	if left := baseline.Filter(Prepare([]Finding{fresh})); len(left) != 1 {
		t.Errorf("a finding in another function must be reported, got %v", left)
	}
}

func TestLoadBaselineErrors(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadBaseline(filepath.Join(dir, "missing.json")); err == nil {
		t.Error("want an error for a missing file")
	}
	for name, content := range map[string]string{
		"syntax.json":  "{",
		"version.json": `{"version": 99, "findings": []}`,
	} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadBaseline(path); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

// TestSARIFGolden compares the SARIF output with a log that is valid
// for the official SARIF 2.1.0 JSON schema. The other tests decode the
// log with the types that encode it, so they cannot see a wrong property
// name. After a change to the format, validate the new log with the
// schema before you update the golden file.
func TestSARIFGolden(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "app")
	var buf bytes.Buffer
	findings := append(sample(root), fixable(t, root))
	if err := NewReport(Prepare(findings), nil, root).WriteSARIF(&buf, "1.2.3", root); err != nil {
		t.Fatal(err)
	}
	var log map[string]any
	if err := json.Unmarshal(bytes.ReplaceAll(buf.Bytes(), []byte(tty.FileURL(parent)), []byte("file:///src")), &log); err != nil {
		t.Fatal(err)
	}
	// One rule, and one that is opt-in and about security, show the format. The text of the
	// others can change.
	driver := log["runs"].([]any)[0].(map[string]any)["tool"].(map[string]any)["driver"].(map[string]any)
	rules := driver["rules"].([]any)
	driver["rules"] = []any{rules[0], rules[ruleIndex(RuleRequestInRedirect)]}
	got, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(filepath.Join("testdata", "golden.sarif"))
	if err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.WriteFile(filepath.Join("testdata", "golden.sarif"), append(got, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	if !bytes.Equal(got, bytes.TrimSpace(want)) {
		t.Errorf("the log is not equal to the golden file; got:\n%s", got)
	}
}

// fixable writes the file count.go below root, and returns a finding with a fix
// of two edits in it. The second edit is after characters that are not ASCII.
func fixable(t *testing.T, root string) Finding {
	t.Helper()
	const src = "package count\n\nfunc Get() int64 {\n\t/* é\U0001F600 */ return n\n}\n"
	file := filepath.Join(root, "count", "count.go")
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	n, imports := strings.Index(src, "n\n}"), strings.Index(src, "\nfunc")
	return analyzed(t, Finding{
		Rule: RuleMixedAtomic, Severity: SeverityWarning, Message: "n is read without sync/atomic",
		File: file, Line: 4, Column: 22, Package: "example.com/app/count", Symbol: "Get",
		Fixes: []SuggestedFix{{Message: "Use atomic.LoadInt64", Edits: []TextEdit{
			{File: file, Start: n, End: n + 1, NewText: "atomic.LoadInt64(&n)"},
			{File: file, Start: imports, End: imports, NewText: "\nimport \"sync/atomic\"\n"},
		}}},
	})[0]
}

// TestSARIFFixes checks that the log has only complete fixes.
func TestSARIFFixes(t *testing.T) {
	root := t.TempDir()
	good := fixable(t, root)
	missing, outside := good, good
	missing.Fixes = []SuggestedFix{{Message: "x", Edits: append(slices.Clone(good.Fixes[0].Edits), TextEdit{File: filepath.Join(root, "none.go")})}}
	outside.Fixes = []SuggestedFix{{Message: "x", Edits: []TextEdit{{File: good.File, Start: 1, End: 1 << 20, FileHash: good.Fixes[0].Edits[0].FileHash}}}}
	var buf bytes.Buffer
	if err := NewReport([]Finding{good, missing, outside}, nil, root).WriteSARIF(&buf, "1", root); err != nil {
		t.Fatal(err)
	}
	var log sarifLog
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	results := log.Runs[0].Results
	if len(results[1].Fixes) != 0 || len(results[2].Fixes) != 0 {
		t.Errorf("the log has a fix without its source: %+v, %+v", results[1].Fixes, results[2].Fixes)
	}
	if len(results[0].Fixes) != 1 || len(results[0].Fixes[0].ArtifactChanges) != 1 {
		t.Fatalf("want one fix of one file, got %+v", results[0].Fixes)
	}
	var got []sarifRegion
	for _, r := range results[0].Fixes[0].ArtifactChanges[0].Replacements {
		got = append(got, r.DeletedRegion)
	}
	// The emoji has 2 units.
	if want := []sarifRegion{{2, 1, 2, 1}, {4, 19, 4, 20}}; !slices.Equal(got, want) {
		t.Errorf("regions = %+v, want %+v", got, want)
	}
}

// TestVulnerabilityModule checks that a run of only the module security has all the rules about vulnerabilities.
func TestVulnerabilityModule(t *testing.T) {
	for _, rule := range Rules {
		if rule.Consequence == ConsequenceVulnerability && rule.Module != ModuleSecurity {
			t.Errorf("%s is about a vulnerability, but it is in the module %s", rule.ID, rule.Module)
		}
	}
}

// TestSARIFRules checks what GitHub code scanning reads from the rules.
func TestSARIFRules(t *testing.T) {
	for _, rule := range Rules {
		config, properties := sarifConfigOf(rule), sarifPropertiesOf(rule)
		if off := config.Enabled != nil && !*config.Enabled; off != (rule.Selection == OnRequest) {
			t.Errorf("%s: a default run omits the rule: %t", rule.ID, off)
		}
		security := rule.Module == ModuleSecurity
		if slices.Contains(properties.Tags, "security") != security || (properties.SecuritySeverity != "") != security {
			t.Errorf("%s of the module %s has the properties %+v", rule.ID, rule.Module, properties)
		}
	}
}

// TestSARIFEmpty checks that a log without findings has an empty list
// of results. Without the list, the log means that no analysis ran.
func TestSARIFEmpty(t *testing.T) {
	var buf bytes.Buffer
	if err := NewReport(nil, nil, "").WriteSARIF(&buf, "1.2.3", ""); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"results": []`) {
		t.Errorf("want an empty results list, got:\n%s", buf.String())
	}
	if strings.Contains(buf.String(), "invocations") {
		t.Errorf("no package is missing, got:\n%s", buf.String())
	}
}

// A log without the results of a package says that the run failed, and why.
func TestSARIFMissing(t *testing.T) {
	rep := NewReport(nil, nil, "")
	rep.Missing = []MissingPackage{{Package: "example.com/a", Error: "a.go:1:1: undefined: x"}}
	var buf bytes.Buffer
	if err := rep.With(nil, nil).WriteSARIF(&buf, "1.2.3", ""); err != nil {
		t.Fatal(err)
	}
	const want = `"invocations":[{"executionSuccessful":false,"toolExecutionNotifications":[{"level":"error",` +
		`"message":{"text":"gotcha did not analyze the package example.com/a: a.go:1:1: undefined: x"}}]}]`
	var log bytes.Buffer
	if err := json.Compact(&log, buf.Bytes()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), want) {
		t.Errorf("got:\n%s\nwant %s", log.String(), want)
	}
}

// TestSARIFColumns checks that columns count UTF-16 code units, not
// bytes.
func TestSARIFColumns(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "a.go")
	// "é" has 2 bytes and 1 unit; the emoji has 4 bytes and 2 units.
	if err := os.WriteFile(file, []byte("package a\n/* é\U0001F600 */ var X int\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	findings := []Finding{
		{Rule: RuleUnsafeAlign, Severity: SeverityWarning, File: file, Line: 2, Column: 14},
		{Rule: RuleUnsafeAlign, Severity: SeverityWarning, File: file, Line: 9, Column: 14},                           // no such line
		{Rule: RuleUnsafeAlign, Severity: SeverityWarning, File: filepath.Join(root, "none.go"), Line: 2, Column: 14}, // no such file
	}
	var buf bytes.Buffer
	if err := NewReport(findings, nil, root).WriteSARIF(&buf, "1", root); err != nil {
		t.Fatal(err)
	}
	var log sarifLog
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	for i, want := range []int{11, 14, 14} {
		if got := log.Runs[0].Results[i].Locations[0].PhysicalLocation.Region.StartColumn; got != want {
			t.Errorf("result %d: startColumn = %d, want %d", i, got, want)
		}
	}
}

// TestSARIFContent checks the parts of the log that code-scanning tools
// read.
func TestSARIFContent(t *testing.T) {
	root := t.TempDir()
	var buf bytes.Buffer
	if err := NewReport(Prepare(sample(root)), nil, root).WriteSARIF(&buf, "1.2.3", root); err != nil {
		t.Fatal(err)
	}
	var log sarifLog
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	if log.Version != "2.1.0" || len(log.Runs) != 1 {
		t.Fatalf("want version 2.1.0 with one run, got %q with %d", log.Version, len(log.Runs))
	}
	run := log.Runs[0]
	if len(run.Tool.Driver.Rules) != len(Rules) {
		t.Errorf("the driver lists %d rules, want %d", len(run.Tool.Driver.Rules), len(Rules))
	}
	if len(run.Results) != 3 {
		t.Fatalf("got %d results, want 3", len(run.Results))
	}
	for _, res := range run.Results {
		if rule := run.Tool.Driver.Rules[res.RuleIndex]; rule.ID != res.RuleID {
			t.Errorf("ruleIndex of %s points to %s", res.RuleID, rule.ID)
		}
		if res.PartialFingerprints["gotcha/v1"] == "" {
			t.Errorf("%s: no fingerprint", res.RuleID)
		}
		loc := res.Locations[0].PhysicalLocation.ArtifactLocation
		switch res.RuleID {
		case RuleUnlockedFieldAccess:
			if loc.URI != "store/store.go" || loc.URIBaseID != srcRoot {
				t.Errorf("want a URI relative to the root, got %+v", loc)
			}
			if len(res.CodeFlows) != 1 || len(res.CodeFlows[0].ThreadFlows[0].Locations) != 2 {
				t.Fatalf("want one code flow with 2 steps, got %+v", res.CodeFlows)
			}
			step := res.CodeFlows[0].ThreadFlows[0].Locations[0].Location
			if step.Message == nil || step.Message.Text != "guard inferred from 9 of 10 accesses" || step.PhysicalLocation.Region.StartLine != 12 {
				t.Errorf("wrong first step: %+v", step)
			}
			if got := res.Locations[0].LogicalLocations[0].FullyQualifiedName; got != "example.com/app/store.(*Store).Peek" {
				t.Errorf("logical location = %q", got)
			}
		case RuleReadonlyMutation:
			if loc.URI != "mem/a%20b.go" {
				t.Errorf("want an escaped URI, got %q", loc.URI)
			}
			if res.Level != "error" || len(res.CodeFlows) != 0 {
				t.Errorf("want level error and no code flow, got %q and %d", res.Level, len(res.CodeFlows))
			}
		case RuleUnsafeAlign:
			if !strings.HasPrefix(loc.URI, "file:///") || loc.URIBaseID != "" {
				t.Errorf("a file outside the root needs an absolute URI, got %+v", loc)
			}
		}
	}
}

func TestTextAndJSON(t *testing.T) {
	root := t.TempDir()
	rep := NewReport(Prepare(sample(root)), []LockMatrixReport{{Struct: "Store"}}, root)
	var text bytes.Buffer
	if err := rep.WriteText(&text, TextOptions{Dir: root}); err != nil {
		t.Fatal(err)
	}
	want := "store/store.go:40:9: warning: field Store.items is read without Store.mu [unlocked-field-access]\n" +
		"\tsymbol: (*Store).Peek\n" +
		"\tstore/store.go:12:2: guard inferred from 9 of 10 accesses\n"
	if !strings.Contains(text.String(), want) {
		t.Errorf("text output:\n%s\nwant it to contain:\n%s", text.String(), want)
	}

	var buf bytes.Buffer
	if err := rep.WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	var back Report
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	if back.Summary.Total != 3 || back.Summary.BySeverity[SeverityError] != 1 || back.Summary.ByRule[RuleUnsafeAlign] != 1 || back.Summary.Structs != 1 {
		t.Errorf("wrong summary: %+v", back.Summary)
	}
	// An empty report has an empty list, not null: clients iterate it.
	buf.Reset()
	if err := NewReport(nil, nil, root).WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"findings": []`) {
		t.Errorf("want an empty findings list, got:\n%s", buf.String())
	}
}
