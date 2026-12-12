package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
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
	unsafePtr := Finding{
		Rule: RuleUintptrSafepoint, Severity: SeverityError,
		Message: "uintptr is converted back to unsafe.Pointer after a GC safepoint",
		File:    filepath.Join(root, "mem", "a b.go"), Line: 7, Column: 3, Package: "example.com/app/mem", Symbol: "Walk",
	}
	outside := Finding{
		Rule: RuleLegacyHeader, Severity: SeverityWarning, Message: "use of reflect.SliceHeader",
		File: filepath.Join(filepath.Dir(root), "other", "x.go"), Line: 3, Column: 1, Package: "example.com/other", Symbol: "F",
	}
	return []Finding{racy, unsafePtr, outside, racy}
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

// TestSARIFSchema validates the SARIF output against the official SARIF
// 2.1.0 JSON schema, with and without findings.
func TestSARIFSchema(t *testing.T) {
	compiler := jsonschema.NewCompiler()
	schema, err := compiler.Compile(filepath.Join("testdata", "sarif-schema-2.1.0.json"))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	for name, findings := range map[string][]Finding{
		"findings": Prepare(sample(root)),
		"empty":    nil,
	} {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := NewReport(findings, nil, root).WriteSARIF(&buf, "1.2.3", root); err != nil {
				t.Fatal(err)
			}
			doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(buf.Bytes()))
			if err != nil {
				t.Fatal(err)
			}
			if err := schema.Validate(doc); err != nil {
				t.Fatalf("the output is not valid SARIF 2.1.0: %v\n%s", err, buf.String())
			}
		})
	}
}

// TestSARIFSchemaRejects checks that the schema test can fail: a log
// with a wrong property is not valid.
func TestSARIFSchemaRejects(t *testing.T) {
	schema, err := jsonschema.NewCompiler().Compile(filepath.Join("testdata", "sarif-schema-2.1.0.json"))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := NewReport(Prepare(sample(t.TempDir())), nil, "").WriteSARIF(&buf, "1.2.3", ""); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string][2]string{
		"wrong level":      {`"level": "warning"`, `"level": "serious"`},
		"line 0":           {`"startLine": 40`, `"startLine": 0`},
		"wrong columnKind": {`"columnKind": "utf16CodeUnits"`, `"columnKind": "bytes"`},
		"no results list":  {`"results": [`, `"result": [`},
	} {
		broken := strings.Replace(buf.String(), change[0], change[1], 1)
		if broken == buf.String() {
			t.Fatalf("%s: the log does not have %s", name, change[0])
		}
		doc, err := jsonschema.UnmarshalJSON(strings.NewReader(broken))
		if err != nil {
			t.Fatal(err)
		}
		if schema.Validate(doc) == nil {
			t.Errorf("%s: the schema accepts a broken log", name)
		}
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
		{Rule: RuleLegacyHeader, Severity: SeverityWarning, File: file, Line: 2, Column: 14},
		{Rule: RuleLegacyHeader, Severity: SeverityWarning, File: file, Line: 9, Column: 14},                           // no such line
		{Rule: RuleLegacyHeader, Severity: SeverityWarning, File: filepath.Join(root, "none.go"), Line: 2, Column: 14}, // no such file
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
		if res.PartialFingerprints["goguard/v1"] == "" {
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
		case RuleUintptrSafepoint:
			if loc.URI != "mem/a%20b.go" {
				t.Errorf("want an escaped URI, got %q", loc.URI)
			}
			if res.Level != "error" || len(res.CodeFlows) != 0 {
				t.Errorf("want level error and no code flow, got %q and %d", res.Level, len(res.CodeFlows))
			}
		case RuleLegacyHeader:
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
	if err := rep.WriteText(&text, root); err != nil {
		t.Fatal(err)
	}
	want := "store/store.go:40:9: warning: field Store.items is read without Store.mu [unlocked-field-access]\n" +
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
	if back.Summary.Total != 3 || back.Summary.BySeverity[SeverityError] != 1 || back.Summary.ByRule[RuleLegacyHeader] != 1 || back.Summary.Structs != 1 {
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
