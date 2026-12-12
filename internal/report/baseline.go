package report

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Fingerprint returns the stable identifier of a finding: a truncated
// SHA-256 hash of the rule, the package, the symbol, and the name of
// the file.
//
// The hash does not include the directory of the file. The package path
// names the directory already, and it is the same in every checkout.
// The hash does not include the line number. An edit above a finding
// moves the finding and keeps its identifier, so a baseline stays valid.
// Two findings of one rule in one function have the same identifier; a
// Baseline counts them.
func Fingerprint(f Finding) string {
	h := sha256.New()
	for _, part := range []string{f.Rule, f.Package, f.Symbol, filepath.Base(f.File)} {
		// The length prefix keeps ("ab", "c") apart from ("a", "bc").
		fmt.Fprintf(h, "%d:%s\n", len(part), part)
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// RelPath returns the path of file relative to root, with forward
// slashes. A file outside root keeps its full path.
func RelPath(file, root string) string {
	if root != "" {
		if rel, err := filepath.Rel(root, file); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			file = rel
		}
	}
	return filepath.ToSlash(file)
}

// Prepare makes a list of findings ready for output. It sorts the
// findings by position, keeps one finding of a rule at a position, and
// gives each finding its identifier.
func Prepare(findings []Finding) []Finding {
	out := slices.Clone(findings)
	slices.SortStableFunc(out, func(a, b Finding) int {
		return cmp.Or(
			cmp.Compare(a.File, b.File),
			cmp.Compare(a.Line, b.Line),
			cmp.Compare(a.Column, b.Column),
			cmp.Compare(a.Rule, b.Rule),
			cmp.Compare(a.Message, b.Message),
		)
	})
	out = slices.CompactFunc(out, func(a, b Finding) bool {
		return a.File == b.File && a.Line == b.Line && a.Column == b.Column && a.Rule == b.Rule
	})
	for i := range out {
		out[i].ID = Fingerprint(out[i])
	}
	return out
}

// baselineVersion is the version of the baseline file format.
const baselineVersion = 1

// Baseline is a set of accepted findings. A project with old findings
// records them in a baseline file; goguard then reports only the
// findings that are new.
type Baseline struct {
	Version int             `json:"version"`
	Entries []BaselineEntry `json:"findings"`
}

// BaselineEntry accepts Count findings with one identifier. The other
// fields are for the reader of the file; only ID and Count are used.
type BaselineEntry struct {
	ID      string `json:"id"`
	Count   int    `json:"count"`
	Rule    string `json:"rule"`
	Package string `json:"package"`
	Symbol  string `json:"symbol"`
	File    string `json:"file"`
}

// NewBaseline returns a baseline that accepts the given findings. The
// findings must have identifiers; see Prepare.
func NewBaseline(findings []Finding, root string) *Baseline {
	b := &Baseline{Version: baselineVersion, Entries: []BaselineEntry{}}
	index := make(map[string]int)
	for _, f := range findings {
		i, ok := index[f.ID]
		if !ok {
			i = len(b.Entries)
			index[f.ID] = i
			b.Entries = append(b.Entries, BaselineEntry{
				ID: f.ID, Rule: f.Rule, Package: f.Package, Symbol: f.Symbol, File: RelPath(f.File, root),
			})
		}
		b.Entries[i].Count++
	}
	slices.SortFunc(b.Entries, func(x, y BaselineEntry) int {
		return cmp.Or(cmp.Compare(x.File, y.File), cmp.Compare(x.Symbol, y.Symbol), cmp.Compare(x.Rule, y.Rule), cmp.Compare(x.ID, y.ID))
	})
	return b
}

// LoadBaseline reads a baseline file.
func LoadBaseline(path string) (*Baseline, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b := new(Baseline)
	if err := json.Unmarshal(data, b); err != nil {
		return nil, fmt.Errorf("baseline %s: %w", path, err)
	}
	if b.Version != baselineVersion {
		return nil, fmt.Errorf("baseline %s: version %d is not supported; write the baseline again", path, b.Version)
	}
	return b, nil
}

// Save writes the baseline to a file.
func (b *Baseline) Save(path string) error {
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// Filter returns the findings that the baseline does not accept. If an
// identifier has more findings than the baseline counts, the last ones
// in the list are returned.
func (b *Baseline) Filter(findings []Finding) []Finding {
	left := make(map[string]int, len(b.Entries))
	for _, e := range b.Entries {
		left[e.ID] += max(e.Count, 1)
	}
	out := []Finding{}
	for _, f := range findings {
		if left[f.ID] > 0 {
			left[f.ID]--
			continue
		}
		out = append(out, f)
	}
	return out
}
