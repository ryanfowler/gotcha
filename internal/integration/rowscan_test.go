package integration

import (
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// Only a value that does not fit makes Scan of a row fail, and the code does not show the columns. A leak that needs this failure has no
// proof. The other leaks of the same function have one.
func TestLeakAfterRowScan(t *testing.T) {
	dir := clitest.WriteModule(t, map[string]string{"a.go": `package demo

import "database/sql"

func Names(db *sql.DB) (all []string, err error) {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		all = append(all, name)
	}
	return all, rows.Err()
}

func First(db *sql.DB) (name string, err error) {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return "", err
	}
	if rows.Next() {
		if err := rows.Scan(&name); err != nil {
			return "", err
		}
	}
	return name, nil
}
`})
	found := clitest.JSONReportIn(t, dir, "--enable="+report.RuleResourceLeak, ".").Findings
	if len(found) != 2 {
		t.Fatalf("%d findings, want 2: %v", len(found), found)
	}
	for _, f := range found {
		switch doubts := strings.Join(f.Assumptions, " "); f.Symbol {
		case "Names":
			if f.Confidence != report.ConfidenceLikely || !strings.Contains(doubts, "Scan at a.go:12 cannot convert") {
				t.Errorf("Names: %s %q, want an assumption about the value", f.Confidence, doubts)
			}
		case "First":
			if f.Confidence != report.ConfidenceProven {
				t.Errorf("First: %s %q, want a proof", f.Confidence, doubts)
			}
		}
	}
}
