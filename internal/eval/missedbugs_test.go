package eval

import (
	"strings"
	"testing"
)

// missedBugsFile lists corrected bugs that are not data races. A person read each commit before gotcha ran on its
// parent. STATUS.md has the results, and HISTORY.md has the method.
const missedBugsFile = "testdata/missedbugs.json"

// missedBug is one commit that corrects a bug.
type missedBug struct {
	Repo   string   `json:"repo"`   // owner and name on GitHub
	Commit string   `json:"commit"` // the correction
	Parent string   `json:"parent"` // the code with the bug
	Class  string   `json:"class"`
	Why    string   `json:"why"` // the bug in the parent
	At     []string `json:"at"`  // "file:line" in the parent
	// Half is "development" or "closed". Rules must not use the misses of the closed half.
	Half string `json:"half"`
	// Outside tells that the bug needs knowledge that is not in the code of the project.
	Outside    bool `json:"outside,omitempty"`
	ThirdParty bool `json:"third_party,omitempty"`
	// NotLoaded tells that gotcha could not load the package. The results do not count this bug.
	NotLoaded    bool   `json:"not_loaded,omitempty"`
	Found        string `json:"found,omitempty"` // the rule that finds the bug
	FoundDefault string `json:"found_default,omitempty"`
	// Miss and Reason tell why gotcha does not find a bug of the development half. Miss is "no-rule", "silent-rule",
	// "not-followed", or "outside".
	Miss   string `json:"miss,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// TestMissedBugsList checks that each bug has the necessary data, and that the closed half stays closed.
func TestMissedBugsList(t *testing.T) {
	var list []missedBug
	readJSON(t, missedBugsFile, &list)
	seen := make(map[string]bool)
	for _, bug := range list {
		id := bug.Repo + "/" + bug.Commit
		if seen[id] {
			t.Errorf("%s: the list has this commit two times", id)
		}
		seen[id] = true
		if strings.Count(bug.Repo, "/") != 1 || len(bug.Commit) != 40 || len(bug.Parent) != 40 || bug.Class == "" || bug.Why == "" || len(bug.At) == 0 {
			t.Errorf("%s: some data is missing", id)
		}
		switch bug.Half {
		case "development":
			missed := !bug.NotLoaded && bug.Found == ""
			if missed != (bug.Miss != "") || missed && bug.Reason == "" {
				t.Errorf("%s: only a miss must have a reason", id)
			}
		case "closed":
			if bug.Miss != "" || bug.Reason != "" {
				t.Errorf("%s: a bug of the closed half must have no reason", id)
			}
		default:
			t.Errorf("%s: wrong half %q", id, bug.Half)
		}
	}
}
