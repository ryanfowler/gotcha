package inspect

import "testing"

// TestResourceIDs tests that a fact about a helper names one kind of resource.
func TestResourceIDs(t *testing.T) {
	known := make(map[string]*Resource)
	check := func(r *Resource) {
		if r.ID == "" {
			t.Errorf("the resource %q has no ID", r.Name)
		}
		if other := known[r.ID]; other != nil && other != r {
			t.Errorf("the resources %q and %q have the same ID %q", other.Name, r.Name, r.ID)
		}
		known[r.ID] = r
		if resourceWithID[r.ID] != r && r != PipeWriter { // no helper gives a PipeWriter
			t.Errorf("the ID %q does not lead to its resource", r.ID)
		}
	}
	for r := range Acquirers.Values() {
		check(r)
	}
	check(OpenReader)
	check(PipeWriter)
}
