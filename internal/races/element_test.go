package races_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestLoopElement tests a loop that gives each goroutine the address of an element of a
// slice. Each iteration writes another element.
func TestLoopElement(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{"p/p.go": `package p

import "sync"

type view struct {
	id      string
	visible bool
}

func Range(ids []string) []view {
	views := make([]view, len(ids))
	var wg sync.WaitGroup
	for i, id := range ids {
		views[i] = view{id: id}
		wg.Add(1)
		go func(v *view) {
			defer wg.Done()
			v.visible = v.id != ""
		}(&views[i])
	}
	wg.Wait()
	return views
}

func Count(ids []string) []*view {
	views := make([]*view, len(ids))
	for i := range views {
		views[i] = &view{}
	}
	var wg sync.WaitGroup
	for i := 0; i < len(views); i++ {
		views[i].id = ids[i]
		wg.Add(1)
		go func(v *view) {
			defer wg.Done()
			v.visible = v.id != ""
		}(views[i])
	}
	wg.Wait()
	return views
}

// The same iteration writes the element after the go statement.
func After(ids []string) []view {
	views := make([]view, len(ids))
	var wg sync.WaitGroup
	for i, id := range ids {
		wg.Add(1)
		go func(v *view) {
			defer wg.Done()
			v.visible = v.id != ""
		}(&views[i])
		views[i].id = id // want "no lock or synchronization orders the two accesses"
	}
	wg.Wait()
	return views
}

// The goroutines can still run after their loop.
func SecondLoop(ids []string) []view {
	views := make([]view, len(ids))
	var wg sync.WaitGroup
	for i := range views {
		wg.Add(1)
		go func(v *view) {
			defer wg.Done()
			v.visible = v.id != ""
		}(&views[i])
	}
	for i := range views {
		views[i].id = ids[i] // want "no lock or synchronization orders the two accesses"
	}
	wg.Wait()
	return views
}

func SecondLoopPointers(ids []string) []*view {
	views := make([]*view, len(ids))
	for i := range views {
		views[i] = &view{}
	}
	var wg sync.WaitGroup
	for i := 0; i < len(views); i++ {
		wg.Add(1)
		go func(v *view) {
			defer wg.Done()
			v.visible = v.id != ""
		}(views[i])
	}
	for i := 0; i < len(views); i++ {
		views[i].id = ids[i] // want "no lock or synchronization orders the two accesses"
	}
	wg.Wait()
	return views
}

func AfterLoop(ids []string) []view {
	views := make([]view, len(ids))
	var wg sync.WaitGroup
	for i := range views {
		wg.Add(1)
		go func(v *view) {
			defer wg.Done()
			v.visible = v.id != ""
		}(&views[i])
	}
	views[0].id = "first" // want "no lock or synchronization orders the two accesses"
	wg.Wait()
	return views
}

// Each iteration writes the same element.
func Same(ids []string) []view {
	views := make([]view, 1)
	var wg sync.WaitGroup
	for _, id := range ids {
		views[0] = view{id: id} // want "no lock or synchronization orders the two accesses"
		wg.Add(1)
		go func(v *view) {
			defer wg.Done()
			v.visible = v.id != ""
		}(&views[0])
	}
	wg.Wait()
	return views
}
`})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true}})
	analyzertest.Run(t, dir, diagOnly(a), "p")
}
