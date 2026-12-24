package races_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
)

// TestOnceOfAnotherPackage has a method that uses a sync.Once to set a field, and
// a caller in another package.
func TestOnceOfAnotherPackage(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"requester/a.go": `package requester

import "sync"

type Work struct {
	once sync.Once
	stop chan struct{}
}

func (w *Work) Init() {
	w.once.Do(func() { w.stop = make(chan struct{}, 1) })
}

func (w *Work) Run() {
	w.Init()
	<-w.stop
}

func (w *Work) Stop() { w.stop <- struct{}{} }

func (w *Work) InitSometimes(ready bool) {
	if ready {
		w.Init()
	}
}
`,
		"caller/a.go": `package caller

import "requester"

func Good() {
	w := &requester.Work{}
	w.Init()
	go func() { w.Stop() }()
	w.Run()
}

func Bad() {
	w := &requester.Work{}
	go func() { w.Stop() }()
	w.Run() // want "w.stop is written here"
}

func BadSometimes(ready bool) {
	w := &requester.Work{}
	w.InitSometimes(ready)
	go func() { w.Stop() }()
	w.Run() // want "w.stop is written here"
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, diagOnly(races.NewAnalyzer(races.Config{})), "requester", "caller")
}
