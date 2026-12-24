package races_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestPoolOfOneObject has a pool that always gives the same map, and a pool that makes a
// new map.
func TestPoolOfOneObject(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"shared/p.go": `package shared

import "sync"

type cache struct{ pool *sync.Pool }

func newCache(paths map[string]int) *cache {
	return &cache{pool: &sync.Pool{New: func() any { return paths }}}
}

func (c *cache) Paths() map[string]int {
	paths := c.pool.Get().(map[string]int)
	defer c.pool.Put(paths)
	return paths
}

var _ = newCache
`,
		"mixed/p.go": `package mixed

import "sync"

type cache struct{ pool *sync.Pool }

func newCache(paths map[string]int) *cache {
	return &cache{pool: &sync.Pool{New: func() any { return paths }}}
}

var others sync.Pool

func Other() map[string]int {
	paths := others.Get().(map[string]int)
	defer others.Put(paths)
	return paths // want "pooled object"
}

var _ = newCache
`,
		"owned/p.go": `package owned

import "sync"

type cache struct{ pool *sync.Pool }

func newCache(n int) *cache {
	return &cache{pool: &sync.Pool{New: func() any { return make(map[string]int, n) }}}
}

func (c *cache) Paths() map[string]int {
	paths := c.pool.Get().(map[string]int)
	defer c.pool.Put(paths)
	return paths // want "pooled object"
}

var _ = newCache
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RulePoolUseAfterPut: true}})
	analyzertest.Run(t, dir, diagOnly(a), "shared", "mixed", "owned")
}
