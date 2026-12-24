package races_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestWriteThroughShallowCopy(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"shallow/shallow.go": `package shallow

import "maps"

type Item struct {
	Schema *Schema
	Pos    struct{ Line int }
}

type Props struct {
	Items  *Item
	Labels map[string]string
	List   []int
}

type Schema struct {
	Props
	Name  string
	Other map[string]Schema
}

func Populate(s *Schema, resolve func(string) (*Schema, bool), other map[string]Schema) *Schema {
	result := *s
	if r, ok := resolve(s.Name); ok {
		result = *r
	}
	result.Other = other
	if result.Items != nil {
		result.Items.Schema = s  // want "this write also changes the original Schema.Props.Items: the copy at line 23 is shallow"
		result.Items.Pos.Line++  // want "this write also changes the original Schema.Props.Items"
	}
	result.Labels["a"] = "b" // want "this write also changes the original Schema.Props.Labels"
	result.List[0] = 1       // want "this write also changes the original Schema.Props.List"
	return &result
}

var schemas = map[string]*Schema{}

func FromMap(name string) *Schema {
	defer print(name)
	result := *schemas[name]
	result.Other = map[string]Schema{}
	result.Labels[name] = name // want "this write also changes the original Schema.Props.Labels"
	return &result
}

// The function replaces each reference before it changes the memory.
func Safe(s *Schema) *Schema {
	result := *s
	result.Labels = maps.Clone(s.Labels)
	result.Labels["a"] = "b"
	item := *s.Items
	result.Items = &item
	result.Items.Schema = s
	result.Name = "x"
	return &result
}

// The function replaces the struct that has the reference.
func ReplacesParent(s *Schema, p Props) *Schema {
	result := *s
	result.Props = p
	result.Other = map[string]Schema{}
	result.Labels["a"] = "b"
	return &result
}

// The original is a new object.
func OfNew() *Schema {
	s := &Schema{Props: Props{Labels: map[string]string{}}}
	result := *s
	result.Other = map[string]Schema{}
	result.Labels["a"] = "b"
	return &result
}

func clone(s *Schema) *Schema { return &Schema{} }

// The function that makes the object can make a new one.
func OfCall(s *Schema) *Schema {
	result := *clone(s)
	result.Other = map[string]Schema{}
	result.Labels["a"] = "b"
	return &result
}

// The function replaces the complete copy.
func Overwrites(s *Schema) *Schema {
	result := *s
	if s.Name == "" {
		return &result
	}
	result = *clone(s)
	result.Other = map[string]Schema{}
	result.Labels["a"] = "b"
	return &result
}

func (s *Schema) deepen() { s.Labels = maps.Clone(s.Labels) }

// A method can replace the reference.
func ByMethod(s *Schema) *Schema {
	result := *s
	result.Other = map[string]Schema{}
	result.deepen()
	result.Labels["a"] = "b"
	return &result
}

// The method can get the copy.
func ByAlias(s, other *Schema) *Schema {
	result := *s
	result.Other = map[string]Schema{}
	dst := &result
	if other != nil {
		dst = other
	}
	dst.deepen()
	result.Labels["a"] = "b"
	return &result
}

func AsInterface(s *Schema) any {
	result := *s
	result.Other = map[string]Schema{}
	var v any = &result
	v.(interface{ deepen() }).deepen()
	result.Labels["a"] = "b"
	return v
}

// The same condition controls the replacement and the write.
func IfPresent(s *Schema) *Schema {
	result := *s
	result.Other = map[string]Schema{}
	if s.Labels != nil {
		result.Labels = maps.Clone(s.Labels)
	}
	if s.Labels != nil {
		result.Labels["a"] = "b"
	}
	return &result
}

// Nothing shows that the function must not change the original.
func NoIntent(s *Schema) {
	view := *s
	view.Labels["a"] = "b"
}
`})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleWriteAfterCopy: true}})
	analyzertest.Run(t, dir, a, "shallow")
}
