package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestUseAfterNotOK tests the use of the nil value after a failed type assertion or map lookup.
func TestUseAfterNotOK(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleUseAfterError, `package p

import (
	"errors"
	"log"
)

type table struct{ name string }

func (t *table) works() string { return "table" }

func (t *table) reads() string { return t.name }

type coded interface{ Code() string }

type gone struct{ obj any }

func BadField(obj any) {
	t, ok := obj.(*table)
	if !ok {
		log.Println("no table", t.name) // want "the value from the type assertion at p.go:19 is nil if the value has a different type, and this code then panics; do not use the value if the check fails"
		return
	}
	log.Println(t.name)
}

func BadMethod(obj any) string {
	t, ok := obj.(*table)
	if !ok {
		return t.reads() // want "this code then panics"
	}
	return ""
}

func BadElse(err error) error {
	if c, ok := err.(coded); ok {
		return errors.New(c.Code())
	} else {
		return errors.New(c.Code()) // want "this code then panics"
	}
}

func BadLogAndContinue(obj any) string {
	t, ok := obj.(*table)
	if !ok {
		log.Println("no table")
	}
	return t.name // want "this code then panics"
}

func BadAnd(obj any, all bool) string {
	t, ok := obj.(*table)
	if ok && all {
		return ""
	}
	return t.name // want "this code then panics"
}

func BadNested(obj any) {
	t, ok := obj.(*table)
	if !ok {
		g, ok := obj.(gone)
		if !ok {
			log.Println(t.name) // want "this code then panics"
			return
		}
		t, ok = g.obj.(*table)
		if !ok {
			log.Println(t.name) // want "this code then panics"
			return
		}
	}
	log.Println(t.name)
}

func BadMap(m map[string]*table, key string) string {
	t, ok := m[key]
	if !ok {
		return t.name // want "the value from the map lookup at p.go:77 is nil if the map does not have the key"
	}
	return t.name
}

// The zero value of a struct has fields.
func GoodStruct(obj any, m map[string]table) string {
	g, ok := obj.(table)
	if !ok {
		return g.name
	}
	t, ok := m["a"]
	if !ok {
		t.name = "new"
	}
	return t.name
}

func GoodReturn(obj any) string {
	t, ok := obj.(*table)
	if !ok {
		return ""
	}
	return t.name
}

func GoodNewValue(obj any, m map[string]*table) string {
	t, ok := obj.(*table)
	if !ok {
		t = &table{}
		log.Println(t.name)
	}
	u, ok := m["a"]
	if !ok {
		u = &table{}
		m["a"] = u
	}
	return t.name + u.name
}

// The method works with nil.
func GoodMethod(obj any) string {
	t, ok := obj.(*table)
	if !ok {
		return t.works()
	}
	return t.name
}

func GoodFatal(obj any) string {
	t, ok := obj.(*table)
	if !ok {
		log.Fatal("no table")
	}
	return t.name
}

func GoodNilCheck(obj any) string {
	t, ok := obj.(*table)
	if !ok {
		if t != nil {
			return t.name
		}
	}
	return ""
}

func GoodLoop(objs []any) {
	for _, obj := range objs {
		t, ok := obj.(*table)
		if !ok {
			continue
		}
		log.Println(t.name)
	}
}

func GoodOr(obj any) bool {
	t, ok := obj.(*table)
	return !ok || t.name == ""
}

func GoodParam[T coded](obj any) string {
	t, ok := obj.(T)
	if !ok {
		return t.Code()
	}
	return ""
}
`)
}
