package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestLostFieldWrite(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleLostFieldWrite, `package p

type size struct{ width int }

type item struct {
	name string
	done bool
	size size
	next *item
	tags []string
}

func use(item)      {}
func change(*item)  {}

func BadRange(items []item) {
	for _, it := range items {
		it.done = true // want "this code sets it.done, but the variable of the loop is a copy of the element and no code reads it after this, so the element keeps the old value"
	}
}

func BadNested(items []item) {
	for _, it := range items {
		if it.name == "" {
			it.size.width = 1 // want "this code sets it.size.width"
		}
	}
}

func BadMap(items map[string]item) {
	for _, it := range items {
		it.done = true // want "so the map keeps the old value"
	}
}

func BadLookup(items map[string]item, key string) {
	if it, ok := items[key]; ok {
		it.done = true // want "the lookup gives a copy of the element and no code reads it after this"
	}
}

func BadOtherRead(items []item) {
	for _, it := range items {
		it.done = true // want "this code sets it.done"
		println(it.name)
	}
}

func GoodPart(items []item) {
	for _, it := range items {
		it.size.width = 1
		println(it.size == size{})
	}
}

func GoodSame(items []item) {
	for _, it := range items {
		tags := it.tags
		tags[0] = ""
		it.tags = tags
	}
}

func GoodEmpty(items []item) {
	for _, it := range items {
		it.tags = []string{}
	}
}

func GoodKey(items map[size]int) {
	for key := range items {
		key.width = 0
	}
}

func (it item) BadReceiver(name string) {
	it.name = name // want "the receiver is a copy because it is not a pointer"
}

func GoodStored(items []item) {
	for i, it := range items {
		it.done = true
		items[i] = it
	}
}

func GoodMap(items map[string]item, key string) {
	it := items[key]
	it.done = true
	items[key] = it
}

func GoodUsed(items []item) {
	for _, it := range items {
		it.done = true
		use(it)
	}
}

func GoodRead(items []item) int {
	n := 0
	for _, it := range items {
		it.size.width += 2
		n += it.size.width
	}
	return n
}

func GoodAddress(items []item) {
	for _, it := range items {
		it.done = true
		change(&it)
	}
}

func GoodPointer(items []*item) {
	for _, it := range items {
		it.done = true
	}
}

func GoodShared(items []item) {
	for _, it := range items {
		it.next.done = true
		it.tags[0] = ""
	}
}

func (it item) GoodWith(name string) item {
	it.name = name
	return it
}

func (it item) GoodRelease() {
	it.next = nil
}

func GoodClosure(items []item) {
	for _, it := range items {
		it.done = true
		defer func() { use(it) }()
	}
}
`)
}
