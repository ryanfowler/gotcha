package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestRemovalInLoop(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleRemovalInLoop, `package p

import (
	"slices"
	"strings"
)

type item struct {
	name  string
	state int
}

func (i item) old() bool { return i.state > 3 }

type store struct{ items []item }

func BadRange(items []item) []item {
	for i, it := range items {
		if it.old() {
			items = append(items[:i], items[i+1:]...) // want "does not examine the element after the removed one; the loop also uses the length from before the removal, so a later removal can panic"
		}
	}
	return items
}

func BadField(s *store) {
	for i := range s.items {
		if s.items[i].state == 3 {
			s.items = append(s.items[:i], s.items[i+1:]...) // want "does not examine the element after"
		}
	}
}

func BadCount(items []item) []item {
	for i := 0; i < len(items); i++ {
		if items[i].old() {
			items = append(items[:i], items[i+1:]...) // want "the element after the removed one; use slices.DeleteFunc"
		}
	}
	return items
}

func BadDelete(items []item) []item {
	for i, it := range items {
		if it.old() {
			items = slices.Delete(items, i, i+1) // want "a later removal can panic"
		}
	}
	return items
}

func BadDecrement(items []item) []item {
	for i, it := range items {
		if it.old() {
			items = append(items[:i], items[i+1:]...) // want "a later removal can panic"
			i--
		}
	}
	return items
}

func BadNested(items []item, gone []string) []item {
	for i, it := range items {
		for _, name := range gone {
			if it.name == name {
				items = append(items[:i], items[i+1:]...) // want "a later removal can panic"
			}
		}
	}
	return items
}

func BadKeepOne(items []item, keep string) []item {
	for i, it := range items {
		if !strings.EqualFold(it.name, keep) {
			items = append(items[:i], items[i+1:]...) // want "a later removal can panic"
		}
	}
	return items
}

func BadGuard(items []item, mode, target string) []item {
	for i, it := range items {
		if mode == target && it.old() {
			items = append(items[:i], items[i+1:]...) // want "a later removal can panic"
		}
	}
	return items
}

func GoodFixedName(items []item) []item {
	for i, it := range items {
		if it.name == "main" {
			items = append(items[:i], items[i+1:]...)
		}
	}
	return items
}

func BadEmptyName(items []item) []item {
	for i, it := range items {
		if it.name == "" {
			items = append(items[:i], items[i+1:]...) // want "a later removal can panic"
		}
	}
	return items
}

func GoodBreak(items []item) []item {
	for i, it := range items {
		if it.old() {
			items = append(items[:i], items[i+1:]...)
			break
		}
	}
	return items
}

func GoodReturn(s *store) {
	for i, it := range s.items {
		if it.old() {
			s.items = append(s.items[:i], s.items[i+1:]...)
			return
		}
	}
}

func GoodOne(items []item, name string) []item {
	for i, it := range items {
		if it.name == name {
			items = append(items[:i], items[i+1:]...)
		}
	}
	return items
}

func GoodOneFold(items []item, name string) []item {
	for i, it := range items {
		if strings.EqualFold(it.name, name) {
			items = append(items[:i], items[i+1:]...)
		}
	}
	return items
}

func GoodDecrement(items []item) []item {
	for i := 0; i < len(items); i++ {
		if items[i].old() {
			items = append(items[:i], items[i+1:]...)
			i--
		}
	}
	return items
}

func GoodElse(items []item) []item {
	for i := 0; i < len(items); {
		if items[i].old() {
			items = append(items[:i], items[i+1:]...)
		} else {
			i++
		}
	}
	return items
}

func GoodBackward(items []item) []item {
	for i := len(items) - 1; i >= 0; i-- {
		if items[i].old() {
			items = append(items[:i], items[i+1:]...)
		}
	}
	return items
}

func GoodCopy(items []item) (out [][]item) {
	for i := range items {
		out = append(out, append(items[:i:i], items[i+1:]...))
	}
	return out
}

func GoodOther(items, others []item) []item {
	for i, it := range items {
		if it.old() {
			others = append(others[:i], others[i+1:]...)
		}
	}
	return others
}

func GoodOuter(s *store, limit int) {
	for len(s.items) > limit {
		for i, it := range s.items {
			if it.old() {
				s.items = append(s.items[:i], s.items[i+1:]...)
				break
			}
		}
	}
}
`)
}
