package outcome

import (
	"cmp"
	"iter"
	"slices"
)

// table is a small map with keys in order. A copy costs nothing until one of the two tables changes.
type table[V any] struct {
	entries []entry[V]
	shared  bool // a different table, or a loop over the entries, also uses entries
}

type entry[V any] struct {
	key   int
	value V
}

func (t *table[V]) find(key int) (int, bool) {
	return slices.BinarySearchFunc(t.entries, key, func(e entry[V], key int) int { return cmp.Compare(e.key, key) })
}

func (t *table[V]) get(key int) (value V, ok bool) {
	if i, ok := t.find(key); ok {
		return t.entries[i].value, true
	}
	return value, false
}

func (t *table[V]) set(key int, value V) {
	i, ok := t.find(key)
	if t.shared {
		t.entries, t.shared = append(make([]entry[V], 0, len(t.entries)+4), t.entries...), false
	}
	if ok {
		t.entries[i].value = value
	} else {
		t.entries = slices.Insert(t.entries, i, entry[V]{key, value})
	}
}

func (t *table[V]) delete(key int) {
	if _, ok := t.find(key); ok {
		t.deleteFunc(func(other int, _ V) bool { return other == key })
	}
}

// deleteFunc deletes the entries for which drop is true.
func (t *table[V]) deleteFunc(drop func(key int, value V) bool) {
	first := slices.IndexFunc(t.entries, func(e entry[V]) bool { return drop(e.key, e.value) })
	if first < 0 {
		return
	}
	kept := t.entries[:first]
	if t.shared {
		kept, t.shared = append(make([]entry[V], 0, len(t.entries)), kept...), false
	}
	for _, e := range t.entries[first+1:] {
		if !drop(e.key, e.value) {
			kept = append(kept, e)
		}
	}
	t.entries = kept
}

func (t *table[V]) clone() table[V] {
	t.shared = true
	return *t
}

// all returns the entries that t has now. The loop can change t.
func (t *table[V]) all() iter.Seq2[int, V] {
	t.shared = true
	entries := t.entries
	return func(yield func(int, V) bool) {
		for _, e := range entries {
			if !yield(e.key, e.value) {
				return
			}
		}
	}
}
