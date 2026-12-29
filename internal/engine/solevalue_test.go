package engine

import (
	"testing"

	"golang.org/x/tools/go/ssa"
)

// TestSoleValue checks which variables v have only one value. A function literal captures each of them, so that the SSA form keeps the variable.
func TestSoleValue(t *testing.T) {
	t.Parallel()
	program := buildProgram(t, `package p

import "errors"

type node struct {
	next *node
	err  error
}

func use(any)            {}
func next(err error) error { return err }

func one(err error) {
	var v error
	func() { v = next(err) }()
	use(v)
}

func recursive() {
	var v func(n int)
	v = func(n int) { v(n - 1) }
	v(3)
}

func each(errs []error) {
	var v error
	add := func(err error) { v = errors.Join(v, err) }
	for _, err := range errs {
		add(err)
	}
}

func iterator(all func(yield func(error) bool)) {
	var v error
	for err := range all {
		v = errors.Join(err, v)
	}
	use(v)
}

func field() {
	var v *node
	func() { v = v.next }()
	use(v)
}

func object(err error) {
	var v *node
	func() { v = &node{next: v, err: err} }()
	use(v)
}

func structure() {
	var v node
	func() { v = node{next: v.next} }()
	use(v)
}

func two(err error) {
	var v, w error
	set := func() { w = errors.Join(v, err) }
	func() { v = next(w) }()
	set()
	use(v)
}

func from(err error) {
	var v, w error
	set := func() { w = errors.Join(w, err) }
	func() { v = next(w) }()
	set()
	use(v)
}
`)
	want := map[string]bool{
		"one": true, "recursive": true, "each": false, "iterator": false, "field": false, "object": false, "structure": false, "two": false,
		"from": true, // the value of v is always the result of the call
	}
	asked := 0
	for _, fn := range program.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if variable, ok := instr.(*ssa.Alloc); ok && variable.Comment == "v" {
					asked++
					if _, isSole := SoleValue(variable); isSole != want[fn.Name()] {
						t.Errorf("%s: SoleValue is %t", fn.Name(), isSole)
					}
				}
			}
		}
	}
	if asked != len(want) {
		t.Errorf("%d variables, want %d", asked, len(want))
	}
}
