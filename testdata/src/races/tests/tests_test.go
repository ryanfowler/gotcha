package tests

import "testing"

func TestRace(t *testing.T) {
	x := 0
	go func() { x = 1 }()
	t.Log(x) // want `x is read here and written`
}
