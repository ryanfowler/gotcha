package engine_test

import (
	"slices"
	"testing"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

func TestParseAndFormatPath(t *testing.T) {
	cases := []struct {
		raw  string
		want []engine.PathStep
	}{
		{"", nil},
		{".a.b", []engine.PathStep{{Kind: engine.StepField, Name: "a"}, {Kind: engine.StepField, Name: "b"}}},
		{".cells[0].data[12]", []engine.PathStep{
			{Kind: engine.StepField, Name: "cells"},
			{Kind: engine.StepIndex, Index: 0},
			{Kind: engine.StepField, Name: "data"},
			{Kind: engine.StepIndex, Index: 12},
		}},
		{`*["a"].x`, []engine.PathStep{
			{Kind: engine.StepDeref},
			{Kind: engine.StepMapKey, Name: "a"},
			{Kind: engine.StepField, Name: "x"},
		}},
		{`*[-1].x`, []engine.PathStep{
			{Kind: engine.StepDeref},
			{Kind: engine.StepIndex, Index: -1},
			{Kind: engine.StepField, Name: "x"},
		}},
		{".ptr*.items[?].~", []engine.PathStep{
			{Kind: engine.StepField, Name: "ptr"},
			{Kind: engine.StepDeref},
			{Kind: engine.StepField, Name: "items"},
			{Kind: engine.StepAnyElem},
			{Kind: engine.StepSomeState},
		}},
		{".m[]", []engine.PathStep{{Kind: engine.StepField, Name: "m"}, {Kind: engine.StepMapBody}}},
		{".s[*]", []engine.PathStep{{Kind: engine.StepField, Name: "s"}, {Kind: engine.StepAllElems}}},
		{".s[0..]", []engine.PathStep{{Kind: engine.StepField, Name: "s"}, {Kind: engine.StepSliceRange}}},
		{".~writer", []engine.PathStep{{Kind: engine.StepSomeState, Name: "writer"}}},
		{".conn*.~reader", []engine.PathStep{
			{Kind: engine.StepField, Name: "conn"},
			{Kind: engine.StepDeref},
			{Kind: engine.StepSomeState, Name: "reader"},
		}},
	}
	for _, tc := range cases {
		got, ok := engine.ParsePath(tc.raw)
		if !ok {
			t.Fatalf("ParsePath(%q) failed", tc.raw)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("ParsePath(%q) = %+v, want %+v", tc.raw, got, tc.want)
		}
		if roundTrip := engine.FormatPath(got); roundTrip != tc.raw {
			t.Errorf("FormatPath(%q) = %q", tc.raw, roundTrip)
		}
	}
	for _, bad := range []string{"[abc]", "foo", ".", "[1", `["unterminated]`} {
		if _, ok := engine.ParsePath(bad); ok {
			t.Errorf("ParsePath(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestOverlapsSeparatesPointerAndMapBody(t *testing.T) {
	root := new(ssa.Alloc)
	prefix := engine.Location{Root: root, Path: ".a"}
	for _, path := range []string{".a*", ".a[]", ".a*.b", ".a.b[]"} {
		other := engine.Location{Root: root, Path: path}
		if prefix.Overlaps(other) || other.Overlaps(prefix) {
			t.Errorf("%q and %q unexpectedly overlap", prefix.Path, other.Path)
		}
	}
}
