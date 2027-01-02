package engine

import (
	"go/token"
	"slices"
	"testing"

	"golang.org/x/tools/go/ssa"
)

// TestChecks tests for which arguments a call of the function check does not return.
func TestChecks(t *testing.T) {
	good, isTrueOnly := []known{notNil}, []known{isFalse}
	for _, tc := range []struct {
		name, code string
		want       []known // the values of the argument for which the call does not return
	}{
		{"error", `func check(err error) { if err != nil { stop() } }`, good},
		{"no error", `func check(err error) { if err == nil { stop() } }`, []known{isNil}},
		{"early return", `func check(err error) { if nil == err { return }; note(); stop() }`, good},
		{"bool", `func check(ok bool) { if !ok { stop() } }`, isTrueOnly},
		{"comparison of bool", `func check(ok bool) { if ok == false { stop() } }`, isTrueOnly},
		{"forbidden", `func check(bad bool) { if bad { stop() } }`, []known{isTrue}},
		{"switch", `func check(ok bool) { switch { case ok: return }; stop() }`, isTrueOnly},
		{"switch with a tag", `func check(ok bool) { switch ok { case false: stop() } }`, isTrueOnly},
		{"switch over the error", `func check(err error) { switch err { case nil: default: stop() } }`, good},
		{"comparison of any with bool", `func check(v any) { if v != true { stop() } }`, nil},
		{"switch over any", `func check(v any) { switch v { case true: return }; stop() }`, nil},
		{"helper", `func check(err error) { fail(err != nil) }; func fail(bad bool) { if bad { stop() } }`, good},
		{"result", `func check(err error) { if isGood(err) { return }; stop() }
func isGood(err error) bool { if err != nil { return bad() }; return true }
func bad() bool { note(); return false }`, good},
		{"both", `func check(err error) { if err != nil && err != other { stop() } }`, nil},
		{"one of two", `func check(err error) { if err != nil || n > 1 { stop() } }`, good},
		{"two ways", `func check(err error) { if err != nil { if n > 1 { return }; stop() } }`, nil},
		{"changed", `func check(err error) { err = other; if err != nil { stop() } }`, nil},
		{"changed in a literal", `func check(err error) { func() { err = nil }(); if err != nil { stop() } }`, nil},
		{"address", `func check(err error) { set(&err); if err != nil { stop() } }; func set(*error) {}`, nil},
		{"change in parentheses", `func check(err error) { (err) = nil; if err != nil { stop() } }`, nil},
		{"range in parentheses", `func check(err error) { for _, (err) = range []error{nil} { }; if err != nil { stop() } }`, nil},
		{"range", `func check(err error) { for _, err = range []error{nil} { }; if err != nil { stop() } }`, nil},
		{"recover", `func check(err error) { defer func() { _ = recover() }(); if err != nil { stop() } }`, nil},
		{"message", `func check(err error) { if err != nil { note() } }`, nil},
		{"different condition", `func check(err error) { if n > 1 { stop() } }`, nil},
		{"itself", `func check(err error) { if n > 1 { check(err) }; if err != nil { stop() } }`, good},
		{"reflection", `func check(err error) { if !isNil(err) { stop() } }; func isNil(v any) bool {
	if v == nil { return true }
	value := reflect.ValueOf(v)
	switch value.Kind() { case reflect.Chan, reflect.Ptr: return value.IsNil() }
	return false
}`, good},
		{"reflection of a different value", `func check(err error) { if !isNil(err) { stop() } }; func isNil(v any) bool { return v == nil || reflect.ValueOf(n).IsNil() }`, nil},
		{"reflection in a function", `func check(err error) { if !isNil(err) { stop() } }
func isNil(v any) bool { return v == nil || valueOf(v).IsNil() }
func valueOf(any) reflect.Value { return reflect.ValueOf(n) }`, nil},
		{"changed reflection", `func check(err error) { if !isNil(err) { stop() } }; func isNil(v any) bool {
	value := reflect.ValueOf(v)
	value = reflect.ValueOf(n)
	return v == nil || value.IsNil()
}`, nil},
		{"closure", `func check(err error) { fail := func(bad bool) { if bad { stop() } }; fail(err != nil) }`, good},
		{"field", `func check(err error) { if v.err != nil { stop() } }`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			param := "error"
			if slices.Contains(tc.want, isTrue) || slices.Contains(tc.want, isFalse) {
				param = "bool"
			}
			p := buildProgram(t, `package p

import "reflect"

var (
	_     = reflect.ValueOf
	n     int
	other error
	v     struct{ err error }
)

func stop() { panic("stop") }
func note() {}

func caller(arg `+param+`) { check(arg); note() }

`+tc.code)
			call, ok := findInstr(srcFunc(t, p.SSA, "caller"), func(*ssa.Call) bool { return true })
			if !ok {
				t.Fatal("no call")
			}
			var got []known
			for _, check := range p.noReturn.checked[call.Pos()] {
				got = append(got, check.Value)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("check does not return for %v, want %v", got, tc.want)
			}
			if p.ChecksArg(call, 0) != (len(tc.want) > 0) {
				t.Error("ChecksArg has a different answer")
			}
		})
	}
}

// TestCheckedCalls tests the conditions that the SSA form has after the calls of a helper.
func TestCheckedCalls(t *testing.T) {
	p := buildProgram(t, `package p

import (
	"errors"
	"fmt"
	"reflect"
)

type check struct{}

func (check) noErr(err error) { if err != nil { panic(err) } }
func (check) isTrue(ok bool, _ ...any) { if !ok { panic("false") } }

func noErr(err error)                 { check{}.noErr(err) }
func two(a error, b bool)             { noErr(a); check{}.isTrue(b) }
func get() check                      { return check{} }
func run() error                      { return nil }
func pair() (error, bool)             { return nil, true }

type failure struct{}

func (*failure) Error() string { return "" }

var inVariable = func(err error) { noErr(err) }
var InVariable = func(err error) { noErr(err) } // each package can change it

func isNil(v any)     { if v != nil && !reflect.ValueOf(v).IsNil() { panic("not nil") } }
func isNilKey(v any)  { rv := reflect.ValueOf(v); for rv = range map[reflect.Value]int{} { }; if v != nil && !rv.IsNil() { panic("not nil") } }
func replace(*func(error)) {}

func pointer(f *failure)          { isNil(f) }
func number()                     { isNil(1); mark(4) }
func closure(err error)           { must := func(err error) { noErr(err) }; must(err) }
func inLiteral(err error)         { must := func(err error) { noErr(err) }; func() { must(err) }() }
func methodValue(err error)       { must := check{}.noErr; must(err) }
func funcValue(err error)         { var must = (noErr); must(err) }
func expressionValue(err error)   { must := check.noErr; must(check{}, err) }
func changedValue(err error)      { must := noErr; must = func(error) {}; must(err) }
func addressValue(err error)      { must := noErr; replace(&must); must(err) }
func rangeValue(err error)        { must := noErr; for _, must = range []func(error){nil} { }; must(err) }
func rangeKey(err error)          { isNilKey(err) }
func newPointer()                 { isNil(&failure{}); mark(5) }
func typeParameter[E error](e E)  { isNil(e) }
func parameter(must func(error), err error) { must(err) }
func packageValue(err error)      { inVariable(err) }
func exportedValue(err error)     { InVariable(err) }

func literalInArg(err error) {
	noErr(func() error { noErr(err); return nil }())
}

func one(err error)               { noErr(err) }
func call()                       { noErr(run()) }
func order()                      { get().noErr(run()) }
func chain(err error)             { get().noErr(err) }
func chainField(f struct{ err error }) { get().noErr(f.err) }
func chainGlobal()                { get().noErr(global) }
func chainChanged(err error)      { set(&err).noErr(err) }
func chainLiteral(err error)      { func() check { err = nil; return get() }().noErr(err) }
func set(*error) check            { return check{} }
var global error
func both(err error, n int)       { two(err, n > 1) }
func label(err error)             { again: noErr(err); if err == nil { goto again } }
func results()                    { two(pair()) }
func expression(err error)        { check.noErr(check{}, err) }
func good()                       { noErr(nil); check{}.isTrue(true) }
func wrong()                      { noErr(errors.New("x")); mark(0) }
func wrongText(n int)             { check{}.isTrue(false, n); mark(1) }
func wrongType(f *failure)        { noErr(f); mark(2) }
func wrongFormat()                { noErr(fmt.Errorf("x")); mark(3) }

func mark(int) {}
`)
	for name, want := range map[string]int{
		"one": 1, "call": 1, "order": 0, "chain": 1, "chainField": 0, "chainGlobal": 0, "chainChanged": 0, "chainLiteral": 0, "both": 2, "label": 2, "results": 0, "expression": 0, "good": 0, "literalInArg": 1,
		"pointer": 0, "closure": 1, "inLiteral$1": 1, "methodValue": 1, "funcValue": 1, "expressionValue": 0, "changedValue": 0, "addressValue": 0, "rangeValue": 1, "rangeKey": 0, "typeParameter": 0, "parameter": 0, "packageValue": 1, "exportedValue": 0,
	} {
		ifs, calls, returns := 0, 0, false
		AnyInstr(srcFunc(t, p.SSA, name), func(instr ssa.Instruction) bool {
			switch x := instr.(type) {
			case *ssa.If:
				ifs++
			case *ssa.Return:
				returns = true
			case *ssa.Call:
				if SSAFuncIs(x.Call.StaticCallee(), "example.com/p.run") {
					calls++
				}
			case *ssa.Panic:
				if call := StoppingCall(x); call == nil || call.Pos() != x.Pos() {
					t.Errorf("no call for the panic in %s", name)
				}
			}
			return false
		})
		if ifs != want {
			t.Errorf("%s has %d conditions, want %d", name, ifs, want)
		}
		if !returns {
			t.Errorf("%s does not return", name)
		}
		if runs := name == "call" || name == "order"; runs && calls != 1 {
			t.Errorf("%s calls run %d times", name, calls)
		}
	}
	for id, call := range marks(p) {
		t.Errorf("code after the end of the run: mark(%d) in %s", id, call.Parent())
	}
	for _, fn := range p.Funcs {
		if hasNewStatement(p.SyntaxOf(fn)) {
			t.Errorf("the syntax of %s has a new statement", fn)
		}
	}
	if stop, _ := findInstr(srcFunc(t, p.SSA, "noErr"), func(*ssa.Panic) bool { return true }); stop == nil || stop.Pos() == token.NoPos {
		t.Error("no panic in noErr")
	}
}
