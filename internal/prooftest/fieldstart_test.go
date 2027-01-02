package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

const holderCode = `
type holder struct{ fn func() error }

func succeed() error { return nil }

func newHolder(flag bool) *holder {
	h := &holder{}
	if flag {
		h.fn = succeed
	}
	return h
}
`

// fieldStartCases call a function in a field. The field is nil before the first store, and a call then panics.
var fieldStartCases = []pathCase{
	{name: "fieldstartbranch", rule: report.RuleResourceLeak, code: holderCode + `
func demo() { run(len(os.Args) < 9) }

func run(flag bool) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	var h holder
	if flag {
		h.fn = succeed
	}
	if !flag {
		if err := h.fn(); err == nil {
			return nil
		}
	}
	return f.Close()
}
`},
	{name: "fieldstartfailure", rule: report.RuleResourceLeak, code: holderCode + `
func demo() { run(len(os.Args) > 9) }

func run(flag bool) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	var h holder
	if flag {
		if err := h.fn(); err != nil {
			return err
		}
	}
	return f.Close()
}

func refuse() error { return os.ErrInvalid }

func refusing() *holder { return &holder{refuse} }
`},
	{name: "fieldstartnever", rule: report.RuleResourceLeak, code: holderCode + `
func demo() { run(len(os.Args) > 9) }

func run(flag bool) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	var h holder
	if flag {
		if err := h.fn(); err == nil {
			return nil
		}
	}
	return f.Close()
}
`},
	{name: "fieldstartconstructor", rule: report.RuleResourceLeak, code: holderCode + `
func demo() { run(len(os.Args) < 9) }

func run(flag bool) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	h := newHolder(flag)
	if !flag {
		if err := h.fn(); err == nil {
			return nil
		}
	}
	return f.Close()
}
`},
	{name: "fieldstartset", rule: report.RuleResourceLeak, shows: "file", code: holderCode + `
func demo() { run(true) }

func run(flag bool) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	var h holder
	h.fn = succeed
	if err := h.fn(); err == nil {
		return nil
	}
	return f.Close()
}
`},
	{name: "fieldstartbothbranches", rule: report.RuleResourceLeak, shows: "file", code: holderCode + `
func demo() { run(true) }

func run(flag bool) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	var h holder
	if flag {
		h.fn = succeed
	} else {
		h.fn = func() error { return nil }
	}
	if err := h.fn(); err == nil {
		return nil
	}
	return f.Close()
}
`},
	{name: "fieldstartsamecondition", rule: report.RuleResourceLeak, shows: "file", code: holderCode + `
func demo() { run(true) }

func run(flag bool) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	var h holder
	if flag {
		h.fn = succeed
	}
	println(f.Name())
	if flag {
		if err := h.fn(); err == nil {
			return nil
		}
	}
	return f.Close()
}
`},
	{name: "fieldstartcompared", rule: report.RuleResourceLeak, shows: "file", code: holderCode + `
func demo() { run(true) }

func run(flag bool) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	var h holder
	if flag {
		h.fn = succeed
	}
	if h.fn != nil {
		if err := h.fn(); err == nil {
			return nil
		}
	}
	return f.Close()
}
`},
	{name: "fieldstartcomparedconstructor", rule: report.RuleResourceLeak, shows: "file", code: holderCode + `
func demo() { run(true) }

func run(flag bool) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	h := newHolder(flag)
	if h.fn != nil {
		if err := h.fn(); err == nil {
			return nil
		}
	}
	return f.Close()
}
`},
	{name: "fieldstartafterconstructor", rule: report.RuleResourceLeak, shows: "file", code: holderCode + `
func demo() { run(true) }

func run(flag bool) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	h := newHolder(false)
	h.fn = succeed
	if err := h.fn(); err == nil {
		return nil
	}
	return f.Close()
}
`},
	{name: "fieldstartpointer", rule: report.RuleResourceLeak, code: holderCode + `
func demo() {
	if len(os.Args) > 9 { // the call panics
		run(len(os.Args) > 10)
	}
}

func run(flag bool) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	p := &flag
	var h holder
	if flag {
		h.fn = succeed
	}
	*p = true
	if flag {
		if err := h.fn(); err == nil {
			return nil
		}
	}
	return f.Close()
}
`},
	{name: "fieldstartloadedbefore", rule: report.RuleResourceLeak, code: holderCode + `
func demo() {
	if len(os.Args) > 9 { // the call panics
		run(len(os.Args) > 10)
	}
}

func run(flag bool) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	p := &flag
	before := *p
	*p = true
	var h holder
	if before {
		h.fn = succeed
	}
	if *p {
		if err := h.fn(); err == nil {
			return nil
		}
	}
	return f.Close()
}
`},
	{name: "fieldstartpackagevariable", rule: report.RuleResourceLeak, code: holderCode + `
func demo() {
	if len(os.Args) > 9 { // the call panics
		run(len(os.Args) > 10)
	}
}

func run(flag bool) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	var h holder
	if verbose {
		h.fn = succeed
	}
	verbose = true
	if verbose {
		if err := h.fn(); err == nil {
			return nil
		}
	}
	return f.Close()
}

var verbose = len(os.Args) > 9
`},
	{name: "fieldstartfieldcall", rule: report.RuleResourceLeak, code: holderCode + `
func demo() {
	if len(os.Args) > 9 { // the call panics
		run(len(os.Args) > 10)
	}
}

func run(flag bool) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	o := &options{flag}
	var h holder
	if o.on {
		h.fn = succeed
	}
	o.set()
	if o.on {
		if err := h.fn(); err == nil {
			return nil
		}
	}
	return f.Close()
}

type options struct{ on bool }

func (o *options) set() { o.on = true }
`},
	{name: "fieldstartcompletestruct", rule: report.RuleResourceLeak, code: holderCode + `
func demo() {
	if len(os.Args) > 9 { // the call panics
		run(len(os.Args) > 10)
	}
}

func run(flag bool) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	o := &options{flag}
	var h holder
	if o.on {
		h.fn = succeed
	}
	*o = options{true}
	if o.on {
		if err := h.fn(); err == nil {
			return nil
		}
	}
	return f.Close()
}

type options struct{ on bool }

func (o *options) set() { o.on = true }
`},
	{name: "fieldstartotherobject", rule: report.RuleResourceLeak, code: holderCode + `
func demo() {
	if len(os.Args) > 9 { // the call panics
		Run(&options{}, &options{true})
	}
}

func Run(a, b *options) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	var h holder
	if a.on {
		h.fn = succeed
	}
	if b.on {
		if err := h.fn(); err == nil {
			return nil
		}
	}
	return f.Close()
}

type options struct{ on bool }

func (o *options) set() { o.on = true }
`},
	{name: "fieldstartor", rule: report.RuleResourceLeak, code: holderCode + `
func demo() {
	if len(os.Args) > 9 { // the call panics
		Run(len(os.Args) > 10, len(os.Args) > 11)
	}
}

func Run(flag, other bool) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	var h holder
	if flag || other {
		h.fn = succeed
	}
	if !flag && !other {
		if err := h.fn(); err == nil {
			return nil
		}
	}
	return f.Close()
}
`},
	{name: "fieldstartloop", rule: report.RuleResourceLeak, code: holderCode + `
func demo() {
	if len(os.Args) > 9 { // the call panics
		run(len(os.Args) > 10)
	}
}

func run(flag bool) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	var h holder
	for i := range 2 {
		on := i == len(os.Args)-len(os.Args)+1
		if i == 0 {
			if on {
				h.fn = succeed
			}
			continue
		}
		if on {
			if err := h.fn(); err == nil {
				return nil
			}
		}
	}
	return f.Close()
}
`},
	{name: "fieldstartcomparedthennil", rule: report.RuleResourceLeak, code: holderCode + `
func demo() {
	if len(os.Args) > 9 { // the call panics
		run(len(os.Args) > 10)
	}
}

func run(flag bool) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	var h holder
	if flag {
		h.fn = succeed
	}
	if h.fn != nil {
		h.fn = nil
		if err := h.fn(); err == nil {
			return nil
		}
	}
	return f.Close()
}
`},
	{name: "fieldstartcomparedthenreset", rule: report.RuleResourceLeak, code: holderCode + `
func demo() {
	if len(os.Args) > 9 { // the call panics
		run(len(os.Args) > 10)
	}
}

func run(flag bool) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	var h holder
	if flag {
		h.fn = succeed
	}
	if h.fn != nil {
		reset(&h)
		if err := h.fn(); err == nil {
			return nil
		}
	}
	return f.Close()
}

func reset(h *holder) { h.fn = nil }
`},
	{name: "fieldstartunchangedfield", rule: report.RuleResourceLeak, shows: "file", code: holderCode + `
func demo() { run(true) }

func run(flag bool) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	o := &options{flag}
	var h holder
	if o.on {
		h.fn = succeed
	}
	println(f.Name())
	if o.on {
		if err := h.fn(); err == nil {
			return nil
		}
	}
	return f.Close()
}

type options struct{ on bool }
`},
	{name: "fieldstartunchangedvariable", rule: report.RuleResourceLeak, shows: "file", code: holderCode + `
func demo() { run(true) }

func run(flag bool) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	var h holder
	if verbose {
		h.fn = succeed
	}
	if verbose {
		if err := h.fn(); err == nil {
			return nil
		}
	}
	return f.Close()
}

var verbose = len(os.Args) < 9
`},
	{name: "fieldstartunchangedloop", rule: report.RuleResourceLeak, shows: "file", code: holderCode + `
func demo() { run(true) }

func run(flag bool) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	for range 2 {
		var h holder
		if flag {
			h.fn = succeed
		}
		println(f.Name())
		if flag {
			if err := h.fn(); err == nil {
				return nil
			}
		}
	}
	return f.Close()
}
`},
	{name: "fieldstartcomparedthencall", rule: report.RuleResourceLeak, shows: "file", code: holderCode + `
func demo() { run(true) }

func run(flag bool) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	var h holder
	if flag {
		h.fn = succeed
	}
	if h.fn != nil {
		println(f.Name())
		if err := h.fn(); err == nil {
			return nil
		}
	}
	return f.Close()
}
`},
	{name: "fieldstartequal", rule: report.RuleResourceLeak, shows: "file", code: holderCode + `
func demo() {
	Run(1)
}

func Run(n int) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	var h holder
	if n == 1 {
		h.fn = succeed
	}
	if n == 1 {
		if err := h.fn(); err == nil {
			return nil
		}
	}
	return f.Close()
}
`},
	{name: "fieldstartnotunequal", rule: report.RuleResourceLeak, shows: "file", code: holderCode + `
func demo() {
	Run(1)
}

func Run(n int) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	var h holder
	if n == 1 {
		h.fn = succeed
	}
	if !(n != 1) {
		if err := h.fn(); err == nil {
			return nil
		}
	}
	return f.Close()
}
`},
	{name: "fieldstartgreater", rule: report.RuleResourceLeak, shows: "file", code: holderCode + `
func demo() {
	Run(1)
}

func Run(n int) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	var h holder
	if n > 0 {
		h.fn = succeed
	}
	if n > 0 {
		if err := h.fn(); err == nil {
			return nil
		}
	}
	return f.Close()
}
`},
	{name: "fieldstartswitch", rule: report.RuleResourceLeak, shows: "file", code: holderCode + `
func demo() {
	Run(1)
}

func Run(n int) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	var h holder
	switch n {
	case 1:
		h.fn = succeed
	case 2:
		println(n)
	}
	switch n {
	case 1:
		if err := h.fn(); err == nil {
			return nil
		}
	case 2:
		println(n)
	}
	return f.Close()
}
`},
	{name: "fieldstartothernumber", rule: report.RuleResourceLeak, code: holderCode + `
func demo() {
	if len(os.Args) > 9 { // the call panics
		Run(len(os.Args))
	}
}

func Run(n int) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	var h holder
	if n == 1 {
		h.fn = succeed
	}
	if n == 2 {
		if err := h.fn(); err == nil {
			return nil
		}
	}
	return f.Close()
}
`},
	{name: "fieldstartchangedinloop", rule: report.RuleResourceLeak, code: holderCode + `
func demo() {
	if len(os.Args) > 9 { // the call panics
		Run(len(os.Args))
	}
}

func Run(n int) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	var h holder
	if n == 1 {
		h.fn = succeed
	}
	p := &n
	for range 2 {
		*p = 1
	}
	if n == 1 {
		if err := h.fn(); err == nil {
			return nil
		}
	}
	return f.Close()
}
`},
}

// TestFieldStarts is TestPathsOccur for fieldStartCases.
func TestFieldStarts(t *testing.T) {
	t.Parallel()
	checkPaths(t, fieldStartCases)
}
