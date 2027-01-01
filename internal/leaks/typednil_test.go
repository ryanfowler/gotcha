package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestTypedNilError(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleTypedNil, `package p

import "errors"

type fieldError struct{ name string }

func (e *fieldError) Error() string { return e.name }

type list []error

func (l list) Error() string { return "" }

func check(name string) *fieldError {
	if name == "" {
		return &fieldError{"name"}
	}
	return nil
}

func checkAll(name string) (int, *fieldError) {
	if name == "" {
		return 0, &fieldError{"name"}
	}
	return 1, nil
}

func always(name string) *fieldError { return &fieldError{name} }

func wrapAny(value any) *fieldError {
	if value == nil {
		return nil
	}
	return &fieldError{"a"}
}

func textError(text string) *fieldError { return wrapAny(errors.New(text)) }

func goodTextError() error { return textError("a") }

// GoodFailure gives a list without elements only for a failure of a different type.
func GoodFailure(err error) error {
	if err != nil {
		var errs list
		if parts, ok := err.(list); ok {
			for _, part := range parts {
				errs = append(errs, part)
			}
		}
		return errs
	}
	return nil
}

type result struct{ failed bool }

func (r *result) HasErrors() bool { return r.failed }

func (r *result) Errors() *fieldError {
	if !r.failed {
		return nil
	}
	return &fieldError{}
}

func GoodHasErrors(r *result) error {
	if r.HasErrors() {
		return r.Errors()
	}
	return nil
}

type group struct{ parts []error }

func (g *group) Error() string { return "" }

func (g group) Size() int { return len(g.parts) }

func add(g *group, err error) *group { return &group{[]error{err}} }

// GoodSize calls a method with a value receiver, which panics for nil.
func GoodSize(names []string) error {
	var all *group
	for _, name := range names {
		all = add(all, errors.New(name))
	}
	if all.Size() == 0 {
		all = add(all, errors.New("empty"))
	}
	return all
}

// GoodField reads a field, which panics for nil.
func GoodField(names []string) error {
	var all *group
	for _, name := range names {
		all = add(all, errors.New(name))
	}
	if len(all.parts) == 0 {
		all = add(all, errors.New("empty"))
	}
	return all
}

func BadErrors(r *result) error {
	return r.Errors() // want "Errors can return nil"
}

func BadAfterCheck(err error, names []string) error {
	if err != nil {
		return err
	}
	var errs list
	for _, name := range names {
		errs = append(errs, errors.New(name))
	}
	return errs // want "the variable can be nil"
}

func BadReturn(name string) error {
	return check(name) // want "check can return nil, and an error that contains a nil .fieldError is not equal to nil, so the caller sees a failure"
}

func BadVariable(names []string) error {
	var err *fieldError
	for _, name := range names {
		if name == "" {
			err = &fieldError{name}
		}
	}
	return err // want "the variable can be nil, and an error that contains a nil"
}

func BadList(names []string) error {
	var errs list
	for _, name := range names {
		if name == "" {
			errs = append(errs, errors.New("name"))
		}
	}
	return errs // want "contains a nil list is not equal to nil"
}

func BadCompare(name string) {
	var err error
	if err = check(name); err != nil { // want "so a comparison with nil then finds a failure"
		println("fails")
	}
}

func BadNamed(name string) (n int, err error) {
	n, err = checkAll(name)
	return n, err // want "checkAll can return nil"
}

func GoodGuard(name string) error {
	if err := check(name); err != nil {
		return err
	}
	return nil
}

func GoodEarly(name string) error {
	err := check(name)
	if err == nil {
		return nil
	}
	return err
}

func GoodLen(names []string) error {
	var errs list
	for _, name := range names {
		if name == "" {
			errs = append(errs, errors.New("name"))
		}
	}
	if len(errs) == 0 {
		return nil
	}
	return errs
}

func GoodAlways(name string) error { return always(name) }

func GoodOther(name string) error {
	n, err := checkAll(name)
	if n == 0 {
		return err
	}
	return nil
}

func (e *fieldError) rename(name string) { e.name = name }

func GoodMethod(name string) error {
	err := check(name)
	err.rename("a")
	return err
}

func BadMethod(name string, long bool) error {
	err := check(name)
	if long {
		err.rename("a")
	}
	return err // want "check can return nil"
}

func GoodPointer(name string) *fieldError { return check(name) }

func GoodLogged(name string) { log(check(name)) }

func log(error) {}

func wrap(err error) *fieldError {
	if err == nil {
		return nil
	}
	return &fieldError{err.Error()}
}

func BadWrap() error {
	return wrap(work()) // want "wrap can return nil"
}

func GoodWrap() error {
	if err := work(); err != nil {
		return wrap(err)
	}
	return nil
}

func GoodWrapNew() error { return wrap(errors.New("a")) }

func work() error { return nil }

func GoodCount(names []string) error {
	var err *fieldError
	n := 0
	for _, name := range names {
		if name == "" {
			err = &fieldError{name}
			n++
		}
	}
	if n == 0 {
		return nil
	}
	return err
}

type output struct{ parts, others []string }

func GoodFieldCount(names []string) (*output, error) {
	out := &output{}
	var first *fieldError
	for _, name := range names {
		if name == "" {
			first = &fieldError{name}
			continue
		}
		out.parts = append(out.parts, name)
	}
	if len(out.parts) == 0 {
		return nil, first
	}
	return out, nil
}

func BadFieldCount(names []string) (*output, error) {
	out := &output{others: names}
	var first *fieldError
	for _, name := range names {
		if name == "" {
			first = &fieldError{name}
		}
	}
	if len(out.others) == 0 {
		return nil, first // want "the variable can be nil"
	}
	return out, nil
}

func BadFieldAfterLoop(names []string) (*output, error) {
	out := &output{}
	var first *fieldError
	for _, name := range names {
		if name == "" {
			first = &fieldError{name}
		}
	}
	out.parts = names
	if len(out.parts) == 0 {
		return nil, first // want "the variable can be nil"
	}
	return out, nil
}

func BadFieldAfterIf(long bool, names []string) (*output, error) {
	out := &output{}
	var first *fieldError
	if long {
		first = &fieldError{"a"}
	}
	out.parts = names
	if len(out.parts) == 0 {
		return nil, first // want "the variable can be nil"
	}
	return out, nil
}

var global output

func BadGlobalField(names []string) (*output, error) {
	var first *fieldError
	for _, name := range names {
		if name == "" {
			first = &fieldError{name}
		}
	}
	if len(global.parts) == 0 {
		return nil, first // want "the variable can be nil"
	}
	return &global, nil
}

type sink interface{ Record(*fieldError) }

func BadRecorded(s sink, name string) error {
	err := check(name)
	s.Record(err)
	return err // want "check can return nil"
}

func BadInverted(name string) error {
	err := check(name)
	if err == nil {
		return err // want "check can return nil"
	}
	return nil
}

func first(ok bool) *fieldError {
	if ok {
		return second(false)
	}
	return nil
}

func second(ok bool) *fieldError {
	if ok {
		return first(false)
	}
	return second(true)
}

func BadRecursive(ok bool) error {
	return second(ok) // want "second can return nil"
}

func GoodParts(err error) error {
	parts, ok := err.(list)
	if !ok {
		return err
	}
	var errs list
	for _, part := range parts {
		errs = append(errs, part)
	}
	return errs
}

func BadParts(err error) error {
	var errs list
	for _, part := range err.(list) {
		if part.Error() != "" {
			errs = append(errs, part)
		}
	}
	return errs // want "contains a nil list"
}

func BadEmptyAppend(err error) error {
	var errs list
	for range err.(list) {
		errs = append(errs)
	}
	return errs // want "contains a nil list"
}

func rename(prefix string, err *fieldError) *fieldError {
	if err == nil {
		return nil
	}
	return &fieldError{prefix + err.name}
}

func find(code string) (bool, *fieldError) {
	if code == "" {
		return false, nil
	}
	return true, &fieldError{code}
}

func newError(code string) *fieldError {
	exists, err := find(code)
	if !exists {
		err = &fieldError{"unknown"}
	}
	return err
}

func GoodDefault(code string) error { return newError(code) }

func GoodRename(name string) error {
	if err := check(name); err != nil {
		return rename("a", err)
	}
	return nil
}

func GoodAsserted(err error) error {
	if e, ok := err.(*fieldError); ok {
		return rename("a", e)
	}
	return err
}

func BadRename(name string) error {
	return rename("a", check(name)) // want "rename can return nil"
}

// f is declared before g; f returns nil directly for code == 0 and delegates to g otherwise.
// The fixpoint must widen f from conditional (code == 0) to unconditional once g is known.
func fOrder(code int) *fieldError {
	if code == 0 {
		return nil
	}
	return gOrder(code)
}

func gOrder(code int) *fieldError {
	if code == 1 {
		return nil
	}
	return &fieldError{"bad"}
}

func BadFixpointOrder() error {
	return fOrder(1) // want "fOrder can return nil"
}
`)
}

// TestTypedNilOfPackage checks an error pointer that a function of a different package gives.
func TestTypedNilOfPackage(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleTypedNil, map[string]string{
		"errs/errs.go": `package errs

type Error struct{ Code int }

func (e *Error) Error() string { return "" }

func Check(code int) *Error {
	if code == 200 {
		return nil
	}
	return New(code)
}

func New(code int) *Error { return &Error{code} }

type List struct{ Errors []error }

func (l *List) Error() string { return "" }

func Append(l *List, errs ...error) *List {
	if l == nil {
		l = new(List)
	}
	l.Errors = append(l.Errors, errs...)
	return l
}
`,
		"p/p.go": `package p

import "errs"

func Bad(code int) error {
	return errs.Check(code) // want "Check can return nil, and an error that contains a nil .errs.Error"
}

func Good(code int) error { return errs.New(code) }

// GoodCode gives a code for which the function never gives nil.
func GoodCode() error { return errs.Check(404) }

func BadList(all []error) error {
	var list *errs.List
	for _, err := range all {
		list = errs.Append(list, err)
	}
	return list // want "the variable can be nil"
}

func GoodList(all map[string]error) error {
	if len(all) == 0 {
		return nil
	}
	var names []string
	for name := range all {
		names = append(names, name)
	}
	var list *errs.List
	for _, name := range names {
		list = errs.Append(list, all[name])
	}
	return list
}

func GoodLength(all []error) error {
	var list *errs.List
	if 1 <= len(all) {
		for _, err := range all {
			list = errs.Append(list, err)
		}
		return list
	}
	return nil
}

func BadLength(all []error) error {
	if len(all) > 10 {
		return nil
	}
	var list *errs.List
	for _, err := range all {
		list = errs.Append(list, err)
	}
	return list // want "the variable can be nil"
}

func GoodParts(first *errs.List) error {
	var list *errs.List
	for _, err := range first.Errors {
		list = errs.Append(list, err)
	}
	return list
}

func BadCode() error {
	return errs.Check(200) // want "Check can return nil"
}
`,
	}, "p")
}

// TestTypedNilOfMultierror checks a nil pointer that multierror.Append ignores.
func TestTypedNilOfMultierror(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleTypedNil, map[string]string{
		"github.com/hashicorp/go-multierror/multierror.go": `package multierror

type Error struct{ Errors []error }

func (e *Error) Error() string { return "" }

func (e *Error) ErrorOrNil() error {
	if e == nil || len(e.Errors) == 0 {
		return nil
	}
	return e
}

func Append(err error, errs ...error) *Error { return &Error{errs} }
`,
		"p/p.go": `package p

import (
	"errors"

	"github.com/hashicorp/go-multierror"
)

func check(name string) *multierror.Error {
	if name == "" {
		return multierror.Append(nil, errors.New("no name"))
	}
	return nil
}

func Good(a, b string) error {
	var all *multierror.Error
	var err error
	if err = check(a); err != nil {
		all = multierror.Append(all, err)
	}
	if err = check(b); err != nil {
		all = multierror.Append(all, err)
	}
	return all.ErrorOrNil()
}

func BadFlag(name string) (failed bool, all *multierror.Error) {
	var err error
	if err = check(name); err != nil { // want "a comparison with nil then finds a failure when there is none"
		all = multierror.Append(all, err)
		failed = true
	}
	return failed, all
}

func BadEarly(name string) error {
	var all *multierror.Error
	var err error
	if err = check(name); err != nil { // want "a comparison with nil then finds a failure when there is none"
		all = multierror.Append(all, err)
		return all.ErrorOrNil()
	}
	return errors.New("other")
}

func Bad(name string) string {
	var err error
	if err = check(name); err != nil { // want "a comparison with nil then finds a failure when there is none"
		return "failure"
	}
	return "ok"
}
`,
	}, "p")
}

// TestTypedNilForOneConstant checks a helper that gives nil for only one constant. The conditions of the caller can exclude it.
func TestTypedNilForOneConstant(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleTypedNil, `package p

type statusError struct{ code int }

func (*statusError) Error() string { return "status" }

func newStatus(code int) *statusError {
	if code == 200 {
		return nil
	}
	return &statusError{code}
}

func GoodReturn(code int) error {
	if code == 200 {
		return nil
	}
	return newStatus(code)
}

func GoodReversed(code int) error {
	if 200 == code {
		return nil
	}
	return newStatus(code)
}

func GoodOther(code int) error {
	if code == 404 {
		return newStatus(code)
	}
	return nil
}

func GoodBranch(code int) error {
	if code != 200 {
		return newStatus(code)
	}
	return nil
}

func Bad(code int) error { return newStatus(code) } // want "newStatus can return nil"

func BadOther(code int) error {
	if code == 404 {
		return nil
	}
	return newStatus(code) // want "newStatus can return nil"
}

func BadSame(code int) error {
	if code == 200 {
		return newStatus(code) // want "newStatus can return nil"
	}
	return nil
}

func BadOtherValue(code, last int) error {
	if last == 200 {
		return nil
	}
	return newStatus(code) // want "newStatus can return nil"
}
`)
}
