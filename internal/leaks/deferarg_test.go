package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestDeferredNilError(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleDeferredNilError, `package p

import (
	"database/sql"
	"errors"
	"log"
)

func finish(tx *sql.Tx, err error) {
	if err != nil {
		tx.Rollback()
		return
	}
	tx.Commit()
}

type span struct{}

func (span) End(err error) {}

func work() error { return errors.New("x") }

func BadCommit(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer finish(tx, err) // want "always nil, so the call does not see the error from p.go:29"
	_, err = tx.Exec("insert")
	return err
}

func BadResult(s span) (err error) {
	defer s.End(err) // want "the value that err has now, which is always nil"
	err = work()
	return err
}

func (span) EndAll(name string, errs ...error) {}

func BadExpression(s span) (err error) {
	defer span.End(s, err) // want "always nil"
	err = work()
	return err
}

func BadExpressionList(s span, first error) (err error) {
	defer span.EndAll(s, "done", first, err) // want "always nil"
	err = work()
	return err
}

func BadExpressionVariable(s span) (err error) {
	end := span.End
	defer end(s, err) // want "always nil"
	err = work()
	return err
}

func (*span) Finish(err error) {}

func BadExpressionPointer(s *span) (err error) {
	defer (*span).Finish(s, err) // want "always nil"
	err = work()
	return err
}

// The function of this expression loads the span from the pointer before it calls the method.
func BadExpressionLoad(s *span) (err error) {
	defer (*span).End(s, err) // want "always nil"
	err = work()
	return err
}

func GoodExpression(s span) (err error) {
	err = work()
	defer span.End(s, err)
	return err
}

func BadLocal(s span) {
	var err error
	defer s.End(err) // want "always nil"
	if err = work(); err != nil {
		return
	}
}

func BadLog(name string) (err error) {
	defer log.Println("done", name, err) // want "always nil"
	err = work()
	return err
}

func BadLiteral() (err error) {
	defer func(err error) { log.Println(err) }(err) // want "always nil"
	err = work()
	return err
}

func BadCaptured(s span) (err error) {
	defer func() {
		if err != nil {
			log.Println(err)
		}
	}()
	defer s.End(err) // want "always nil"
	err = work()
	return err
}

var errClosed = errors.New("closed")

func BadConstant(s span, closed bool) (err error) {
	defer s.End(err) // want "always nil"
	if closed {
		err = errClosed
	}
	return err
}

func BadLoop(names []string, s span) {
	for range names {
		func() {
			var err error
			defer s.End(err) // want "always nil"
			err = work()
			log.Println(err)
		}()
	}
}

func BadReturn(s span) (err error) {
	defer s.End(err) // want "always nil, so the call does not see the error from p.go:136"
	if e := work(); e != nil {
		return e
	}
	return nil
}

func BadReturnShadowed(s span) (err error) {
	defer s.End(err) // want "always nil"
	if err := work(); err != nil {
		return err
	}
	return nil
}

func two() (int, error) { return 0, work() }

func BadReturnCall(s span) (n int, err error) {
	defer s.End(err) // want "always nil"
	return two()
}

func GoodReturnNil(s span) (err error) {
	defer s.End(err)
	if e := work(); e != nil {
		log.Println(e)
	}
	return nil
}

func GoodReturnBefore(s span) (err error) {
	if e := work(); e != nil {
		return e
	}
	defer s.End(err)
	return nil
}

func GoodReturnSame(s span) (err error) {
	defer s.End(err)
	return err
}

func GoodReturnUnnamed(s span) error {
	var err error
	defer s.End(err)
	return work()
}

func GoodReturnOther(s span) (first, err error) {
	defer s.End(err)
	return work(), nil
}

func GoodReturnInLiteral(s span) (err error) {
	defer s.End(err)
	func() error { return work() }()
	return
}

func GoodOtherBranch(s span, ok bool) (err error) {
	if ok {
		defer s.End(err)
		return nil
	}
	err = work()
	return err
}

func GoodNotCalled(s span) (func(), error) {
	var err error
	defer s.End(err)
	return func() { err = work() }, nil
}

func GoodLiteral(s span) (err error) {
	defer func() { s.End(err) }()
	err = work()
	return err
}

func GoodFailed(s span) error {
	err := work()
	defer s.End(err)
	err = work()
	return err
}

func GoodBranch(s span) error {
	err := work()
	if err != nil {
		defer s.End(err)
	}
	err = work()
	return err
}

func GoodNil(s span) (err error) {
	defer s.End(nil)
	err = work()
	return err
}

func GoodNoLater(s span) error {
	err := work()
	if err != nil {
		return err
	}
	defer s.End(err)
	return nil
}
`)
}
