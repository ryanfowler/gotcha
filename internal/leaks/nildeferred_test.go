package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestNilResultDeferred has functions in which a deferred call changes the named results after return nil, nil.
func TestNilResultDeferred(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleNilResultUse, `package p

import (
	"database/sql"
	"errors"
	"fmt"
	"io"
)

var errNone = errors.New("none")

type user struct{ Name string }

type store struct {
	db   *sql.DB
	off  bool
	end  io.Closer
	run  func(func())
	keep func()
}

func setError(p *error) {
	if *p == nil {
		*p = errNone
	}
}

func resetError(p *error) { *p = nil }

func (s *store) findLiteral(id string) (u *user, err error) {
	defer func() { if err == nil { err = errors.New("none") } }()
	name := ""
	err = s.db.QueryRow("select", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user{name}, nil
}

func (s *store) GoodLiteral(id string) string {
	u, err := s.findLiteral(id)
	if err != nil {
		return ""
	}
	return u.Name
}

func (s *store) findBoth(id string) (u *user, err error) {
	defer func() { if u == nil && err == nil { err = errNone } }()
	name := ""
	err = s.db.QueryRow("select", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user{name}, nil
}

func (s *store) GoodBoth(id string) string {
	u, err := s.findBoth(id)
	if err != nil {
		return ""
	}
	return u.Name
}

func (s *store) findSwapped(id string) (u *user, err error) {
	defer func() { if nil != err { return }
	err = fmt.Errorf("no %s", id) }()
	name := ""
	err = s.db.QueryRow("select", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user{name}, nil
}

func (s *store) GoodSwapped(id string) string {
	u, err := s.findSwapped(id)
	if err != nil {
		return ""
	}
	return u.Name
}

func (s *store) findValue(id string) (u *user, err error) {
	defer func() { if u == nil { u = &user{} } }()
	name := ""
	err = s.db.QueryRow("select", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user{name}, nil
}

func (s *store) GoodValue(id string) string {
	u, err := s.findValue(id)
	if err != nil {
		return ""
	}
	return u.Name
}

func (s *store) findAlways(id string) (u *user, err error) {
	defer func() { err = errNone }()
	name := ""
	err = s.db.QueryRow("select", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user{name}, nil
}

func (s *store) GoodAlways(id string) string {
	u, err := s.findAlways(id)
	if err != nil {
		return ""
	}
	return u.Name
}

func (s *store) findPointer(id string) (u *user, err error) {
	defer setError(&err)
	name := ""
	err = s.db.QueryRow("select", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user{name}, nil
}

func (s *store) GoodPointer(id string) string {
	u, err := s.findPointer(id)
	if err != nil {
		return ""
	}
	return u.Name
}

func (s *store) findNested(id string) (u *user, err error) {
	defer func() { setError(&err) }()
	name := ""
	err = s.db.QueryRow("select", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user{name}, nil
}

func (s *store) GoodNested(id string) string {
	u, err := s.findNested(id)
	if err != nil {
		return ""
	}
	return u.Name
}

func (s *store) findAlias(id string) (u *user, err error) {
	p := &err
	defer func() { *p = errNone }()
	name := ""
	err = s.db.QueryRow("select", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user{name}, nil
}

func (s *store) GoodAlias(id string) string {
	u, err := s.findAlias(id)
	if err != nil {
		return ""
	}
	return u.Name
}

func (s *store) findVariable(id string) (u *user, err error) {
	fix := func() { err = errNone }
	defer fix()
	name := ""
	err = s.db.QueryRow("select", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user{name}, nil
}

func (s *store) GoodVariable(id string) string {
	u, err := s.findVariable(id)
	if err != nil {
		return ""
	}
	return u.Name
}

func (s *store) findInnerDefer(id string) (u *user, err error) {
	defer func() { defer func() { err = errNone }() }()
	name := ""
	err = s.db.QueryRow("select", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user{name}, nil
}

func (s *store) GoodInnerDefer(id string) string {
	u, err := s.findInnerDefer(id)
	if err != nil {
		return ""
	}
	return u.Name
}

func (s *store) findWrapAfter(id string) (u *user, err error) {
	defer func() { if err != nil { err = fmt.Errorf("find: %w", err) } }()
	defer setError(&err)
	name := ""
	err = s.db.QueryRow("select", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user{name}, nil
}

func (s *store) GoodWrapAfter(id string) string {
	u, err := s.findWrapAfter(id)
	if err != nil {
		return ""
	}
	return u.Name
}

func (s *store) findResetBefore(id string) (u *user, err error) {
	defer setError(&err)
	defer func() { err = nil }()
	name := ""
	err = s.db.QueryRow("select", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user{name}, nil
}

func (s *store) GoodResetBefore(id string) string {
	u, err := s.findResetBefore(id)
	if err != nil {
		return ""
	}
	return u.Name
}

func (s *store) findCloseAfter(id string) (u *user, err error) {
	defer s.db.Close()
	defer setError(&err)
	name := ""
	err = s.db.QueryRow("select", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user{name}, nil
}

func (s *store) GoodCloseAfter(id string) string {
	u, err := s.findCloseAfter(id)
	if err != nil {
		return ""
	}
	return u.Name
}

func (s *store) findCloseError(id string) (u *user, err error) {
	defer func() { if e := s.db.Close()
	e != nil && err == nil { err = e } }()
	defer setError(&err)
	name := ""
	err = s.db.QueryRow("select", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user{name}, nil
}

func (s *store) GoodCloseError(id string) string {
	u, err := s.findCloseError(id)
	if err != nil {
		return ""
	}
	return u.Name
}

func (s *store) findBranches(id string) (u *user, err error) {
	if s.off { defer setError(&err) } else { defer func() { err = errNone }() }
	name := ""
	err = s.db.QueryRow("select", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user{name}, nil
}

func (s *store) GoodBranches(id string) string {
	u, err := s.findBranches(id)
	if err != nil {
		return ""
	}
	return u.Name
}

func (s *store) findInterface(id string) (u *user, err error) {
	defer s.end.Close()
	defer setError(&err)
	name := ""
	err = s.db.QueryRow("select", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user{name}, nil
}

func (s *store) GoodInterface(id string) string {
	u, err := s.findInterface(id)
	if err != nil {
		return ""
	}
	return u.Name
}

func (s *store) findConditional(id string) (u *user, err error) {
	defer func() { if s.off && err == nil { err = errNone } }()
	name := ""
	err = s.db.QueryRow("select", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user{name}, nil
}

func (s *store) BadConditional(id string) string {
	u, err := s.findConditional(id)
	if err != nil {
		return ""
	}
	return u.Name // want "can give nil and no error"
}

func (s *store) findDeferredIf(id string) (u *user, err error) {
	if s.off { defer setError(&err) }
	name := ""
	err = s.db.QueryRow("select", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user{name}, nil
}

func (s *store) BadDeferredIf(id string) string {
	u, err := s.findDeferredIf(id)
	if err != nil {
		return ""
	}
	return u.Name // want "can give nil and no error"
}

func (s *store) findResetAfter(id string) (u *user, err error) {
	defer func() { err = nil }()
	defer setError(&err)
	name := ""
	err = s.db.QueryRow("select", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user{name}, nil
}

func (s *store) BadResetAfter(id string) string {
	u, err := s.findResetAfter(id)
	if err != nil {
		return ""
	}
	return u.Name // want "can give nil and no error"
}

func (s *store) findPossiblyNil(id string) (u *user, err error) {
	defer func() { if err == nil { err = s.db.Ping() } }()
	name := ""
	err = s.db.QueryRow("select", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user{name}, nil
}

func (s *store) BadPossiblyNil(id string) string {
	u, err := s.findPossiblyNil(id)
	if err != nil {
		return ""
	}
	return u.Name // want "can give nil and no error"
}

func (s *store) findCloseOnly(id string) (u *user, err error) {
	defer func() { if e := s.db.Close()
	e != nil && err == nil { err = e } }()
	name := ""
	err = s.db.QueryRow("select", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user{name}, nil
}

func (s *store) BadCloseOnly(id string) string {
	u, err := s.findCloseOnly(id)
	if err != nil {
		return ""
	}
	return u.Name // want "can give nil and no error"
}

func (s *store) findWrapOnly(id string) (u *user, err error) {
	defer func() { if err != nil { err = errNone } }()
	name := ""
	err = s.db.QueryRow("select", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user{name}, nil
}

func (s *store) BadWrapOnly(id string) string {
	u, err := s.findWrapOnly(id)
	if err != nil {
		return ""
	}
	return u.Name // want "can give nil and no error"
}

func (s *store) findOnlyValue(id string) (u *user, err error) {
	defer func() { if u != nil && err == nil { err = errNone } }()
	name := ""
	err = s.db.QueryRow("select", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user{name}, nil
}

func (s *store) BadOnlyValue(id string) string {
	u, err := s.findOnlyValue(id)
	if err != nil {
		return ""
	}
	return u.Name // want "can give nil and no error"
}

func (s *store) findRecover(id string) (u *user, err error) {
	defer func() { if r := recover()
	r != nil { err = errNone } }()
	name := ""
	err = s.db.QueryRow("select", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user{name}, nil
}

func (s *store) BadRecover(id string) string {
	u, err := s.findRecover(id)
	if err != nil {
		return ""
	}
	return u.Name // want "can give nil and no error"
}

func (s *store) findCopy(id string) (u *user, err error) {
	defer func(err error) { if err == nil { err = errNone } }(err)
	name := ""
	err = s.db.QueryRow("select", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user{name}, nil
}

func (s *store) BadCopy(id string) string {
	u, err := s.findCopy(id)
	if err != nil {
		return ""
	}
	return u.Name // want "can give nil and no error"
}

func (s *store) findShadow(id string) (u *user, err error) {
	{ var err error
	defer func() { err = errNone
	_ = err }() }
	name := ""
	err = s.db.QueryRow("select", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user{name}, nil
}

func (s *store) BadShadow(id string) string {
	u, err := s.findShadow(id)
	if err != nil {
		return ""
	}
	return u.Name // want "can give nil and no error"
}

func (s *store) findOtherPointer(id string) (u *user, err error) {
	other := error(nil)
	p := &err
	if s.off { p = &other }
	defer func() { *p = errNone }()
	name := ""
	err = s.db.QueryRow("select", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user{name}, nil
}

func (s *store) BadOtherPointer(id string) string {
	u, err := s.findOtherPointer(id)
	if err != nil {
		return ""
	}
	return u.Name // want "can give nil and no error"
}

func (s *store) findPhiReset(id string) (u *user, err error) {
	other := error(nil)
	p := &err
	if s.off { p = &other }
	defer resetError(p)
	defer setError(&err)
	name := ""
	err = s.db.QueryRow("select", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user{name}, nil
}

func (s *store) BadPhiReset(id string) string {
	u, err := s.findPhiReset(id)
	if err != nil {
		return ""
	}
	return u.Name // want "can give nil and no error"
}

func (s *store) findInnerReset(id string) (u *user, err error) {
	defer func() { err = errNone
	func() { err = nil }() }()
	name := ""
	err = s.db.QueryRow("select", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user{name}, nil
}

func (s *store) BadInnerReset(id string) string {
	u, err := s.findInnerReset(id)
	if err != nil {
		return ""
	}
	return u.Name // want "can give nil and no error"
}

func (s *store) findInnerDeferReset(id string) (u *user, err error) {
	defer func() { defer func() { err = nil }()
	err = errNone }()
	name := ""
	err = s.db.QueryRow("select", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user{name}, nil
}

func (s *store) BadInnerDeferReset(id string) string {
	u, err := s.findInnerDeferReset(id)
	if err != nil {
		return ""
	}
	return u.Name // want "can give nil and no error"
}

func (s *store) findUnknownReset(id string) (u *user, err error) {
	defer s.run(func() { err = nil })
	defer setError(&err)
	name := ""
	err = s.db.QueryRow("select", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user{name}, nil
}

func (s *store) BadUnknownReset(id string) string {
	u, err := s.findUnknownReset(id)
	if err != nil {
		return ""
	}
	return u.Name // want "can give nil and no error"
}

func (s *store) findSharedReset(id string) (u *user, err error) {
	reset := func() { err = nil }
	s.keep = reset
	defer s.keep()
	defer setError(&err)
	name := ""
	err = s.db.QueryRow("select", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user{name}, nil
}

func (s *store) BadSharedReset(id string) string {
	u, err := s.findSharedReset(id)
	if err != nil {
		return ""
	}
	return u.Name // want "can give nil and no error"
}

func (s *store) passSet(id string) (u *user, err error) {
	defer setError(&err)
	return s.findConditional(id)
}

func (s *store) GoodPass(id string) string {
	u, err := s.passSet(id)
	if err != nil {
		return ""
	}
	return u.Name
}

func (s *store) passWrap(id string) (u *user, err error) {
	defer func() {
		if err != nil {
			err = fmt.Errorf("pass: %w", err)
		}
	}()
	return s.findConditional(id)
}

func (s *store) BadPass(id string) string {
	u, err := s.passWrap(id)
	if err != nil {
		return ""
	}
	return u.Name // want "can give nil and no error"
}
`)
}

// TestNilResultDeferredPackage uses the results of a different package.
func TestNilResultDeferredPackage(t *testing.T) {
	t.Parallel()
	const load = `
	_, err = os.Stat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &File{name}, nil
}
`
	runFiles(t, report.RuleNilResultUse, map[string]string{
		"files/files.go": `package files

import (
	"errors"
	"os"
)

type File struct{ Name string }

func Find(name string) (f *File, err error) {
	defer func() {
		if f == nil && err == nil {
			err = errors.New("no file")
		}
	}()` + load + `
func Search(name string) (f *File, err error) {
	defer func() {
		if f != nil && err == nil {
			err = errors.New("a file")
		}
	}()` + load,
		"p/p.go": `package p

import "files"

func Good(name string) string {
	f, err := files.Find(name)
	if err != nil {
		return ""
	}
	return f.Name
}

func Bad(name string) string {
	f, err := files.Search(name)
	if err != nil {
		return ""
	}
	return f.Name // want "Search can give nil and no error"
}
`,
	}, "p")
}
