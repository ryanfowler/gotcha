package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestNilResultUse(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleNilResultUse, `package p

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"testing"
)

type user struct {
	Name string
	tags []string
}

func (u *user) label() string { return u.Name }

func (u *user) isGuest() bool { return u == nil || u.Name == "" }

type store struct {
	db    *sql.DB
	users []*user
	off   bool
}

func (s *store) find(id string) (*user, error) {
	var u user
	err := s.db.QueryRow("select", id).Scan(&u.Name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (s *store) search(name string) (*user, error) {
	if s.db == nil {
		return nil, errors.New("no database")
	}
	for _, u := range s.users {
		if u.Name == name {
			return u, nil
		}
	}
	return nil, nil
}

// pair gives two objects that describe the state of the store.
func (s *store) pair(id string) (*user, *user, error) {
	u, err := s.find(id)
	if err != nil || u == nil {
		return nil, nil, err
	}
	return u, s.users[0], nil
}

func (s *store) GoodPair() (string, error) {
	first, _, err := s.pair("a")
	if err != nil {
		return "", err
	}
	return first.Name, nil
}

func exists(name string) (bool, error) {
	if _, err := os.Stat(name); err != nil {
		return false, err
	}
	return true, nil
}

func fromFile(name string) (*user, error) {
	ok, err := exists(name)
	if err != nil {
		return nil, err
	}
	if ok {
		return &user{Name: name}, nil
	}
	return nil, nil // never runs
}

func GoodNever() (string, error) {
	u, err := fromFile("a")
	if err != nil {
		return "", err
	}
	return u.Name, nil
}

func (s *store) pass(id string) (*user, error) { return s.find(id) }

func convert(name string) (*user, error) {
	if name == "" {
		return nil, nil
	}
	return &user{Name: name}, nil
}

func (s *store) option() (*user, error) {
	if s.off {
		return nil, nil
	}
	return s.users[0], nil
}

func (s *store) both(name string) (*user, error) {
	if name == "" || s.off {
		return nil, nil
	}
	return s.users[0], nil
}

func (s *store) counted(name string) (*user, []string, error) {
	u, err := s.find(name)
	if err != nil {
		return nil, nil, err
	}
	if len(s.users) == len(u.tags) { // want "find can give nil"
		return nil, nil, nil
	}
	if s.db.Ping() == nil {
		return nil, nil, nil
	}
	return u, u.tags, nil
}

type config struct{ path string }

func (s *store) getConfig() config { return config{} }

func (s *store) configured() (*user, error) {
	c := s.getConfig()
	if c.path == "" {
		return nil, nil
	}
	return s.users[0], nil
}

func (s *store) GoodConfigured() string {
	if s.getConfig().path == "" {
		return ""
	}
	u, err := s.configured()
	if err != nil {
		return ""
	}
	return u.Name
}

func (s *store) twoErrors(id string) (u *user, fatal, temporary error) {
	if err := s.db.Ping(); err != nil {
		return nil, err, nil
	}
	return s.users[0], nil, nil
}

func (s *store) GoodTwoErrors(id string) string {
	u, fatal, temporary := s.twoErrors(id)
	if fatal != nil || temporary != nil {
		return ""
	}
	return u.Name
}

func stub() (*user, error) { return nil, nil }

func (s *store) known(id string) (*user, bool, error) {
	if u, err := s.find(id); err != nil || u == nil {
		return nil, false, err
	}
	return &user{}, true, nil
}

func (s *store) BadFind(id string) (string, error) {
	u, err := s.find(id)
	if err != nil {
		return "", err
	}
	return u.Name, nil // want "find can give nil and no error, and this code then panics"
}

func (s *store) BadSearch(id string) string {
	u, err := s.search(id)
	if err != nil {
		return ""
	}
	fmt.Println("found", len(id))
	return u.label() // want "search can give nil and no error"
}

func (s *store) BadPass(id string) string {
	u, err := s.pass(id)
	if err == nil {
		return u.Name // want "pass can give nil and no error"
	}
	return ""
}

func (s *store) BadCopy(id string) (user, error) {
	u, err := s.find(id)
	if err != nil {
		return user{}, err
	}
	return *u, nil // want "find can give nil"
}

func (s *store) BadLateCheck(id string) string {
	u, err := s.find(id)
	if err != nil {
		return ""
	}
	name := u.Name // want "find can give nil"
	if u != nil {
		return name
	}
	return ""
}

func (s *store) GoodCheck(id string) string {
	u, err := s.find(id)
	if err != nil || u == nil {
		return ""
	}
	return u.Name
}

func (s *store) GoodSwitch(id string) string {
	u, err := s.find(id)
	switch {
	case err != nil:
		return err.Error()
	case u == nil:
		return "none"
	}
	return u.Name
}

func (s *store) GoodNilMethod(id string) bool {
	u, err := s.find(id)
	if err != nil {
		return false
	}
	return u.isGuest()
}

func valid(u *user) bool { return u != nil }

func (s *store) GoodHelper(id string) string {
	u, err := s.find(id)
	if err != nil || !valid(u) {
		return ""
	}
	return u.Name
}

func (s *store) GoodOther(id string) string {
	a, err := convert("x")
	if err != nil {
		return ""
	}
	b, err := stub()
	if err != nil {
		return ""
	}
	c, err := s.option()
	if err != nil {
		return ""
	}
	d, ok, err := s.known(id)
	if err != nil || !ok {
		return ""
	}
	return a.Name + b.Name + c.Name + d.Name
}

func (s *store) GoodArguments(id string) string {
	u, err := s.both(id)
	if err != nil {
		return ""
	}
	return u.Name
}

func (s *store) GoodNewError(id string) (string, error) {
	u, err := s.find(id)
	if u == nil {
		err = errors.New("no such user")
	}
	if err != nil {
		return "", err
	}
	return u.Name, nil
}

func (s *store) BadShadow(id string) string {
	u, err := s.find(id)
	if err != nil {
		return ""
	}
	if u == nil {
		u, err := s.search(id)
		if err != nil || u == nil {
			return ""
		}
		fmt.Println(u.Name)
	}
	return u.Name // want "find can give nil"
}

func (s *store) GoodReason(id string) string {
	u, err := s.find(id)
	if err != nil {
		return ""
	}
	reason := ""
	switch {
	case u == nil:
		reason = "no user"
		fallthrough
	case s.off:
		if reason == "" {
			reason = u.Name
		}
	}
	return reason
}

func (s *store) option2(help func()) (*user, error) {
	if len(s.users[0].tags) > 0 {
		help()
		return nil, nil
	}
	return s.users[0], nil
}

func (s *store) GoodHelp() string {
	u, err := s.option2(func() { os.Exit(0) })
	if err != nil {
		return ""
	}
	return u.Name
}

func GoodTest(t *testing.T, s *store) {
	u, err := s.find("a")
	if err != nil {
		t.Fatal(err)
	}
	t.Log(u.Name)
}

func (s *store) GoodFlag(id string) string {
	u, tags, err := s.counted(id)
	if err != nil {
		return ""
	}
	if len(tags) > 1 {
		return u.Name
	}
	found := false
	for _, t := range tags {
		if t == id {
			found = true
		}
	}
	if !found {
		return ""
	}
	return u.Name
}

type request struct {
	id    string
	found bool
}

func (s *store) load(r *request) (*user, error) {
	u, err := s.search(r.id)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return nil, nil
	}
	r.found = true
	return u, nil
}

func (s *store) GoodArgumentFlag(id string) string {
	r := &request{id: id}
	u, err := s.load(r)
	if err != nil {
		return ""
	}
	if r.found {
		return u.Name
	}
	return ""
}

func (s *store) TurnOff() { s.off = true }

func (s *store) BadReceiverFlag(id string) string {
	u, err := s.load(&request{id: id})
	if err != nil {
		return ""
	}
	if s.off {
		return u.Name // want "load can give nil and no error"
	}
	return ""
}

func (s *store) GoodSize(id string) string {
	u, err := s.find(id)
	if err != nil {
		return ""
	}
	size := 0
	if u != nil {
		size = len(u.tags)
	}
	if id == "" {
		println("no name")
	}
	if size > 0 {
		return u.Name
	}
	return ""
}

func (s *store) BadSize(id string) string {
	u, err := s.find(id)
	if err != nil {
		return ""
	}
	size := 0
	if u != nil {
		size = len(u.tags)
	}
	if id == "" {
		println("no name")
	}
	if size == 0 {
		return u.Name // want "find can give nil and no error"
	}
	return ""
}

func (s *store) GoodKnownError(id string) string {
	u, err := s.find(id)
	if errors.Is(err, sql.ErrConnDone) {
		return u.Name // use-after-error
	}
	return ""
}

// GoodOutside stores the result in a variable of the function that has the literal.
func (s *store) GoodOutside(id string) (name string) {
	var u *user
	each(func() (err error) {
		if u, err = s.find(id); err != nil {
			return err
		}
		if u != nil && u.Name != "" {
			name = "known"
		}
		return nil
	})
	if u == nil {
		return ""
	}
	return name
}

// GoodOtherLiteral sets the variable again in a different function literal.
func (s *store) GoodOtherLiteral(id string) (name string) {
	var u *user
	fill := func() { u = &user{Name: id} }
	each(func() (err error) {
		if u, err = s.find(id); err != nil {
			return err
		}
		fill()
		name = u.Name
		return nil
	})
	return name
}

func (s *store) BadOutside(id string) (name string) {
	var u *user
	each(func() (err error) {
		if u, err = s.find(id); err != nil {
			return err
		}
		name = u.Name // want "find can give nil and no error"
		return nil
	})
	if u == nil {
		return ""
	}
	return name
}

func each(f func() error) { _ = f() }
`)
}

// TestNilResultProjectError checks a condition that needs the error of a function of the project, also from a different package.
func TestNilResultProjectError(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleNilResultUse, map[string]string{
		"common/common.go": `package common

import (
	"errors"
	"fmt"
)

func NewError(args ...any) error { return errors.New(fmt.Sprint(args...)) }

// Check gives nil if there is a name.
func Check(name string) error {
	if name == "" {
		return errors.New("no name")
	}
	return nil
}
`,
		"p/p.go": `package p

import (
	"database/sql"
	"errors"

	"common"
)

type user struct{ id int }

func find(db *sql.DB, name string) (*user, error) {
	u := new(user)
	err := db.QueryRow("select", name).Scan(&u.id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return u, nil
}

func set(id int) error { println(id); return nil }

func newError(text string) error { return errors.New(text) }

func GoodOtherPackage(db *sql.DB, name string) error {
	u, err := find(db, name)
	if err == nil && u == nil {
		err = common.NewError("no user ", name)
	}
	if err == nil {
		err = set(u.id)
	}
	return err
}

func GoodSamePackage(db *sql.DB, name string) error {
	u, err := find(db, name)
	if err == nil && u == nil {
		err = newError("no user")
	}
	if err == nil {
		err = set(u.id)
	}
	return err
}

// GoodLater uses the value again after a second assignment of the error.
func GoodLater(db *sql.DB, name string) (int, error) {
	u, err := find(db, name)
	if err == nil && u == nil {
		err = common.NewError("no user ", name)
	}
	if err == nil {
		err = set(u.id)
	}
	if err != nil {
		return 0, err
	}
	return u.id, nil
}

func BadLater(db *sql.DB, name string) (int, error) {
	u, err := find(db, name)
	if err == nil && u == nil {
		err = common.NewError("no user ", name)
	}
	if err != nil {
		err = set(1)
	}
	if err != nil {
		return 0, err
	}
	return u.id, nil // want "find can give nil and no error"
}

func BadPossibleError(db *sql.DB, name string) error {
	u, err := find(db, name)
	if err == nil && u == nil {
		err = common.Check(name)
	}
	if err == nil {
		err = set(u.id) // want "find can give nil and no error"
	}
	return err
}

func BadNoError(db *sql.DB, name string) error {
	u, err := find(db, name)
	if err == nil && u == nil {
		println("no user")
	}
	if err == nil {
		err = set(u.id) // want "find can give nil and no error"
	}
	return err
}

func BadOtherVariable(db *sql.DB, name string) error {
	u, err := find(db, name)
	if err == nil && u == nil {
		err := common.NewError("no user ", name)
		println(err.Error())
	}
	if err == nil {
		err = set(u.id) // want "find can give nil and no error"
	}
	return err
}
`,
	}, "p")
}

// TestNilResultFatal checks code whose check for nil calls something that ends the program. The code does not always show this: the logger
// can be an interface, and the function that ends the program can be in a field.
func TestNilResultFatal(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleNilResultUse, map[string]string{
		"logger/logger.go": `package logger

import (
	"fmt"
	"os"
)

type Entry interface {
	Fatal(msg string)
	Stop(msg string)
	Warn(msg string)
	FatalError(msg string) error
	FatalOnError(err error)
	ExitBlock(name string)
}

type entry struct{ exit func(int) }

func (e entry) Fatal(msg string)            { fmt.Println(msg); os.Exit(1) }
func (e entry) Stop(msg string)             { os.Exit(1) }
func (e entry) Warn(msg string)             { fmt.Println(msg) }
func (e entry) FatalError(msg string) error { return fmt.Errorf("fatal: %s", msg) }

func (e entry) FatalOnError(err error) {
	if err != nil {
		os.Exit(1)
	}
}

func (e entry) ExitBlock(name string) { fmt.Println("end of", name) }

func KV(key string) Entry { return entry{} }

func Die(msg string) { KV("a").Fatal(msg) }

func DieIf(quit bool, msg string) {
	if quit {
		KV("a").Fatal(msg)
	}
	fmt.Println(msg)
}

type Logger struct{ ExitFunc func(int) }

func (l *Logger) Die(msg string) {
	fmt.Println(msg)
	l.ExitFunc(1)
}
`,
		"p/p.go": `package p

import (
	"database/sql"
	"errors"
	"fmt"
	"os"

	"logger"
)

type user struct{ id int }

func find(db *sql.DB, name string) (*user, error) {
	u := new(user)
	err := db.QueryRow("select", name).Scan(&u.id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return u, nil
}

func GoodInterface(db *sql.DB) int {
	u, err := find(db, "a")
	if err != nil {
		logger.KV("a").Fatal("no database")
	}
	if u == nil || u.id == 0 {
		logger.KV("a").Fatal("no user")
	}
	return u.id
}

func GoodHelper(db *sql.DB) int {
	u, err := find(db, "a")
	if err != nil {
		logger.Die("no database")
	}
	if u == nil {
		logger.Die("no user")
	}
	return u.id
}

func GoodField(db *sql.DB, l *logger.Logger) int {
	u, err := find(db, "a")
	if err != nil {
		l.Die("no database")
	}
	if u == nil {
		l.Die("no user")
	}
	return u.id
}

var exit, Exit = os.Exit, os.Exit

func GoodVariable(db *sql.DB) int {
	u, err := find(db, "a")
	if err != nil {
		return 0
	}
	if u == nil {
		exit(1)
	}
	return u.id
}

func GoodExportedVariable(db *sql.DB) int {
	u, err := find(db, "a")
	if err != nil {
		return 0
	}
	if u == nil {
		Exit(1)
	}
	return u.id
}

func quit(msg string) {
	fmt.Println("end")
	if msg != "" {
		logger.KV("a").Fatal(msg)
	} else {
		panic("no message")
	}
}

func GoodOwnHelper(db *sql.DB, msg string) int {
	u, err := find(db, "a")
	if err != nil {
		return 0
	}
	if u == nil {
		quit(msg)
	}
	return u.id
}

type quiet interface{ Fatal(msg string) }

type noLogger struct{}

func (noLogger) Fatal(string) {}

func BadKnownLogger(db *sql.DB) int {
	var l quiet = noLogger{}
	u, err := find(db, "a")
	if err != nil {
		return 0
	}
	if u == nil {
		l.Fatal("no user")
	}
	return u.id // want "find can give nil and no error"
}

func BadWarn(db *sql.DB) int {
	u, err := find(db, "a")
	if err != nil {
		logger.KV("a").Fatal("no database")
	}
	if u == nil {
		logger.KV("a").Warn("no user")
		logger.KV("a").ExitBlock("search")
	}
	return u.id // want "find can give nil and no error, and this code then panics; do not use the result if the check finds nil"
}

func BadNoCheck(db *sql.DB) int {
	u, err := find(db, "a")
	if err != nil {
		logger.KV("a").Fatal("no database")
	}
	return u.id // want "find can give nil and no error, and this code then panics; examine if the result is nil"
}

func BadOneWay(db *sql.DB, strict bool) int {
	u, err := find(db, "a")
	if err != nil {
		return 0
	}
	if u == nil && strict {
		logger.KV("a").Fatal("no user")
	}
	return u.id // want "find can give nil and no error"
}

func BadCondition(db *sql.DB, strict bool) int {
	u, err := find(db, "a")
	if err != nil {
		return 0
	}
	if u == nil {
		logger.DieIf(strict, "no user")
	}
	return u.id // want "find can give nil and no error"
}

func BadGivesError(db *sql.DB) int {
	u, err := find(db, "a")
	if err != nil {
		return 0
	}
	if u == nil {
		_ = logger.KV("a").FatalError("no user")
	}
	return u.id // want "find can give nil and no error"
}

func BadOtherCondition(db *sql.DB) int {
	u, err := find(db, "a")
	if err != nil {
		return 0
	}
	if u == nil {
		logger.KV("a").FatalOnError(err)
	}
	return u.id // want "find can give nil and no error"
}

func helper(msg string) {
	defer func() { _ = recover() }()
	panic(msg)
}

func BadRecovers(db *sql.DB) int {
	u, err := find(db, "a")
	if err != nil {
		return 0
	}
	if u == nil {
		helper("no user")
	}
	return u.id // want "find can give nil and no error"
}
`,
	}, "p")
}

// TestNilResultOfUnnamedFunction has calls of a function literal and of the value of a method.
func TestNilResultOfUnnamedFunction(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleNilResultUse, map[string]string{
		"store/store.go": `package store

import "errors"

type User struct{ Name string }

type Store struct{ Users []*User }

func (s *Store) Find(name string) (*User, error) {
	if s.Users == nil {
		return nil, errors.New("no users")
	}
	for _, u := range s.Users {
		if u.Name == name {
			return u, nil
		}
	}
	return nil, nil
}
`,
		"p/p.go": `package p

import (
	"errors"

	"store"
)

func Literal(users []*store.User, name string) (string, error) {
	find := func(name string) (*store.User, error) {
		if users == nil {
			return nil, errors.New("no users")
		}
		for _, u := range users {
			if u.Name == name {
				return u, nil
			}
		}
		return nil, nil
	}
	u, err := find(name)
	if err != nil {
		return "", err
	}
	return u.Name, nil // want "the function literal can give nil and no error"
}

func MethodValue(s *store.Store, name string) (string, error) {
	find := s.Find
	u, err := find(name)
	if err != nil {
		return "", err
	}
	return u.Name, nil // want "Find can give nil and no error"
}
`,
	}, "store", "p")
}
