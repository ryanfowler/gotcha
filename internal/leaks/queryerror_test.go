package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestLostQueryErrors checks the code that looks for the error of a query of gorm in the database.
func TestLostQueryErrors(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleLostQueryError, map[string]string{
		"gorm.io/gorm/gorm.go": `package gorm

type DB struct {
	Error        error
	RowsAffected int64
}

func Open(name string) (*DB, error)             { return &DB{}, nil }
func (db *DB) Begin(opts ...any) *DB            { return db }
type Session struct{ Initialized bool }

func (db *DB) Session(s *Session) *DB           { return db }
func (db *DB) Rollback() *DB                    { return db }
func (db *DB) Debug() *DB                       { return db }
func (db *DB) Where(query any, args ...any) *DB { return db }
func (db *DB) First(dest any, conds ...any) *DB { return db }
func (db *DB) Create(value any) *DB             { return db }
`,
		"p/p.go": `package p

import (
	"errors"

	"gorm.io/gorm"
)

var db *gorm.DB

type User struct{ ID int }

type store struct{ db *gorm.DB }

func BadGlobal(user *User) error {
	db.Create(user)
	return db.Error // want "Create at p.go:16 returns its Error in a new"
}

func (s *store) BadField(id int) (*User, error) {
	var user User
	s.db.Where("id = ?", id).First(&user)
	if s.db.RowsAffected == 0 { // want "RowsAffected here is always 0"
		return nil, errors.New("no user")
	}
	return &user, nil
}

func BadOpen(user *User) error {
	conn, err := gorm.Open("x")
	if err != nil {
		return err
	}
	conn.Create(user)
	if conn.Error != nil { // want "always nil"
		return conn.Error
	}
	return nil
}

func BadTransaction(user *User) error {
	tx := db.Begin()
	tx.Create(user)
	if tx.Error != nil { // want "always nil"
		tx.Rollback()
	}
	return nil
}

func GoodResult(user *User) error {
	if err := db.Create(user).Error; err != nil {
		return err
	}
	tx := db.Begin()
	return tx.Error
}

func GoodQuery(id int) (*User, error) {
	var user User
	query := db.Where("id = ?", id)
	query.First(&user)
	return &user, query.Error
}

func GoodRollback(user *User) error {
	tx := db.Begin()
	tx.Create(user)
	tx.Rollback()
	return tx.Error
}

func GoodSession(user *User) error {
	tx := db.Session(&gorm.Session{Initialized: true})
	tx.Create(user)
	return tx.Error
}

type scoped struct{ db *gorm.DB }

func newScoped(db *gorm.DB) *scoped { return &scoped{db} }

func GoodScoped(user *User) error { return newScoped(db.Where("id = 1")).get(user) }

func (s *scoped) get(user *User) error {
	s.db.First(user)
	return s.db.Error
}

type helped struct{ db *gorm.DB }

func query(id int) *gorm.DB { return db.Where("id = ?", id) }

func (h *helped) Good(user *User) error {
	h.db = query(user.ID)
	h.db.First(user)
	return h.db.Error
}

func UnknownParameter(tx *gorm.DB, user *User) error {
	tx.Create(user)
	return tx.Error
}

type Paginator struct{ DB *gorm.DB }

func GoodPages(p Paginator, users *[]User) error {
	p.DB.First(users)
	return p.DB.Error
}

type chained struct{ db *gorm.DB }

func (b *chained) where(id int) { b.db = b.db.Where("id = ?", id) }

func (b *chained) Good(user *User) error {
	b.db.First(user)
	return b.db.Error
}

func (s *store) GoodOther(user *User) error {
	db.Create(user)
	return s.db.Error
}
`,
	}, "p")
}
