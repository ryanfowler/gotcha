package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestCommitError checks a commit whose error the code ignores.
func TestCommitError(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"gorm.io/gorm/gorm.go": `package gorm

type DB struct{ Error error }

func (db *DB) Begin() *DB          { return db }
func (db *DB) Commit() *DB         { return db }
func (db *DB) Rollback() *DB       { return db }
func (db *DB) Create(any) *DB      { return db }
`,
		"p/p.go": `package p

import (
	"context"
	"database/sql"

	"gorm.io/gorm"
)

func Bad(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM users"); err != nil {
		tx.Rollback()
		return err
	}
	tx.Commit() // want "if Commit fails, the database does not keep the changes"
	return nil
}

func BadDefer(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Commit() // want "if Commit fails"
	_, err = tx.Exec("DELETE FROM users")
	return err
}

func BadReturning(db *sql.DB) (id int) {
	tx, _ := db.Begin()
	tx.QueryRow("INSERT INTO users DEFAULT VALUES RETURNING id").Scan(&id)
	tx.Commit() // want "if Commit fails"
	return id
}

func clean(tx *sql.Tx) { tx.Exec("DELETE FROM users") }

func BadHelper(db *sql.DB) {
	tx, _ := db.Begin()
	clean(tx)
	tx.Commit() // want "if Commit fails"
}

type session interface {
	Get(context.Context) error
	Set(key, value string) error
	CommitTransaction(context.Context) error
	AbortTransaction(context.Context) error
}

func BadSession(ctx context.Context, s session) {
	s.Set("a", "b")
	s.CommitTransaction(ctx) // want "if CommitTransaction fails"
}

func BadGorm(db *gorm.DB) error {
	tx := db.Begin()
	if err := tx.Create(1).Error; err != nil {
		tx.Rollback()
		return err
	}
	tx.Commit() // want "if Commit fails"
	return nil
}

func BadGormEarly(db *gorm.DB) error {
	tx := db.Begin()
	tx.Create(1)
	if tx.Error != nil {
		tx.Rollback()
		return tx.Error
	}
	tx.Commit() // want "if Commit fails"
	return nil
}

func GoodSession(ctx context.Context, s session) error {
	if err := s.Get(ctx); err != nil {
		s.AbortTransaction(ctx)
		return err
	}
	s.CommitTransaction(ctx)
	return nil
}

func GoodReadOnly(ctx context.Context, db *sql.DB, query string) error {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Commit()
	_, err = tx.Query(query)
	return err
}

func Good(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	tx.Exec("DELETE FROM users")
	return tx.Commit()
}

func GoodRead(db *sql.DB) (n int) {
	tx, _ := db.Begin()
	defer tx.Commit()
	tx.QueryRow("SELECT COUNT(*) FROM users").Scan(&n)
	return n
}

func GoodGorm(db *gorm.DB) error {
	tx := db.Begin()
	tx.Create(1)
	return tx.Commit().Error
}

func GoodGormField(db *gorm.DB) error {
	tx := db.Begin()
	tx.Create(1)
	tx.Commit()
	return tx.Error
}

type offsets struct{}

func (offsets) Commit() error { return nil }

// GoodOffsets does not end a transaction.
func GoodOffsets(o offsets) { o.Commit() }
`})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleCommitError: true}}), "p")
}
