package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestOutsideTransaction(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"gorm.io/gorm/gorm.go": `package gorm

type DB struct{ Error error }

func (db *DB) Begin() *DB                          { return nil }
func (db *DB) Commit() *DB                         { return nil }
func (db *DB) Rollback() *DB                       { return nil }
func (db *DB) Where(q any, args ...any) *DB        { return nil }
func (db *DB) Exec(q string, args ...any) *DB { return db }
func (db *DB) Create(v any) *DB                    { return nil }
func (db *DB) First(v any) *DB                     { return nil }
func (db *DB) Transaction(f func(tx *DB) error) error { return nil }
`,
		"github.com/jmoiron/sqlx/sqlx.go": `package sqlx

import "database/sql"

type DB struct{ *sql.DB }
type Tx struct{ *sql.Tx }

func (db *DB) Beginx() (*Tx, error)                                  { return nil, nil }
func (db *DB) NamedExec(q string, arg any) (sql.Result, error)       { return nil, nil }
`,
		"example.com/p/p.go": `package p

import (
	"database/sql"

	"github.com/jmoiron/sqlx"
	"gorm.io/gorm"
)

type store struct {
	db    *sql.DB
	other *sql.DB
	x     *sqlx.DB
	g     *gorm.DB
}

func Bad(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("UPDATE a"); err != nil {
		return err
	}
	if _, err := db.Exec("INSERT INTO b"); err != nil { // want "the code writes to the database while its transaction from p.go:18 is open"
		return err
	}
	return tx.Commit()
}

func (s *store) BadField(q string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	if _, err := s.db.Exec(q); err != nil { // want "while its transaction"
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

func (s *store) insert(q string) error {
	_, err := s.db.Exec(q)
	return err
}

func (s *store) BadHelper(q string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	if err := s.insert(q); err != nil { // want "while its transaction"
		return err
	}
	return tx.Commit()
}

func (s *store) BadSqlx(q string) error {
	tx, err := s.x.Beginx()
	if err != nil {
		return err
	}
	if _, err := s.x.Exec(q); err != nil { // want "while its transaction"
		return err
	}
	return tx.Commit()
}

func (s *store) BadGorm(v any) error {
	return s.g.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(v).Error; err != nil {
			return err
		}
		return s.g.Where("a").Create(v).Error // want "while its transaction"
	})
}

var shared *gorm.DB

func BadGormGlobal(v any) error {
	tx := shared.Begin()
	if err := tx.Create(v).Error; err != nil {
		tx.Rollback()
		return err
	}
	shared.Create(v) // want "while its transaction"
	return tx.Commit().Error
}

func saveShared(v any) error { return shared.Create(v).Error }

// Correct: the transaction replaces the shared database.
func GoodGormReplaced(v any) error {
	tx := shared.Begin()
	original := shared
	shared = tx
	err := saveShared(v)
	shared = original
	if err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit().Error
}

func BadGormOpened(open func() *gorm.DB, v any) error {
	shared = open()
	tx := shared.Begin()
	if err := saveShared(v); err != nil { // want "while its transaction"
		tx.Rollback()
		return err
	}
	return tx.Commit().Error
}

func BadGormReplacedLater(v any) error {
	tx := shared.Begin()
	saveShared(v) // want "while its transaction"
	err := tx.Commit().Error
	shared = nil
	return err
}

func BadGormReplacedInLoop(all []any) error {
	for _, v := range all {
		tx := shared.Begin()
		saveShared(v) // want "while its transaction"
		if err := tx.Commit().Error; err != nil {
			return err
		}
		shared = nil
	}
	return nil
}

func conn() *gorm.DB { return shared }

func BadGormFunc(v any) error {
	return conn().Transaction(func(tx *gorm.DB) error {
		return conn().Create(v).Error // want "while its transaction"
	})
}

func save(db *gorm.DB, v any) { db.Create(v) }

func BadGormArgument(db *gorm.DB, v any) error {
	return db.Transaction(func(tx *gorm.DB) error {
		save(tx, v)
		save(db, v) // want "while its transaction"
		return nil
	})
}

func saveBoth(db, tx *gorm.DB, v any) { tx.Create(v) }

// Correct: the function also gets the transaction.
func GoodGormBoth(db *gorm.DB, v any) error {
	return db.Transaction(func(tx *gorm.DB) error {
		saveBoth(db, tx, v)
		return nil
	})
}

// Correct: the write is before the transaction, or after its end.
func (s *store) GoodOrder(q string) error {
	if err := s.insert(q); err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return s.insert("failed")
	}
	if _, err := tx.Exec(q); err != nil {
		tx.Rollback()
		s.insert("failed")
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return s.insert(q)
}

// Correct: a loop with one transaction for each iteration.
func (s *store) GoodLoop(all []string) error {
	for _, q := range all {
		s.insert(q)
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(q); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// Correct: a different database, and a statement that does not write.
func (s *store) GoodOther(q string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	s.other.Exec(q)
	s.db.Exec("PRAGMA optimize")
	s.db.Query("SELECT 1")
	s.db.Exec("EXPLAIN SELECT 1")
	s.db.Exec("WITH a AS (SELECT 1) SELECT * FROM a")
	return tx.Commit()
}

func (s *store) GoodGorm(v any) error {
	return s.g.Transaction(func(tx *gorm.DB) error {
		s.g.Where("a").First(v)
		return tx.Where("a").Create(v).Error
	})
}

// Correct: the methods of the copy use the transaction.
func (s *store) GoodCopy(v any) error {
	return s.g.Transaction(func(tx *gorm.DB) error {
		c := &store{g: tx}
		return c.create(v)
	})
}

func (s *store) create(v any) error { return s.g.Create(v).Error }

func (s *store) GoodAdvisoryLock(v any) error {
	return s.g.Transaction(func(tx *gorm.DB) error {
		tx.Exec("SELECT pg_advisory_xact_lock(?)", 1)
		return s.create(v)
	})
}

func (s *store) BadEarlierLock(v any) error {
	tx := s.g.Begin()
	tx.Exec("SELECT pg_advisory_xact_lock(?)", 1)
	tx.Commit()
	tx = s.g.Begin()
	s.create(v) // want "while its transaction"
	tx.Commit()
	return nil
}

func (s *store) BadLateLock(v any) error {
	return s.g.Transaction(func(tx *gorm.DB) error {
		err := s.create(v) // want "while its transaction"
		tx.Exec("SELECT pg_advisory_xact_lock(?)", 1)
		return err
	})
}

type nested struct{ *store }

func (n *nested) BadNested(v any) error {
	return n.g.Transaction(func(tx *gorm.DB) error {
		return n.create(v) // want "while its transaction"
	})
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleOutsideTransaction: true}}), "example.com/p")
}
