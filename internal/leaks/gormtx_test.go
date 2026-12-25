package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestGormTransactions checks the transactions of gorm that stay open at a return.
func TestGormTransactions(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleResourceLeak, gormTransactions, "p")
	runFiles(t, report.RuleEarlyUse, map[string]string{
		"gorm.io/gorm/gorm.go": gormTransactions["gorm.io/gorm/gorm.go"],
		"p/p.go": `package p

import "gorm.io/gorm"

var db *gorm.DB

func Good() error {
	tx := db.Begin()
	defer tx.Rollback()
	return tx.Commit().Error
}
`,
	}, "p")
}

var gormTransactions = map[string]string{
	"gorm.io/gorm/gorm.go": `package gorm

type DB struct {
	Error        error
	RowsAffected int64
}

func (db *DB) Begin(opts ...any) *DB            { return db }
func (db *DB) Commit() *DB                      { return db }
func (db *DB) Rollback() *DB                    { return db }
func (db *DB) Debug() *DB                       { return db }
func (db *DB) Where(query any, args ...any) *DB { return db }
func (db *DB) First(dest any, conds ...any) *DB { return db }
func (db *DB) Create(value any) *DB             { return db }
`,
	"p/p.go": `package p

import (
	"database/sql"
	"errors"

	"gorm.io/gorm"
)

var (
	db   *gorm.DB
	conn *sql.DB
)

type User struct{ ID int }

func BadReturn(id int) error {
	tx := db.Begin() // want "the gorm transaction from Begin is not closed if the function returns at p.go:24"
	if tx.Error != nil {
		return tx.Error
	}
	var user User
	if err := tx.First(&user, id).Error; err != nil {
		return err
	}
	if err := tx.Create(&user).Error; err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit().Error
}

func BadRecover(id int) error {
	tx := db.Begin() // want "the gorm transaction from Begin is not closed if the function returns at p.go:41"
	defer func() {
		if r := recover(); r != nil {
			tx.Rollback()
		}
	}()
	if id == 0 {
		return errors.New("no ID")
	}
	if err := tx.Create(&User{}).Error; err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit().Error
}

func BadRecoverSQL(id int) error {
	tx, err := conn.Begin() // want "the transaction from Begin is not closed if the function returns at p.go:62"
	if err != nil {
		return err
	}
	defer func() {
		if r := recover(); r != nil {
			tx.Rollback()
			panic(r)
		}
	}()
	if _, err := tx.Exec("DELETE FROM users"); err != nil {
		return err
	}
	return tx.Commit()
}

func GoodDefer(id int) error {
	tx := db.Begin()
	defer tx.Rollback()
	if err := tx.First(&User{}, id).Error; err != nil {
		return err
	}
	return tx.Commit().Error
}

func GoodDeferError(id int) (err error) {
	tx := db.Begin()
	defer func() {
		if r := recover(); r != nil {
			tx.Rollback()
		} else if err != nil {
			tx.Rollback()
		} else {
			err = tx.Commit().Error
		}
	}()
	if err := tx.First(&User{}, id).Error; err != nil {
		return err
	}
	return nil
}

func GoodEach(id int) error {
	tx := db.Begin()
	if err := tx.Error; err != nil {
		return err
	}
	if tx.Where("id = ?", id).First(&User{}).RowsAffected == 0 {
		tx.Rollback()
		return errors.New("no user")
	}
	return tx.Commit().Error
}

func GoodChain(id int) error {
	tx := db.Begin()
	tx = tx.Where("id = ?", id)
	if err := tx.First(&User{}).Error; err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit().Error
}

func GoodDebug() error {
	tx := db.Begin().Debug()
	if tx.Error != nil {
		return tx.Error
	}
	defer tx.Rollback()
	return tx.Commit().Error
}

func GoodNested() error {
	tx := db.Begin()
	defer tx.Rollback()
	inner := tx.Begin()
	if err := inner.Create(&User{}).Error; err != nil {
		return err
	}
	inner.Commit()
	return tx.Commit().Error
}

func GoodReturned() *gorm.DB {
	tx := db.Begin()
	return tx.Where("id = 1")
}

type store struct{ tx *gorm.DB }

func GoodKept(s *store) error {
	s.tx = db.Begin()
	return s.tx.Error
}

func GoodPanic(id int) {
	tx := db.Begin()
	if err := tx.First(&User{}, id).Error; err != nil {
		panic(err)
	}
	tx.Commit()
}
`,
}
