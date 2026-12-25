package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestLostUpdate checks the changes of an amount without a lock of the row.
func TestLostUpdate(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"gorm.io/gorm/clause/clause.go": `package clause

type Expression interface{ Build() }

type Locking struct{ Strength string }

func (Locking) Build() {}
`,
		"gorm.io/gorm/gorm.go": `package gorm

import (
	"database/sql"

	"gorm.io/gorm/clause"
)

type DB struct{ Error error }

func Expr(sql string, args ...any) any { return nil }

func (db *DB) Model(value any) *DB                       { return db }
func (db *DB) Clauses(conds ...clause.Expression) *DB    { return db }
func (db *DB) Set(key string, value any) *DB             { return db }
func (db *DB) Where(query any, args ...any) *DB          { return db }
func (db *DB) First(dest any, conds ...any) *DB          { return db }
func (db *DB) Save(value any) *DB                        { return db }
func (db *DB) Update(column string, value any) *DB       { return db }
func (db *DB) Transaction(f func(tx *DB) error, opts ...*sql.TxOptions) error { return f(db) }
`,
		"gorm.io/driver/sqlite/sqlite.go": `package sqlite

func Open(name string) any { return nil }
`,
		"q/config/config.go": `package config

import (
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

var DB *gorm.DB

func ForID(id int) *gorm.DB { return DB }

var Dialector = sqlite.Open("app.db")
`,
		"q/q.go": `package q

import (
	"gorm.io/gorm"
	"q/config"
)

type User struct{ Balance float64 }

func Pay(id int, amount float64) error {
	var user User
	config.DB.First(&user, id)
	user.Balance -= amount
	return config.DB.Save(&user).Error // want "the function reads Balance at q.go:12"
}

func PayGet(id int, amount float64) error {
	var user User
	config.ForID(id).First(&user, id)
	user.Balance -= amount
	return config.ForID(id).Save(&user).Error // want "the function reads Balance"
}

func PayCaptured(id int, amount float64) {
	var tx *gorm.DB
	func() {
		var user User
		tx = tx.First(&user, id)
		user.Balance -= amount
		tx.Save(&user) // want "the function reads Balance"
	}()
}

func GoodTransaction(id int, amount float64) error {
	return config.DB.Transaction(func(tx *gorm.DB) error {
		var user User
		tx.First(&user, id)
		user.Balance -= amount
		return tx.Save(&user).Error
	})
}
`,
		"p/p.go": `package p

import (
	"database/sql"
	"sync"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type User struct {
	ID, Age int
	Balance float64
}

type Item struct{ Stock, Version int }

func Pay(db *gorm.DB, id int, amount float64) error {
	var user User
	if err := db.First(&user, id).Error; err != nil {
		return err
	}
	user.Balance -= amount
	return db.Save(&user).Error // want "the function reads Balance at p.go:20"
}

func PayInTransaction(db *gorm.DB, id int, amount float64) error {
	return db.Transaction(func(tx *gorm.DB) error {
		user := &User{}
		tx.First(user, id)
		return tx.Model(user).Update("balance", user.Balance-amount).Error // want "the function reads Balance at p.go:30"
	})
}

func GoodLock(db *gorm.DB, id int, amount float64) error {
	return db.Transaction(func(tx *gorm.DB) error {
		var user User
		tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&user, id)
		user.Balance -= amount
		return tx.Save(&user).Error
	})
}

func GoodOption(db *gorm.DB, id int, amount float64) error {
	var user User
	db.Set("gorm:query_option", "FOR UPDATE").First(&user, id)
	user.Balance -= amount
	return db.Save(&user).Error
}

var mu sync.Mutex

func GoodMutex(db *gorm.DB, id int, amount float64) error {
	mu.Lock()
	defer mu.Unlock()
	var user User
	db.First(&user, id)
	user.Balance -= amount
	return db.Save(&user).Error
}

func GoodExpr(db *gorm.DB, id int, amount float64) error {
	var user User
	db.First(&user, id)
	return db.Model(&user).Update("balance", gorm.Expr("balance - ?", amount)).Error
}

func GoodVersion(db *gorm.DB, id int) error {
	var item Item
	db.First(&item, id)
	item.Stock--
	return db.Save(&item).Error
}

func GoodOther(db *gorm.DB, id int) error {
	var user User
	db.First(&user, id)
	user.Age++
	user.Balance = 0
	return db.Save(&user).Error
}

func PayField(db *gorm.DB, id int, amount float64) error {
	var user User
	db.First(&user, id)
	user.Balance -= amount
	return db.Model(&user).Update("balance", user.Balance).Error // want "the function reads Balance"
}

type Blocked struct {
	Balance float64
	Blocked bool
}

func checkBlock() {}

func PayBlocked(db *gorm.DB, id int, amount float64) error {
	checkBlock()
	var user Blocked
	db.First(&user, id)
	user.Balance -= amount
	return db.Save(&user).Error // want "the function reads Balance"
}

func PayCaptured(id int, amount float64) {
	var tx *gorm.DB
	func() {
		var user User
		tx = tx.First(&user, id)
		user.Balance -= amount
		tx.Save(&user) // want "the function reads Balance"
	}()
}

func GoodLevel(db *gorm.DB, id int, amount float64) error {
	return db.Transaction(func(tx *gorm.DB) error {
		var user User
		tx.First(&user, id)
		user.Balance -= amount
		return tx.Save(&user).Error
	}, &sql.TxOptions{Isolation: sql.LevelSerializable})
}

func GoodOldAmount(db *gorm.DB, id int, amount float64) error {
	var user User
	db.First(&user, id)
	return db.Model(&user).Where("balance = ?", user.Balance).Update("balance", user.Balance-amount).Error
}

func GoodOtherColumn(db *gorm.DB, id int, amount float64) error {
	var user User
	db.First(&user, id)
	return db.Model(&user).Update("limit", user.Balance-amount).Error
}

func GoodNew(db *gorm.DB, amount float64) error {
	var user User
	user.Balance += amount
	return db.Save(&user).Error
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleLostUpdate: true}}), "p", "q")
}
