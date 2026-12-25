package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestKeptCondition checks the queries of gorm that share a query with conditions.
func TestKeptCondition(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"gorm.io/gorm/gorm.go": `package gorm

type DB struct{ Error error }

type Session struct{ NewDB bool }

func (db *DB) Model(value any) *DB              { return db }
func (db *DB) Where(query any, args ...any) *DB { return db }
func (db *DB) Limit(limit int) *DB              { return db }
func (db *DB) Find(dest any, conds ...any) *DB  { return db }
func (db *DB) Count(count *int64) *DB           { return db }
func (db *DB) Session(config *Session) *DB      { return db }
`,
		"p/p.go": `package p

import "gorm.io/gorm"

type Order struct{ ID, User int }

func Bad(db *gorm.DB, user int) (open, paid int64) {
	q := db.Model(&Order{})
	if user != 0 {
		q = q.Where("user = ?", user)
	}
	q.Where("status = ?", "open").Count(&open)
	q.Where("status = ?", "paid").Count(&paid) // want "gorm adds the condition from p.go:12 to the shared query"
	return open, paid
}

func BadLoop(db *gorm.DB, states []string) map[string]int64 {
	totals := make(map[string]int64)
	q := db.Model(&Order{})
	for _, state := range states {
		var n int64
		q.Where("status = ?", state).Count(&n) // want "gorm adds the condition to the shared query in each run of the loop"
		totals[state] = n
	}
	return totals
}

func Good(db *gorm.DB, user int, states []string) (open, paid, all int64, orders []Order) {
	db.Where("status = ?", "open").Count(&open)
	db.Where("status = ?", "paid").Count(&paid)

	q := db.Model(&Order{}).Session(&gorm.Session{})
	q.Where("status = ?", "open").Count(&open)
	q.Where("status = ?", "paid").Count(&paid)

	page := db.Model(&Order{})
	page.Where("user = ?", user).Count(&all)
	page.Where("user = ?", user).Limit(10).Find(&orders)

	var search Order
	mine := db.Model(&Order{})
	mine.Where("user = ?", search.User).Count(&all)
	mine.Where("user = ?", search.User).Limit(10).Find(&orders)

	list := db.Model(&Order{})
	list.Where("user = ?", user)
	list.Where("status = ?", "open").Find(&orders)

	for _, state := range states {
		each := db.Model(&Order{})
		each.Where("status = ?", state).Count(&all)
	}
	return
}

func GoodPages(db *gorm.DB) {
	q := db.Model(&Order{}).Limit(100)
	last := 0
	for {
		var orders []Order
		q.Where("id > ?", last).Find(&orders)
		if len(orders) == 0 {
			return
		}
		last = orders[len(orders)-1].ID
	}
}

func GoodChoice(db *gorm.DB, open bool) (n int64) {
	q := db.Model(&Order{})
	if open {
		q.Where("status = ?", "open").Count(&n)
	} else {
		q.Where("status = ?", "paid").Count(&n)
	}
	return n
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleKeptCondition: true}}), "p")
}
