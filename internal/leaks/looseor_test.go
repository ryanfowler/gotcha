package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestLooseOr checks the alternatives in queries of gorm that have a different condition.
func TestLooseOr(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"gorm.io/gorm/gorm.go": `package gorm

type DB struct{ Error error }

type Session struct{ NewDB bool }

func (db *DB) Model(value any) *DB              { return db }
func (db *DB) Where(query any, args ...any) *DB { return db }
func (db *DB) Or(query any, args ...any) *DB    { return db }
func (db *DB) Order(value any) *DB              { return db }
func (db *DB) Session(config *Session) *DB      { return db }
func (db *DB) Find(dest any, conds ...any) *DB  { return db }
`,
		"p/p.go": `package p

import "gorm.io/gorm"

type User struct{ ID int }

func Bad(db *gorm.DB, owner int, text string) (users []User) {
	db.Where("owner = ?", owner).Where("name LIKE ?", text).Or("mail LIKE ?", text).Or("phone LIKE ?", text).Find(&users) // want "the condition at p.go:8 does not limit this alternative"
	db.Where("name ilike ?", text).Or("mail ilike ?", text).Where("owner = ?", owner).Find(&users) // want "the condition at p.go:9 does not limit this alternative"
	db.Where("owner = ?", owner).Where("state = ?", 1).Or("state = ?", 2).Find(&users) // want "the condition at p.go:10 does not limit this alternative"
	return users
}

func BadLater(db *gorm.DB, owner int, text string) (users []User) {
	q := db.Model(&User{})
	if text != "" {
		q = q.Where("name LIKE ?", text).Or("mail LIKE ?", text) // want "the condition at p.go:20 does not limit this alternative"
	}
	if owner != 0 {
		q = q.Where("owner = ?", owner)
	}
	q.Order("id").Find(&users)
	return users
}

func BadLoop(db *gorm.DB, owner int, words []string) (users []User) {
	q := db.Where("owner = ?", owner)
	for i, word := range words {
		if i == 0 {
			q = q.Where("name LIKE ?", word)
		} else {
			q = q.Or("name LIKE ?", word) // want "the condition at p.go:27 does not limit this alternative"
		}
	}
	q.Find(&users)
	return users
}

func GoodGroup(db *gorm.DB, owner int, words []string) (users []User) {
	group := db.Model(&User{})
	for i, word := range words {
		if i == 0 {
			group = group.Where("name LIKE ?", word)
		} else {
			group = group.Or("name LIKE ?", word)
		}
	}
	db.Where("owner = ?", owner).Where(group).Find(&users)
	return users
}

func Good(db *gorm.DB, owner int, text string) (users []User) {
	db.Where("name LIKE ?", text).Or("mail LIKE ?", text).Order("id").Find(&users)
	db.Where("owner = ?", owner).Where("name LIKE ? OR mail LIKE ?", text, text).Find(&users)
	db.Where("owner = ?", owner).Where(db.Where("name LIKE ?", text).Or("mail LIKE ?", text)).Find(&users)
	db.Where("owner = ? AND name LIKE ?", owner, text).Or("owner = ? AND mail LIKE ?", owner, text).Find(&users)
	db.Where("owner = ?", owner).Or("public = ?", true).Find(&users)
	db.Where("1 = 1").Where("name LIKE ?", text).Or("mail LIKE ?", text).Find(&users)
	db.Where("name LIKE ?", text).Or("mail LIKE ?", text).Where("true").Find(&users)
	db.Where("name LIKE ?", text).Or("mail LIKE ?", text).Session(&gorm.Session{NewDB: true}).Where("owner = ?", owner).Find(&users)
	db.Where("owner = ?", owner).Where("active = ?", true).Or("admin = ?", true).Find(&users)
	return users
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleLooseOr: true}}), "p")
}
