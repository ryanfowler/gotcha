package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestCountAfterOffset(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"gorm.io/gorm/gorm.go": `package gorm

type DB struct{ Error error }

type Session struct{ NewDB bool }

func (db *DB) Model(value any) *DB                 { return db }
func (db *DB) Where(query any, args ...any) *DB    { return db }
func (db *DB) Raw(sql string, args ...any) *DB     { return db }
func (db *DB) Group(name string) *DB               { return db }
func (db *DB) Order(value any) *DB                 { return db }
func (db *DB) Offset(offset int) *DB               { return db }
func (db *DB) Limit(limit int) *DB                 { return db }
func (db *DB) Find(dest any, conds ...any) *DB     { return db }
func (db *DB) Count(count *int64) *DB              { return db }
func (db *DB) Session(config *Session) *DB         { return db }
`,
		"github.com/jinzhu/gorm/gorm.go": `package gorm

type DB struct{ Error error }

func (db *DB) Model(value any) *DB               { return db }
func (db *DB) Offset(offset any) *DB             { return db }
func (db *DB) Find(dest any, conds ...any) *DB   { return db }
func (db *DB) Count(count any) *DB               { return db }
`,
		"p/p.go": `package p

import (
	old "github.com/jinzhu/gorm"
	"gorm.io/gorm"
)

type User struct{ ID int }

func Bad(db *gorm.DB, offset int, name string) (users []User, first, second, total int64, err error) {
	db.Limit(10).Offset(offset).Find(&users).Count(&first) // want "the count keeps the offset from p.go:11"

	q := db.Model(&User{})
	if name != "" {
		q = q.Where("name = ?", name)
	}
	if err := q.Order("id").Offset(offset).Limit(10).Find(&users).Error; err != nil {
		return nil, 0, 0, 0, err
	}
	err = q.Count(&second).Error // want "the count keeps the offset from p.go:17"

	page := db.Model(&User{})
	if offset > 0 {
		page = page.Offset(offset)
	}
	page.Find(&users)
	page.Count(&total) // want "the count keeps the offset from p.go:24"
	return users, first, second, total, err
}

func BadOld(db *old.DB, offset int) (users []User, total int64) {
	db.Offset(offset).Find(&users).Count(&total) // want "the count keeps the offset from p.go:32"
	return users, total
}

func Good(db *gorm.DB, offset int) (users []User, total int64) {
	q := db.Model(&User{}).Where("a = 1")
	q.Count(&total)
	q.Offset(offset).Find(&users)

	db.Offset(offset).Find(&users)
	db.Model(&User{}).Count(&total)

	db.Offset(offset).Find(&users).Offset(-1).Count(&total)
	db.Offset(0).Limit(10).Find(&users).Count(&total)

	shared := db.Model(&User{}).Session(&gorm.Session{})
	shared.Offset(offset).Find(&users)
	shared.Count(&total)

	reset := db.Model(&User{})
	reset.Offset(offset).Find(&users)
	reset.Offset(-1).Limit(-1)
	reset.Count(&total)

	either := db.Model(&User{})
	if offset > 0 {
		either.Offset(offset).Find(&users)
	} else {
		either.Count(&total)
	}

	if offset > 0 {
		either.Offset(offset).Find(&users)
	}
	if offset == 0 {
		either.Count(&total)
	}
	db.Offset(offset).Session(&gorm.Session{NewDB: true}).Model(&User{}).Count(&total)

	for i := range 2 {
		if i == 0 {
			either.Count(&total)
		} else {
			either.Offset(offset).Find(&users)
		}
	}
	for range 3 {
		each := db.Model(&User{})
		each.Count(&total)
		each.Offset(offset).Find(&users)
	}
	return users, total
}

func GoodGroup(db *gorm.DB, offset int) (users []User, total int64) {
	db.Model(&User{}).Group("name").Offset(offset).Find(&users).Count(&total)
	return users, total
}

func GoodUnread(db *gorm.DB, offset int) (users []User, total int64) {
	db.Model(&User{}).Offset(offset).Find(&users).Count(&total)
	db.Model(&User{}).Count(&total) // replaces the wrong total

	var unread int64
	db.Model(&User{}).Offset(offset).Find(&users).Count(&unread)
	return users, total
}

func GoodOldUnread(db *old.DB, offset int) (users []User, total int64) {
	db.Model(&User{}).Offset(offset).Find(&users).Count(&total)
	db.Model(&User{}).Count(&total)
	return users, total
}

func GoodReplaced(db *gorm.DB, offset int) (users []User, total int64) {
	db.Model(&User{}).Offset(offset).Find(&users).Count(&total)
	total = 0
	return users, total
}

func GoodClosure(db *gorm.DB, offset int) (users []User) {
	q := db.Model(&User{})
	run := func() (total int64) {
		q.Offset(-1).Limit(-1)
		q.Count(&total)
		return total
	}
	q.Offset(offset).Find(&users)
	run()
	return users
}

func GoodChoice(db *gorm.DB, offset int) (users []User, total int64) {
	q := db.Model(&User{})
	if offset > 0 {
		q = q.Offset(offset)
	}
	q.Find(&users)
	if offset == 0 {
		q.Count(&total)
	}
	return users, total
}

func GoodRaw(db *gorm.DB, offset int) (users []User, total int64) {
	q := db.Model(&User{})
	q.Raw("SELECT 1").Offset(offset).Find(&users)
	q.Count(&total)
	return users, total
}

func BadChoice(db *gorm.DB, offset int, paged bool) (users []User, total int64, err error) {
	q := db.Model(&User{})
	if paged {
		q = q.Offset(offset)
	}
	if err := q.Find(&users).Error; err != nil {
		return nil, 0, err
	}
	err = q.Count(&total).Error // want "the count keeps the offset"
	return users, total, err
}

func BadReadBetween(db *gorm.DB, offset int) (users []User, first, total int64) {
	db.Model(&User{}).Offset(offset).Find(&users).Count(&total) // want "the count keeps the offset"
	first = total
	db.Model(&User{}).Count(&total)
	return users, first, total
}

func BadShown(db *gorm.DB, offset int, show func(*int64)) (users []User) {
	var total int64
	show(&total)
	db.Model(&User{}).Offset(offset).Find(&users).Count(&total) // want "the count keeps the offset"
	return users
}

func GoodOld(db *old.DB, offset int) (users []User, total int64) {
	q := db.Model(&User{}) // each method of version 1 gives a copy
	q.Offset(offset).Find(&users)
	q.Count(&total)
	return users, total
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleCountAfterOffset: true}})
	analyzertest.Run(t, dir, a, "p")
}
