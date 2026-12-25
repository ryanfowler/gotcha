package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestIgnoredZeroField(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"gorm.io/gorm/gorm.go": `package gorm

type DB struct{ Error error }

func (db *DB) Model(value any) *DB                    { return db }
func (db *DB) Select(query any, args ...any) *DB      { return db }
func (db *DB) Where(query any, args ...any) *DB       { return db }
func (db *DB) Not(query any, args ...any) *DB         { return db }
func (db *DB) Attrs(attrs ...any) *DB                 { return db }
func (db *DB) First(dest any, conds ...any) *DB       { return db }
func (db *DB) Find(dest any, conds ...any) *DB        { return db }
func (db *DB) Create(value any) *DB                   { return db }
func (db *DB) Save(value any) *DB                     { return db }
func (db *DB) Updates(values any) *DB                 { return db }
func (db *DB) Update(column string, value any) *DB    { return db }
`,
		"gorm.io/gorm/clause/clause.go": `package clause

type Eq struct {
	Column any
	Value  any
}

func (eq Eq) Build(builder any) {}
`,
		"p/p.go": `package p

import (
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type Status int

const (
	Pending Status = iota
	Done
)

type Base struct{ Deleted bool }

type hiddenBase struct{ Archived bool }

type User struct {
	Base
	hiddenBase
	ID     int
	Name   string
	Active bool
	Admin  *bool
	Status Status
	Note   string ` + "`gorm:\"-\"`" + `
	dirty  bool
}

func Bad(db *gorm.DB, user *User, id int) {
	db.Model(user).Updates(User{Active: false})                      // want "the field Active has the value false, and gorm ignores a zero value in a struct, so the update does not change it"
	db.Model(user).Where("id = ?", id).Updates(&User{Name: ""})      // want "the field Name has the value \"\""
	db.Model(user).Updates(User{Name: "a", Admin: nil})              // want "the field Admin has the value nil"
	var users []User
	db.Where(&User{ID: id, Status: Pending}).Find(&users)            // want "the field Status has the value 0, and gorm ignores a zero value in a struct, so the condition does not limit the result"
	db.Not(User{Active: false}).Find(&users)                         // want "the field Active has the value false"
	db.First(user, User{Base: Base{Deleted: false}, ID: id})         // want "the field Deleted has the value false"
	db.First(user, User{hiddenBase: hiddenBase{Archived: false}, ID: id}) // want "the field Archived has the value false"
	change := User{ID: id}
	change.Active = false
	db.Updates(&change) // want "the field Active has the value false"
	changed := db.Model(user).Updates(&User{Active: false}).Error // want "the field Active has the value false"
	_ = changed
}

func Good(db *gorm.DB, user *User, id int, active bool, input User) {
	no := false
	var users []User
	db.Model(user).Select("Active").Updates(User{Active: false})
	db.Model(user).Select("*").Where("id = ?", id).Updates(User{Active: false})
	db.Model(user).Update("active", false)
	db.Model(user).Updates(map[string]any{"active": false})
	db.Model(user).Updates(User{Active: active, Name: "a"})
	db.Model(user).Updates(User{Admin: &no, Note: ""})
	db.Model(user).Updates(User{Name: "a", dirty: false})
	db.Where(&User{Active: false}, "active").Find(&users)
	db.Where("active = ?", false).Find(&users)
	db.Where(User{Name: "a"}).Attrs(User{Active: false}).First(user)
	db.Create(&User{Active: false})
	db.Save(&User{Active: false})

	// The caller cannot change this field.
	input.Active = false
	db.Model(user).Updates(input)
	loaded := &User{}
	db.First(loaded, id)
	loaded.Name = ""
	db.Updates(loaded)

	other := User{Active: false}
	if active {
		other.Active = true
	}
	db.Updates(&other)

	db.Where(clause.Eq{Column: "deleted_at", Value: nil}).Find(&users)
	withActive(db).Updates(User{Active: false})

	var a, b User
	a = b
	b = a
	db.Updates(&a)


	loaded = &User{}
	db.First(loaded, id)
	loaded.Active = false
	func() { db.Updates(loaded) }()

	names := db.Select("name")
	if active {
		names = db.Select("active")
	}
	names.Updates(User{Active: false})
}

func withActive(db *gorm.DB) *gorm.DB { return db.Select("active") }
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleZeroField: true}})
	analyzertest.Run(t, dir, a, "p")
}
