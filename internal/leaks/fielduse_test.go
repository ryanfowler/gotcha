package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestFunctionsThatExamineSomeFields(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleRequestInSQL, map[string]string{
		"example.com/input/input.go": `package input

import (
	"errors"
	"reflect"
	"strings"
)

var (
	errBad = errors.New("bad input")
	Last   *Input
)

type Name string

func (n Name) Validate() error {
	if n != "id" && n != "name" {
		return errBad
	}
	return nil
}

type Page struct{ Order string }

func (p *Page) Validate() error {
	if p.Order != "asc" && p.Order != "desc" {
		return errBad
	}
	return nil
}

type Input struct {
	Name   Name
	Kind   string
	Column string
	Page
	Next *Input
}

func (i *Input) CheckKind() error {
	if i == nil || i.Kind == "" || len(i.Kind) > 10 {
		return errBad
	}
	return nil
}

func (i Input) CheckValue() error {
	if i.Kind != "a" {
		return errBad
	}
	return nil
}

func (i *Input) CheckDeep() error { return i.check() }

func (i *Input) check() error {
	copied := *i
	if copied.Column != "id" {
		return errBad
	}
	return nil
}

func (i *Input) CheckName() error { return i.Name.Validate() }

func (i *Input) CheckPage() error { return i.Page.Validate() }

func (i *Input) CheckAll() error {
	fields := reflect.ValueOf(i).Elem()
	for n := range fields.NumField() {
		if strings.Contains(fields.Field(n).String(), "'") {
			return errBad
		}
	}
	return nil
}

func (i *Input) CheckStored() error {
	Last = i
	return checkLast()
}

func checkLast() error {
	if Last.Column != "id" {
		return errBad
	}
	return nil
}

func (i *Input) Clean() error {
	i.Column = "id"
	return nil
}

func CleanSecond(a, b *Input) {
	if a.Kind != "" {
		b.Column = "id"
	}
}

func (i *Input) SetKind() error {
	i.Kind = "a"
	return nil
}

func (i *Input) CheckAllNext() error {
	if i == nil || i.Kind == "" {
		return nil
	}
	return i.Next.CheckAllNext()
}
`,
		"p/p.go": `package p

import (
	"database/sql"
	"encoding/json"
	"net/http"

	"example.com/input"
)

type validator interface{ Struct(v any) error }

type checker interface{ Check(i *input.Input) error }

func read(r *http.Request) *input.Input {
	i := new(input.Input)
	json.NewDecoder(r.Body).Decode(i)
	return i
}

func OtherField(db *sql.DB, r *http.Request) {
	i := read(r)
	if i.CheckKind() != nil || i.CheckValue() != nil || i.CheckName() != nil || i.CheckPage() != nil || i.SetKind() != nil || checkKind(i) != nil {
		return
	}
	db.Query("SELECT id FROM users ORDER BY " + i.Column) // want "a client can change"
}

func checkKind(i *input.Input) error { return i.CheckKind() }

func OtherFieldOfList(db *sql.DB, r *http.Request) {
	i := read(r)
	if i.CheckAllNext() != nil {
		return
	}
	db.Query("SELECT id FROM users ORDER BY " + i.Column) // want "a client can change"
}

func SameField(db *sql.DB, r *http.Request) {
	i := read(r)
	if i.CheckValue() != nil {
		return
	}
	db.Query("SELECT id FROM users ORDER BY " + i.Kind)
}

func Deep(db *sql.DB, r *http.Request) {
	i := read(r)
	if i.CheckDeep() != nil {
		return
	}
	db.Query("SELECT id FROM users ORDER BY " + i.Column)
}

func FieldWithMethod(db *sql.DB, r *http.Request) {
	i := read(r)
	if i.CheckName() != nil {
		return
	}
	db.Query("SELECT id FROM users ORDER BY " + string(i.Name))
}

func Embedded(db *sql.DB, r *http.Request) {
	i := read(r)
	if i.CheckPage() != nil {
		return
	}
	db.Query("SELECT id FROM users ORDER BY id " + i.Order)
}

func Promoted(db *sql.DB, r *http.Request) {
	i := read(r)
	if i.Validate() != nil {
		return
	}
	db.Query("SELECT id FROM users ORDER BY id " + i.Order)
}

func Reflection(db *sql.DB, r *http.Request) {
	i := read(r)
	if i.CheckAll() != nil {
		return
	}
	db.Query("SELECT id FROM users ORDER BY " + i.Column)
}

func Stored(db *sql.DB, r *http.Request) {
	i := read(r)
	if i.CheckStored() != nil {
		return
	}
	db.Query("SELECT id FROM users ORDER BY " + i.Column)
}

func Interfaces(db *sql.DB, r *http.Request, v validator, c checker) {
	i := read(r)
	if v.Struct(i) != nil {
		return
	}
	db.Query("SELECT id FROM users ORDER BY " + i.Column)
	other := read(r)
	if c.Check(other) != nil {
		return
	}
	db.Query("SELECT id FROM users ORDER BY " + other.Column)
}

func Cleaned(db *sql.DB, r *http.Request) {
	i := new(input.Input)
	json.NewDecoder(r.Body).Decode(i)
	i.Clean()
	db.Query("SELECT id FROM users ORDER BY " + i.Column)
}

func CleanedSecond(db *sql.DB, r *http.Request) {
	i := new(input.Input)
	json.NewDecoder(r.Body).Decode(i)
	input.CleanSecond(i, i)
	db.Query("SELECT id FROM users ORDER BY " + i.Column)
}

func cleanSecond(old, new *string) {
	if *old != "" {
		*new = "id"
	}
}

func CleanedSecondText(db *sql.DB, r *http.Request) {
	column := r.FormValue("column")
	cleanSecond(&column, &column)
	db.Query("SELECT id FROM users ORDER BY " + column)
}
`,
	}, "p")
}
