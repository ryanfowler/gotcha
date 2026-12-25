package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestIgnoredRequest checks the data that a handler stores although it possibly could not read the request.
func TestIgnoredRequest(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/labstack/echo/v4/echo.go": `package echo

type Context interface {
	Bind(v any) error
	JSON(code int, v any) error
}
`,
		"gorm.io/gorm/gorm.go": `package gorm

type DB struct{ Error error }

func (db *DB) Where(query any, args ...any) *DB  { return db }
func (db *DB) First(dest any, conds ...any) *DB  { return db }
func (db *DB) Create(value any) *DB              { return db }
func (db *DB) Save(value any) *DB                { return db }
func (db *DB) Updates(values any) *DB            { return db }
func (db *DB) Update(column string, v any) *DB   { return db }
`,
		"p/p.go": `package p

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

var (
	db   *gorm.DB
	conn *sql.DB
)

type User struct {
	ID       int
	Name     string
	Password string
}

type Hooked struct{ Name string }

func (h *Hooked) BeforeCreate(tx *gorm.DB) error { return nil }

func HashPassword(text string) (string, error) { return text, nil }

func (u User) Validate() error {
	if u.Name == "" {
		return errors.New("no name")
	}
	return nil
}

func Create(w http.ResponseWriter, r *http.Request) {
	var user User
	json.NewDecoder(r.Body).Decode(&user) // want "the handler ignores the error of Decode, so for a request that it cannot read it stores empty fields at p.go:42"
	user.Password, _ = HashPassword(user.Password)
	db.Create(&user)
	json.NewEncoder(w).Encode(user)
}

func Bind(c echo.Context) error {
	user := new(User)
	c.Bind(user) // want "the handler ignores the error of Bind"
	db.Save(user)
	return c.JSON(200, user)
}

func Copy(c echo.Context) error {
	var input struct{ Name string }
	_ = c.Bind(&input) // want "the handler ignores the error of Bind"
	user := User{Name: input.Name}
	return db.Create(&user).Error
}

func Insert(w http.ResponseWriter, r *http.Request) {
	var user User
	json.NewDecoder(r.Body).Decode(&user) // want "the handler ignores the error of Decode"
	conn.Exec("INSERT INTO users (name) VALUES ($1)", user.Name)
}

func Change(w http.ResponseWriter, r *http.Request) {
	var user User
	json.NewDecoder(r.Body).Decode(&user) // want "the handler ignores the error of Decode"
	conn.Exec("UPDATE users SET name = $1 WHERE id = $2", user.Name, r.PathValue("id"))
}

func Column(c echo.Context) error {
	user := User{}
	c.Bind(&user) // want "the handler ignores the error of Bind"
	return db.Where("id = ?", 1).Update("name", user.Name).Error
}

func GoodError(c echo.Context) error {
	var user User
	if err := c.Bind(&user); err != nil {
		return err
	}
	return db.Create(&user).Error
}

func GoodField(c echo.Context) error {
	var user User
	c.Bind(&user)
	if user.Name == "" {
		return errors.New("no name")
	}
	return db.Create(&user).Error
}

func GoodValidate(c echo.Context) error {
	var user User
	c.Bind(&user)
	if err := user.Validate(); err != nil {
		return err
	}
	return db.Create(&user).Error
}

func GoodRow(c echo.Context) error {
	var user User
	db.First(&user, 1)
	c.Bind(&user)
	return db.Save(&user).Error
}

func GoodDefault(c echo.Context) error {
	user := User{Name: "new"}
	c.Bind(&user)
	return db.Create(&user).Error
}

func GoodUpdates(c echo.Context) error {
	var user User
	c.Bind(&user)
	return db.Where("id = ?", 1).Updates(&user).Error
}

func GoodID(w http.ResponseWriter, r *http.Request) {
	var user User
	json.NewDecoder(r.Body).Decode(&user)
	conn.Exec("UPDATE users SET active = false WHERE id = $1", user.ID)
	conn.Exec("DELETE FROM users WHERE id = $1", user.ID)
}

func Joined(c echo.Context) error {
	var user User
	c.Bind(&user) // want "the handler ignores the error of Bind"
	user.Name = user.Name + "!"
	return db.Create(&user).Error
}

func GoodTrim(c echo.Context) error {
	var user User
	c.Bind(&user)
	if len(strings.TrimSpace(user.Name)) == 0 {
		return errors.New("no name")
	}
	return db.Create(&user).Error
}

func GoodCopy(c echo.Context) error {
	var input struct{ Name string }
	c.Bind(&input)
	user := User{Name: input.Name}
	if err := user.Validate(); err != nil {
		return err
	}
	return db.Create(&user).Error
}

func GoodFlag(c echo.Context) error {
	var user struct {
		Name     string
		Accepted bool
	}
	c.Bind(&user)
	if !user.Accepted {
		return errors.New("not accepted")
	}
	return db.Create(&user).Error
}

func GoodStruct(c echo.Context) error {
	var user User
	c.Bind(&user)
	if user == (User{}) {
		return errors.New("empty")
	}
	return db.Create(&user).Error
}

func GoodWhere(w http.ResponseWriter, r *http.Request) {
	var user User
	json.NewDecoder(r.Body).Decode(&user)
	conn.Exec("UPDATE users SET active = false WHERE name = $1 AND id = $2", user.Name, user.ID)
	conn.Exec("UPDATE users SET name = COALESCE(NULLIF($1, ''), name) WHERE id = $2", user.Name, user.ID)
}

func GoodHook(c echo.Context) error {
	var user Hooked
	c.Bind(&user)
	return db.Create(&user).Error
}

func GoodFound(c echo.Context) error {
	var user, owner User
	c.Bind(&user)
	if err := db.Where("id = ?", user.ID).First(&owner).Error; err != nil {
		return err
	}
	return db.Create(&user).Error
}

func BadNotFound(c echo.Context) error {
	var user, same User
	c.Bind(&user) // want "the handler ignores the error of Bind, so for a request"
	if err := db.Where("name = ?", user.Name).First(&same).Error; err != nil {
		return db.Create(&user).Error
	}
	return errors.New("the name exists")
}

func GoodRead(c echo.Context) error {
	var user User
	c.Bind(&user)
	db.First(&user, user.ID)
	return c.JSON(200, user)
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleIgnoredRequest: true}}), "p")
}
