package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestPasswordInReply(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"gorm.io/gorm/gorm.go": `package gorm

type DB struct{ Error error }

func (db *DB) First(dest any, conds ...any) *DB        { return db }
func (db *DB) Find(dest any, conds ...any) *DB         { return db }
func (db *DB) Create(value any) *DB                    { return db }
func (db *DB) Select(query any, args ...any) *DB       { return db }
func (db *DB) Where(query any, args ...any) *DB        { return db }
`,
		"github.com/gin-gonic/gin/gin.go": `package gin

type H map[string]any
type Context struct{}

func (c *Context) JSON(code int, obj any)  {}
func (c *Context) Param(key string) string { return "" }
`,
		"github.com/jmoiron/sqlx/sqlx.go": `package sqlx

type DB struct{}

func (db *DB) Get(dest any, query string, args ...any) error { return nil }
`,
		"p/p.go": `package p

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"os"

	"github.com/gin-gonic/gin"
	"github.com/jmoiron/sqlx"
	"gorm.io/gorm"
)

type User struct {
	ID       int
	Name     string
	Password string ` + "`json:\"password\"`" + `
}

func Bad(c *gin.Context, db *gorm.DB) {
	var user User
	if db.First(&user, c.Param("id")).Error != nil {
		return
	}
	c.JSON(200, user) // want "the reply contains the field Password"
}

func BadPointer(c *gin.Context, db *gorm.DB) {
	user := &User{}
	db.Where("id = ?", 1).First(user)
	c.JSON(200, gin.H{"user": user}) // want "the reply contains the field Password"
}

func BadList(c *gin.Context, db *gorm.DB) {
	var users []User
	db.Find(&users)
	c.JSON(200, gin.H{"n": len(users), "users": users}) // want "the reply contains the field Password"
}

type reply struct {
	OK   bool
	Data any
}

func BadStruct(c *gin.Context, db *gorm.DB) {
	var user User
	db.First(&user)
	c.JSON(200, reply{OK: true, Data: user}) // want "the reply contains the field Password"
}

func BadScan(w http.ResponseWriter, db *sql.DB) {
	var user User
	db.QueryRow("SELECT id, password FROM users").Scan(&user.ID, &user.Password)
	json.NewEncoder(w).Encode(user) // want "the reply contains the field Password"
}

func BadQuery(w http.ResponseWriter, db *sqlx.DB) {
	var user User
	db.Get(&user, "SELECT * FROM users LIMIT 1")
	json.NewEncoder(w).Encode(&user) // want "the reply contains the field Password"
}

func (u *User) Check(password string) bool { return u.Password == password }

func BadMethod(c *gin.Context, db *gorm.DB) {
	var user User
	db.First(&user)
	if !user.Check("a") {
		return
	}
	c.JSON(200, user) // want "the reply contains the field Password"
}

func (u *User) Clean() { u.Password = "" }

func clean(users []User) {
	for i := range users {
		users[i].Clean()
	}
}

func GoodMethod(c *gin.Context, db *gorm.DB) {
	var user User
	db.First(&user)
	user.Clean()
	c.JSON(200, user)
}

func GoodListFunc(c *gin.Context, db *gorm.DB) {
	var users []User
	db.Find(&users)
	clean(users)
	c.JSON(200, users)
}

func GoodList(c *gin.Context, db *gorm.DB) {
	var users []User
	db.Find(&users)
	for i := range users {
		users[i].Password = ""
	}
	c.JSON(200, users)
}

func GoodClear(c *gin.Context, db *gorm.DB) {
	var user User
	db.First(&user)
	user.Password = ""
	c.JSON(200, user)
}

func GoodSelect(c *gin.Context, db *gorm.DB) {
	var user User
	db.Select("id", "name").First(&user)
	c.JSON(200, user)
}

func GoodQuery(w http.ResponseWriter, db *sqlx.DB) {
	var user User
	db.Get(&user, "SELECT id, name FROM users LIMIT 1")
	json.NewEncoder(w).Encode(user)
}

func GoodScan(w http.ResponseWriter, db *sql.DB) {
	var user User
	db.QueryRow("SELECT id, name FROM users").Scan(&user.ID, &user.Name)
	json.NewEncoder(w).Encode(user)
}

func GoodFile(db *gorm.DB) {
	var user User
	db.First(&user)
	json.NewEncoder(os.Stdout).Encode(user)
}

func GoodField(c *gin.Context, db *gorm.DB) {
	var user User
	db.First(&user)
	c.JSON(200, gin.H{"name": user.Name})
}

func GoodOrder(c *gin.Context, db *gorm.DB) {
	var user User
	if c.Param("id") == "" {
		c.JSON(200, user)
		return
	}
	db.First(&user)
}

type Admin struct {
	Name     string
	Password string ` + "`json:\"-\"`" + `
}

func GoodTag(c *gin.Context, db *gorm.DB) {
	var admin Admin
	db.First(&admin)
	c.JSON(200, admin)
}

type hiddenWrapper struct {
	OK   bool  ` + "`json:\"ok\"`" + `
	User *User ` + "`json:\"-\"`" + `
	user *User
}

func GoodHiddenWrapper(c *gin.Context, db *gorm.DB) {
	var user User
	db.First(&user, c.Param("id"))
	c.JSON(200, hiddenWrapper{OK: true, User: &user, user: &user})
}

type customWrapper struct {
	OK   bool
	User *User
}

func (w customWrapper) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]bool{"ok": w.OK})
}

func GoodCustomWrapper(c *gin.Context, db *gorm.DB) {
	var user User
	db.First(&user, c.Param("id"))
	c.JSON(200, customWrapper{OK: true, User: &user})
}

type Member struct{ Password string }

func (m Member) MarshalJSON() ([]byte, error) { return []byte("{}"), nil }

func GoodMarshal(c *gin.Context, db *gorm.DB) {
	var member Member
	db.First(&member)
	c.JSON(200, member)
}

func GoodReplace(c *gin.Context, db *gorm.DB) {
	var user User
	db.First(&user)
	user = User{ID: user.ID, Name: user.Name}
	c.JSON(200, user)
}

func GoodReplaceElement(c *gin.Context, db *gorm.DB) {
	var users []User
	db.Find(&users)
	for i, user := range users {
		users[i] = User{ID: user.ID}
	}
	c.JSON(200, users)
}

func hide(user *User) { *user = User{ID: user.ID} }

func GoodReplaceByPointer(c *gin.Context, db *gorm.DB) {
	var user User
	db.First(&user)
	hide(&user)
	c.JSON(200, user)
}

func empty(s *string)          { *s = "" }
func (u *User) CleanByField() { empty(&u.Password) }

func GoodFieldPointer(c *gin.Context, db *gorm.DB) {
	var user User
	db.First(&user)
	user.CleanByField()
	c.JSON(200, user)
}

func cleanAny(v any) {
	if user, ok := v.(*User); ok {
		user.Password = ""
	}
}

func GoodAny(c *gin.Context, db *gorm.DB) {
	var user User
	db.First(&user)
	cleanAny(&user)
	c.JSON(200, user)
}

func GoodColumns(w http.ResponseWriter, db *sqlx.DB) {
	var user User
	db.Get(&user, "SELECT id, passport_no, (SELECT COUNT(*) FROM posts) FROM users LIMIT 1")
	json.NewEncoder(w).Encode(user)
}

type Customer struct {
	Password string ` + "`gorm:\"column:password;-:all\"`" + `
}

func GoodGormTag(c *gin.Context, db *gorm.DB) {
	var customer Customer
	db.First(&customer)
	c.JSON(200, customer)
}

type Teacher struct {
	Password string ` + "`gorm:\"-:migration\"`" + `
}

func BadGormTag(c *gin.Context, db *gorm.DB) {
	var teacher Teacher
	db.First(&teacher)
	c.JSON(200, teacher) // want "the reply contains the field Password"
}

type ProxyUser struct {
	Password         string
	Upload, Download int64
}

func GoodProxy(c *gin.Context, db *gorm.DB) {
	var user ProxyUser
	db.First(&user)
	c.JSON(200, user)
}

type MailServer struct{ Password string }

func GoodType(c *gin.Context, db *gorm.DB) {
	var server MailServer
	db.First(&server)
	c.JSON(200, server)
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RulePasswordInReply: true}}), "p")
}
