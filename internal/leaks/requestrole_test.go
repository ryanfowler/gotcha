package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestRequestSetsRole(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/gin-gonic/gin/gin.go": `package gin

type Context struct{}

func (c *Context) ShouldBindJSON(obj any) error { return nil }
`,
		"gorm.io/gorm/gorm.go": `package gorm

type DB struct{ Error error }

func (db *DB) Create(value any) *DB { return db }
`,
		"p/p.go": `package p

import (
	"encoding/json"
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type User struct {
	Name     string
	Password string
	Role     string
}

func (u *User) HashPassword() {}
func (u *User) Prepare()      {}

type Hidden struct {
	Name  string
	Admin bool ` + "`json:\"-\"`" + `
}

type Limited struct {
	Name string
	Role string ` + "`binding:\"oneof=buyer seller\"`" + `
}

type Hooked struct {
	Name    string
	IsAdmin bool
}

func (h *Hooked) BeforeCreate(tx *gorm.DB) error { h.IsAdmin = false; return nil }

var db *gorm.DB

func Register(c *gin.Context) {
	var user User
	if c.ShouldBindJSON(&user) != nil {
		return
	}
	user.HashPassword()
	db.Create(&user) // want "the request can set the field Role of the new account"
}

func SignUp(w http.ResponseWriter, r *http.Request) {
	var user User
	json.NewDecoder(r.Body).Decode(&user)
	if user.Role == "" {
		user.Role = "user"
	}
	db.Create(&user) // want "the request can set the field Role of the new account"
}

func RegisterSet(c *gin.Context) {
	var user User
	c.ShouldBindJSON(&user)
	user.Role = "user"
	db.Create(&user)
}

func RegisterExamined(c *gin.Context) {
	var user User
	c.ShouldBindJSON(&user)
	if user.Role == "admin" {
		return
	}
	db.Create(&user)
}

func RegisterPrepared(c *gin.Context) {
	var user User
	c.ShouldBindJSON(&user)
	user.Prepare()
	db.Create(&user)
}

func RegisterHidden(c *gin.Context) {
	var hidden Hidden
	c.ShouldBindJSON(&hidden)
	db.Create(&hidden)
	var limited Limited
	c.ShouldBindJSON(&limited)
	db.Create(&limited)
	var hooked Hooked
	c.ShouldBindJSON(&hooked)
	db.Create(&hooked)
}

type NotSaved struct {
	Name string
	Role string ` + "`gorm:\"->;default:user\"`" + `
}

type NotRead struct {
	Name string
	Role string ` + "`form:\"-\"`" + `
}

func RegisterTags(c *gin.Context) {
	var a NotSaved
	c.ShouldBindJSON(&a)
	db.Create(&a)
	var b NotRead
	c.ShouldBindJSON(&b)
	db.Create(&b)
}

func setDefaults(v any) { v.(*User).Role = "user" }

func RegisterHelper(c *gin.Context) {
	var user User
	c.ShouldBindJSON(&user)
	setDefaults(&user)
	db.Create(&user)
}

func RegisterClosure(c *gin.Context) {
	var user User
	c.ShouldBindJSON(&user)
	reset := func() { user.Role = "user" }
	reset()
	db.Create(&user)
}

// The request replaces the value from before.
func RegisterDefault(c *gin.Context) {
	user := User{Role: "user"}
	c.ShouldBindJSON(&user)
	db.Create(&user) // want "the request can set the field Role of the new account"
}

func RegisterReversed(c *gin.Context) {
	var user User
	c.ShouldBindJSON(&user)
	if "" == user.Role {
		user.Role = "user"
	}
	db.Create(&user) // want "the request can set the field Role of the new account"
}

func RegisterOther(c *gin.Context) {
	var body struct{ Name, Role string }
	c.ShouldBindJSON(&body)
	db.Create(&User{Name: body.Name})
}

// Only an administrator can use these functions.
func CreateUser(c *gin.Context) {
	var user User
	c.ShouldBindJSON(&user)
	db.Create(&user)
}

func RegisterAdmin(c *gin.Context) {
	var user User
	c.ShouldBindJSON(&user)
	db.Create(&user)
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleRequestSetsRole: true}}), "p")
}
