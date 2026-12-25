package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestRequestSetsRole(t *testing.T) {
	t.Parallel()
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

func TestRequestSetsRoleOfOwnAccount(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/gin-gonic/gin/gin.go": `package gin

type Context struct{}

func (c *Context) ShouldBindJSON(obj any) error   { return nil }
func (c *Context) Get(key string) (any, bool)     { return nil, false }
func (c *Context) MustGet(key string) any         { return nil }
func (c *Context) Param(key string) string        { return "" }
func (c *Context) JSON(code int, obj any)         {}
`,
		"gorm.io/gorm/gorm.go": `package gorm

type DB struct{ Error error }

func (db *DB) Model(value any) *DB               { return db }
func (db *DB) Where(query any, args ...any) *DB  { return db }
func (db *DB) Select(query any, args ...any) *DB { return db }
func (db *DB) Omit(columns ...string) *DB        { return db }
func (db *DB) First(dest any, conds ...any) *DB  { return db }
func (db *DB) Save(value any) *DB                { return db }
func (db *DB) Updates(values any) *DB            { return db }
func (db *DB) UpdateColumns(values any) *DB      { return db }
`,
		"p/p.go": `package p

import (
	"encoding/json"
	"log"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type User struct {
	ID       uint
	Name     string
	Password string
	Role     string
}

type Profile struct{ Name, Role string } // the role is a text about the work

type HiddenUser struct {
	Name string
	Role string ` + "`json:\"-\"`" + `
}

type FixedUser struct {
	Name string
	Role string ` + "`gorm:\"<-:create\"`" + `
}

type HookedUser struct{ Name, Role string }

func (u *HookedUser) BeforeUpdate(tx *gorm.DB) error { return nil }

type PlainUser struct{ Name string }

var db *gorm.DB

func clean(m map[string]any)        {}
func isAdministrator(id any) bool   { return false }

func UpdateProfile(c *gin.Context) {
	id, _ := c.Get("user_id")
	var changes map[string]any
	if c.ShouldBindJSON(&changes) != nil {
		return
	}
	if len(changes) == 0 {
		return
	}
	delete(changes, "id")
	changes["updated_at"] = time.Now()
	if _, ok := changes["name"]; ok {
		log.Println("name", changes)
	}
	db.Model(&User{}).Where("id = ?", id).Updates(changes) // want "the request can set the field Role of the account"
}

func UpdateProfileFull(c *gin.Context) {
	var user User
	db.First(&user, c.MustGet("user_id"))
	c.ShouldBindJSON(&user)
	db.Save(&user) // want "the request can set the field Role of the account"
	c.JSON(200, map[string]any{"role": user.Role})
}

func UpdateMe(w http.ResponseWriter, r *http.Request) {
	user := &User{}
	var values User
	json.NewDecoder(r.Body).Decode(&values)
	if err := db.Model(&user).Updates(values).Error; err != nil { // want "the request can set the field Role of the account"
		return
	}
}

func UpdateUser(c *gin.Context) {
	var user User
	db.First(&user, c.MustGet("userID"))
	c.ShouldBindJSON(&user)
	db.Save(&user) // want "the request can set the field Role of the account"
}

func UpdateProfileHandler() func(*gin.Context) {
	return func(c *gin.Context) {
		var changes map[string]any
		c.ShouldBindJSON(&changes)
		var user *User
		db.Model(user).Updates(changes) // want "the request can set the field Role of the account"
	}
}

// A tag for JSON has no effect on a map.
func UpdateProfileMapHidden(c *gin.Context) {
	var changes map[string]any
	c.ShouldBindJSON(&changes)
	db.Model(&HiddenUser{}).Updates(changes) // want "the request can set the field Role of the account"
}

// It is not known who can use this function.
func UpdateUserByID(c *gin.Context) {
	var user User
	db.First(&user, c.Param("id"))
	c.ShouldBindJSON(&user)
	db.Save(&user)
}

func UpdateProfileDeleted(c *gin.Context) {
	var changes map[string]any
	c.ShouldBindJSON(&changes)
	delete(changes, "role")
	db.Model(&User{}).Updates(changes)
}

func UpdateProfileLoop(c *gin.Context) {
	var changes, permitted map[string]any
	c.ShouldBindJSON(&changes)
	for key := range changes {
		if permitted[key] == nil {
			delete(changes, key)
		}
	}
	db.Model(&User{}).Updates(changes)
}

func UpdateProfileCleaned(c *gin.Context) {
	var changes map[string]any
	c.ShouldBindJSON(&changes)
	clean(changes)
	db.Model(&User{}).Updates(changes)
}

func UpdateProfileKept(c *gin.Context) {
	var user User
	db.First(&user)
	role := user.Role
	c.ShouldBindJSON(&user)
	user.Role = role
	db.Save(&user)
}

func UpdateProfileSelected(c *gin.Context) {
	var user User
	c.ShouldBindJSON(&user)
	db.Model(&user).Select("name").Updates(user)
	db.Omit("Rights").Save(&user)
}

func UpdateProfileOfAdministrator(c *gin.Context) {
	if !isAdministrator(c.MustGet("user_id")) {
		return
	}
	var user User
	c.ShouldBindJSON(&user)
	db.Save(&user)
}

func UpdateProfileReadAgain(c *gin.Context) {
	var user User
	c.ShouldBindJSON(&user)
	db.First(&user, 1)
	db.Save(&user)
}

func UpdateProfileOther(c *gin.Context) {
	var profile Profile
	c.ShouldBindJSON(&profile)
	db.Save(&profile)
	var hidden HiddenUser
	c.ShouldBindJSON(&hidden)
	db.Save(&hidden)
	var fixed FixedUser
	c.ShouldBindJSON(&fixed)
	db.Save(&fixed)
	var hooked HookedUser
	c.ShouldBindJSON(&hooked)
	db.Save(&hooked)
	var plain PlainUser
	c.ShouldBindJSON(&plain)
	db.Save(&plain)
}

// gorm does not call the hook for UpdateColumns.
func UpdateProfileColumns(c *gin.Context) {
	var user HookedUser
	c.ShouldBindJSON(&user)
	db.Model(&user).UpdateColumns(user) // want "the request can set the field Role of the account"
}

func UpdateMember(c *gin.Context) {
	var user User
	c.ShouldBindJSON(&user)
	db.Save(&user)
}

type Endless *Endless

func UpdateProfileStrange(c *gin.Context) {
	var changes map[string]any
	c.ShouldBindJSON(&changes)
	var endless Endless
	db.Model(endless).Updates(changes)
	db.Updates(changes)
	model, update := db.Model, db.Updates
	model(&User{}).Updates(changes)
	update(changes)
	(*gorm.DB).Save(db, &changes)
	defer db.Save(&changes)
	go db.Updates(changes)
}

func UpdateProfileFields(c *gin.Context) {
	var body struct{ Name string }
	c.ShouldBindJSON(&body)
	db.Model(&User{}).Updates(body)
	db.Model(&User{}).Updates(User{Name: body.Name})
}

func currentUser(c *gin.Context) User { return User{} }

func UpdateProfileAssertedCheck(c *gin.Context) {
	if c.MustGet("user").(User).Role != "x" {
		return
	}
	var user User
	c.ShouldBindJSON(&user)
	db.Save(&user)
}

func UpdateProfileReturnedCheck(c *gin.Context) {
	if currentUser(c).Role != "x" {
		return
	}
	var user User
	c.ShouldBindJSON(&user)
	db.Save(&user)
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleRequestSetsRole: true}}), "p")
}
