package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestEmptyCode checks the codes that give access to an account, but that can be empty.
func TestEmptyCode(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/gin-gonic/gin/gin.go": `package gin

type Context struct{}

func (c *Context) ShouldBindJSON(v any) error { return nil }
func (c *Context) Query(key string) string    { return "" }
func (c *Context) Param(key string) string    { return "" }
func (c *Context) JSON(code int, v any)       {}
`,
		"gorm.io/gorm/gorm.go": `package gorm

type DB struct{ Error error }

func (db *DB) Where(query any, args ...any) *DB      { return db }
func (db *DB) First(dest any, conds ...any) *DB      { return db }
func (db *DB) Save(value any) *DB                    { return db }
func (db *DB) Model(value any) *DB                   { return db }
func (db *DB) Update(column string, value any) *DB   { return db }
`,
		"github.com/gofiber/fiber/v3/fiber.go": `package fiber

type Ctx interface {
	Bind() *Bind
	JSON(v any) error
}

type Bind struct{}

func (b *Bind) Body(out any) error { return nil }
`,
		"t/t.go": `package t

import (
	"github.com/gofiber/fiber/v3"
	"gorm.io/gorm"
)

var db *gorm.DB

type User struct{ Email, Otp string }

func GenerateJwt(email string) string { return "" }

func Verify(c fiber.Ctx) error {
	var body struct{ Email, Code string }
	if err := c.Bind().Body(&body); err != nil {
		return err
	}
	var user User
	db.Where("email = ?", body.Email).First(&user)
	if user.Otp != body.Code { // want "Otp is empty if the person has no code, and the field Code of the request can also be empty"
		return nil
	}
	db.Model(&user).Update("otp", "")
	return c.JSON(GenerateJwt(user.Email))
}
`,
		"p/p.go": `package p

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

var (
	db   *gorm.DB
	conn *sql.DB
)

type User struct {
	ID         int
	Email      string
	Password   string
	OTP        string
	ResetToken string
	CodeExpiry time.Time
}

func newJWT(id int) string { return "" }

type Input struct {
	Email    string ` + "`json:\"email\"`" + `
	OTP      string ` + "`json:\"otp\"`" + `
	Token    string ` + "`json:\"token\"`" + `
	Password string ` + "`json:\"password\"`" + `
}

func Login(c *gin.Context) {
	var req Input
	if err := c.ShouldBindJSON(&req); err != nil {
		return
	}
	var user User
	if err := db.Where("email = ?", req.Email).First(&user).Error; err != nil {
		return
	}
	if user.OTP != req.OTP { // want "OTP is empty if the person has no code, and the field OTP of the request can also be empty"
		return
	}
	user.OTP = ""
	db.Save(&user)
	c.JSON(200, newJWT(user.ID))
}

func Reset(c *gin.Context) {
	var req Input
	c.ShouldBindJSON(&req)
	var user User
	if err := db.Where("reset_token = ?", req.Token).First(&user).Error; err != nil { // want "reset_token is empty if the person has no code"
		return
	}
	user.Password = req.Password
	user.ResetToken = ""
	db.Save(&user)
}

func ResetQuery(c *gin.Context) {
	token := strings.TrimSpace(c.Query("token"))
	var user User
	if err := db.First(&user, "email = ? AND reset_token = ?", c.Query("email"), token).Error; err != nil { // want "the text token of the request can also be empty"
		return
	}
	user.Password = "x"
	db.Save(&user)
}

func Scanned(w http.ResponseWriter, r *http.Request) {
	var req Input
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		return
	}
	var storedOTP string
	conn.QueryRow("SELECT otp FROM users WHERE email = $1", req.Email).Scan(&storedOTP)
	if req.OTP != storedOTP { // want "otp is empty if the person has no code"
		return
	}
	conn.Exec("UPDATE users SET otp = '' WHERE email = $1", req.Email)
	http.SetCookie(w, &http.Cookie{Name: "session"})
}

func GoodEmpty(c *gin.Context) {
	var req Input
	c.ShouldBindJSON(&req)
	if req.OTP == "" {
		return
	}
	var user User
	db.Where("email = ?", req.Email).First(&user)
	if user.OTP != req.OTP {
		return
	}
	c.JSON(200, newJWT(user.ID))
}

func GoodStored(c *gin.Context) {
	var req Input
	c.ShouldBindJSON(&req)
	var user User
	db.Where("email = ?", req.Email).First(&user)
	if user.OTP == "" || user.OTP != req.OTP {
		return
	}
	c.JSON(200, newJWT(user.ID))
}

func GoodLength(c *gin.Context) {
	var req Input
	c.ShouldBindJSON(&req)
	var user User
	db.Where("email = ?", req.Email).First(&user)
	if len(req.OTP) != 6 || user.OTP != req.OTP {
		return
	}
	c.JSON(200, newJWT(user.ID))
}

func GoodTime(c *gin.Context) {
	var req Input
	c.ShouldBindJSON(&req)
	var user User
	db.Where("email = ?", req.Email).First(&user)
	if user.OTP != req.OTP || time.Now().After(user.CodeExpiry) {
		return
	}
	c.JSON(200, newJWT(user.ID))
}

func GoodCondition(c *gin.Context) {
	var req Input
	c.ShouldBindJSON(&req)
	var user User
	if db.Where("reset_token = ? AND reset_token != ''", req.Token).First(&user).Error != nil {
		return
	}
	user.Password = req.Password
	db.Save(&user)
}

func check(req *Input) error {
	if req.OTP == "" {
		return errors.New("no code")
	}
	return nil
}

func GoodCheck(c *gin.Context) {
	var req Input
	c.ShouldBindJSON(&req)
	if check(&req) != nil {
		return
	}
	var user User
	db.Where("email = ?", req.Email).First(&user)
	if user.OTP != req.OTP {
		return
	}
	c.JSON(200, newJWT(user.ID))
}

func GoodTag(c *gin.Context) {
	var req struct {
		Email string
		OTP   string ` + "`json:\"otp\" binding:\"required\"`" + `
	}
	if c.ShouldBindJSON(&req) != nil {
		return
	}
	var user User
	db.Where("email = ?", req.Email).First(&user)
	if user.OTP != req.OTP {
		return
	}
	c.JSON(200, newJWT(user.ID))
}

func GoodPath(c *gin.Context) {
	var user User
	if db.Where("reset_token = ?", c.Param("token")).First(&user).Error != nil {
		return
	}
	user.Password = "x"
	db.Save(&user)
}

func GoodNoAccess(c *gin.Context) {
	var req Input
	c.ShouldBindJSON(&req)
	var user User
	db.Where("email = ?", req.Email).First(&user)
	if user.OTP != req.OTP {
		return
	}
	c.JSON(200, "the address is correct")
}
`,
		"s/s.go": `package s

import (
	"crypto/subtle"
	"database/sql"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

var (
	db   *gorm.DB
	conn *sql.DB
	cfg  User
)

type User struct{ Email, Password, OTP, ResetToken string }

func newJWT(email string) string     { return "" }
func revokeSession(email string)     {}
func sendInvalidCode(c *gin.Context) {}

func Clear(user *User) {
	user.OTP = ""
	user.ResetToken = ""
	db.Save(user)
}

func Constant(c *gin.Context) {
	var req User
	c.ShouldBindJSON(&req)
	var user User
	db.Where("email = ?", req.Email).First(&user)
	if subtle.ConstantTimeCompare([]byte(user.OTP), []byte(req.OTP)) != 1 { // want "OTP is empty if the person has no code"
		sendInvalidCode(c)
		return
	}
	c.JSON(200, newJWT(user.Email))
}

func GoodInsert(c *gin.Context) {
	var req User
	c.ShouldBindJSON(&req)
	conn.Exec("INSERT INTO users (email, password, reset_token) VALUES ($1, $2, $3) ON CONFLICT (email) DO UPDATE SET reset_token = $3", req.Email, req.Password, req.ResetToken)
	newJWT(req.Email)
}

func GoodRevoke(c *gin.Context) {
	var req User
	c.ShouldBindJSON(&req)
	var user User
	db.Where("reset_token = ?", req.ResetToken).First(&user)
	revokeSession(user.Email)
	user.Password = ""
	c.JSON(200, user)
}

func GoodSetting(c *gin.Context) {
	var req User
	c.ShouldBindJSON(&req)
	if cfg.OTP != req.OTP {
		return
	}
	c.JSON(200, newJWT(req.Email))
}

func GoodCount(c *gin.Context) {
	var req User
	c.ShouldBindJSON(&req)
	var user User
	db.Where("email = ?", req.Email).First(&user)
	if utf8.RuneCountInString(req.OTP) != 6 || user.OTP != req.OTP {
		return
	}
	c.JSON(200, newJWT(user.Email))
}
`,
		"q/q.go": `package q

import (
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

var db *gorm.DB

type User struct{ Email, OTP string }

func newJWT(email string) string { return "" }

func Show(c *gin.Context) {
	var user User
	db.First(&user)
	user.OTP = ""
	c.JSON(200, user)
	c.JSON(200, map[string]any{"otp": ""})
}

// GoodKept is silent: no code of the package makes the stored code empty in the database.
func GoodKept(c *gin.Context) {
	var req struct{ Email, OTP string }
	c.ShouldBindJSON(&req)
	var user User
	db.Where("email = ?", req.Email).First(&user)
	if user.OTP != req.OTP {
		return
	}
	c.JSON(200, newJWT(user.Email))
}
`,
		"r/r.go": `package r

import (
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

var db *gorm.DB

type User struct{ Email, Code string }

func newJWT(email string) string { return "" }

func Update(c *gin.Context) {
	var req struct{ Email, ResetCode string }
	c.ShouldBindJSON(&req)
	var user struct{ Email, ResetCode string }
	db.Where("email = ?", req.Email).First(&user)
	if user.ResetCode != req.ResetCode { // want "ResetCode is empty if the person has no code"
		return
	}
	db.Model(&user).Update("reset_code", "")
	c.JSON(200, newJWT(user.Email))
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleEmptyCode: true}}), "p", "q", "r", "s", "t")
}
