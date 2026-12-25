package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestRequestInSQL(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"gorm.io/gorm/gorm.go": `package gorm

type DB struct{ Error error }

func (db *DB) Where(query any, args ...any) *DB        { return db }
func (db *DB) Order(value any) *DB                     { return db }
func (db *DB) Raw(sql string, values ...any) *DB       { return db }
func (db *DB) First(dest any, conds ...any) *DB        { return db }
func (db *DB) Delete(value any, conds ...any) *DB      { return db }
`,
		"github.com/gin-gonic/gin/gin.go": `package gin

type Context struct{}

func (c *Context) Param(key string) string { return "" }
func (c *Context) Query(key string) string { return "" }
func (c *Context) GetQuery(key string) (string, bool) { return "", false }
func (c *Context) JSON(code int, obj any)  {}
`,
		"p/p.go": `package p

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type User struct{ ID int }

func Bad(db *gorm.DB, c *gin.Context) {
	var user User
	db.First(&user, c.Param("id")) // want "First uses the text that Param gives as SQL if it is not a number"
	id := strings.TrimSpace(c.Param("user"))
	if id == "" || len(id) > 40 {
		return
	}
	log.Println("delete", id)
	if err := db.Delete(&user, id).Error; err != nil { // want "Delete uses the text that Param gives as SQL"
		c.JSON(500, err.Error())
	}
	db.First(&user, "id = "+id)                                     // want "the statement contains the text that Param gives"
	db.Where(fmt.Sprintf("name LIKE '%%%s%%'", c.Query("name")))    // want "the statement contains the text that Query gives"
	db.Order("id " + c.Query("direction"))                          // want "the statement contains the text that Query gives"
	if text, ok := c.GetQuery("text"); ok {
		db.Order(text) // want "the statement contains the text that GetQuery gives"
	}
	db.Raw("SELECT * FROM users WHERE name = '" + c.Query("q") + "'") // want "the statement contains the text that Query gives"
}

func writeLog(text string)  { log.Println(text) }
func mustBeID(id string) {
	if _, err := strconv.Atoi(id); err != nil {
		panic(err)
	}
}

func BadRecorded(db *gorm.DB, c *gin.Context, user User) {
	id := c.Param("recorded")
	db.Delete(&user, id) // want "Delete uses the text that Param gives as SQL"
	writeLog(fmt.Sprintf("deleted %s", id))
}

func GoodMust(db *gorm.DB, c *gin.Context, user User) {
	id := c.Param("must")
	mustBeID(id)
	db.Delete(&user, id)
}

func rejectBadID(id string) {
	if id == ".." {
		panic("wrong ID")
	}
}

func GoodReject(db *gorm.DB, c *gin.Context, user User) {
	id := c.Param("reject")
	rejectBadID(id)
	db.Delete(&user, id)
}

func BadStandard(ctx context.Context, db *sql.DB, r *http.Request) {
	name := r.FormValue("name")
	db.QueryContext(ctx, "SELECT * FROM users WHERE name = '"+name+"'")     // want "the statement contains the text that FormValue gives"
	db.Exec("DELETE FROM users WHERE id = " + r.URL.Query().Get("id"))      // want "the statement contains the text that Get gives"
	db.QueryRow(fmt.Sprintf("SELECT * FROM users WHERE id = %v", r.PathValue("id"))) // want "the statement contains the text that PathValue gives"
	same := r.FormValue("same")
	db.QueryRow("SELECT "+same+" FROM t WHERE name = ?", same) // want "the statement contains the text that FormValue gives"
}

func BadBodyWrappers(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	var req struct{ Name string }
	json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req)
	db.Query("SELECT * FROM users WHERE name = '" + req.Name + "'") // want "the statement contains the field Name of the request"

	var req2 struct{ Role string }
	data, _ := io.ReadAll(io.NopCloser(io.LimitReader(r.Body, 1<<20)))
	json.Unmarshal(data, &req2)
	db.Query("SELECT * FROM users WHERE role = '" + req2.Role + "'") // want "the statement contains the field Role of the request"
}

func BadSameInGorm(db *gorm.DB, c *gin.Context) {
	var user User
	col := c.Query("col")
	db.Where("name = ? AND "+col+" = 1", col).First(&user) // want "the statement contains the text that Query gives"
	db.Where("id = " + c.Query("wid")).First(&user)        // want "the statement contains the text that Query gives"
}

var word = regexp.MustCompile("^[a-z]+$")

func validate(v any, tag string) error { return errors.New(tag) }

func check(id string) error { return errors.New(id) }

func Good(ctx context.Context, sqlDB *sql.DB, db *gorm.DB, c *gin.Context, r *http.Request) {
	var user User
	db.First(&user, "id = ?", c.Param("id"))
	db.Where("id = ?", c.Param("id"))
	number, err := strconv.Atoi(c.Param("number"))
	if err != nil {
		return
	}
	db.First(&user, number)
	sqlDB.QueryContext(ctx, "SELECT * FROM users WHERE name = $1", r.FormValue("name"))
	sqlDB.Exec(fmt.Sprintf("DELETE FROM users WHERE id = %d", number))

	if _, err := strconv.Atoi(c.Param("known")); err != nil {
		return
	}
	db.First(&user, c.Param("known"))
	order := c.Query("order")
	if order != "asc" && order != "desc" {
		return
	}
	db.Order("id " + order)
	column := c.Query("column")
	if !word.MatchString(column) {
		return
	}
	db.Order(column)
	other := c.Query("other")
	if err := check(other); err != nil {
		return
	}
	db.First(&user, other)
	uuid := c.Param("uuid")
	if err := validate(uuid, "uuid"); err != nil {
		return
	}
	db.First(&user, uuid)
	digits := c.Param("digits")
	if strings.Trim(digits, "0123456789") != "" {
		return
	}
	db.First(&user, digits)
	joined := c.Param("joined")
	if !word.MatchString("a" + joined) {
		return
	}
	db.First(&user, joined)
	allowed := map[string]bool{"a": true}
	key := c.Query("key")
	if !allowed[key] {
		return
	}
	db.Order(key)
	db.Order("name " + map[string]string{"up": "ASC"}[c.Query("way")])
	sqlDB.Query(strings.TrimPrefix("SELECT 1 FROM users", c.Query("prefix")))
	db.Order(strings.ReplaceAll(c.Query("replaced"), ";", ""))

	// Allowlist lookup in database using a safe bind parameter.
	sortCol := r.FormValue("sort")
	var exists int
	if err := sqlDB.QueryRow("SELECT 1 FROM allowed_sort_cols WHERE name = ?", sortCol).Scan(&exists); err != nil {
		return
	}
	sqlDB.Query("SELECT * FROM items ORDER BY " + sortCol)

	gormCol := c.Query("gorm_sort")
	if db.Where("name = ?", gormCol).First(&user).Error != nil {
		return
	}
	db.Order(gormCol)

	trimmedCol := strings.TrimSpace(r.FormValue("trimmed_sort"))
	if err := sqlDB.QueryRow("SELECT 1 FROM allowed_sort_cols WHERE name = ?", trimmedCol).Scan(&exists); err != nil {
		return
	}
	sqlDB.Query("SELECT * FROM items ORDER BY " + trimmedCol)
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleRequestInSQL: true}})
	analyzertest.Run(t, dir, a, "p")
}
