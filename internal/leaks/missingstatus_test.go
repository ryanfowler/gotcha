package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestMissingStatus checks the status 404 for an error that a missing entry does not cause.
func TestMissingStatus(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/gin-gonic/gin/gin.go": `package gin

type Context struct{}

func (c *Context) Param(key string) string { return "" }
func (c *Context) JSON(code int, v any)    {}
`,
		"gorm.io/gorm/gorm.go": `package gorm

type DB struct {
	Error        error
	RowsAffected int64
}

func (db *DB) Where(query any, args ...any) *DB       { return db }
func (db *DB) Model(value any) *DB                    { return db }
func (db *DB) First(dest any, conds ...any) *DB       { return db }
func (db *DB) Find(dest any, conds ...any) *DB        { return db }
func (db *DB) Delete(value any, conds ...any) *DB     { return db }
func (db *DB) Updates(values any) *DB                 { return db }
`,
		"p/p.go": `package p

import (
	"database/sql"
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

var (
	db   *gorm.DB
	conn *sql.DB
)

type Book struct {
	ID   int
	Name string
}

func Delete(c *gin.Context) {
	if err := db.Delete(&Book{}, "id = ?", c.Param("id")).Error; err != nil { // want "the program sends the status 404 if Delete at p.go:22 fails"
		c.JSON(404, "no such book")
		return
	}
	c.JSON(200, "deleted")
}

func Update(c *gin.Context) {
	result := db.Model(&Book{}).Where("id = ?", c.Param("id")).Updates(Book{Name: "x"})
	if result.Error != nil { // want "the program sends the status 404 if Updates"
		c.JSON(http.StatusNotFound, "no such book")
		return
	}
	c.JSON(200, "changed")
}

func Find(c *gin.Context) {
	var book Book
	if err := db.Find(&book, "id = ?", c.Param("id")).Error; err != nil { // want "the program sends the status 404 if Find"
		c.JSON(404, "no such book")
		return
	}
	c.JSON(200, book)
}

func SQL(w http.ResponseWriter, r *http.Request) {
	_, err := conn.Exec("DELETE FROM books WHERE id = $1", r.PathValue("id"))
	if err != nil { // want "the program sends the status 404 if Exec"
		http.Error(w, "no such book", http.StatusNotFound)
		return
	}
}

func GoodCount(c *gin.Context) {
	result := db.Delete(&Book{}, "id = ?", c.Param("id"))
	if result.Error != nil {
		c.JSON(404, "error")
		return
	}
	if result.RowsAffected == 0 {
		c.JSON(404, "no such book")
	}
}

func GoodSQLCount(w http.ResponseWriter, r *http.Request) {
	result, err := conn.Exec("DELETE FROM books WHERE id = $1", r.PathValue("id"))
	if err != nil {
		http.Error(w, "error", http.StatusNotFound)
		return
	}
	if n, _ := result.RowsAffected(); n == 0 {
		http.Error(w, "no such book", http.StatusNotFound)
	}
}

func GoodFirst(c *gin.Context) {
	var book Book
	if err := db.First(&book, "id = ?", c.Param("id")).Error; err != nil {
		c.JSON(404, "no such book")
		return
	}
	if err := db.Delete(&book).Error; err != nil {
		c.JSON(404, "error")
	}
}

func GoodChain(c *gin.Context) {
	var book Book
	if err := db.First(&book, "id = ?", c.Param("id")).Updates(Book{Name: "x"}).Error; err != nil {
		c.JSON(404, "no such book")
	}
}

func getBook(id string) (*Book, error) { return nil, nil }

func GoodLookup(c *gin.Context) {
	book, err := getBook(c.Param("id"))
	if err != nil {
		c.JSON(404, "no such book")
		return
	}
	if err := db.Delete(book).Error; err != nil {
		c.JSON(404, "error")
	}
}

func GoodField(c *gin.Context) {
	var book Book
	if err := db.Find(&book, "id = ?", c.Param("id")).Error; err != nil {
		c.JSON(404, "error")
		return
	}
	if book.ID == 0 {
		c.JSON(404, "no such book")
	}
}

func GoodList(c *gin.Context) {
	var books []Book
	if err := db.Find(&books).Error; err != nil {
		c.JSON(404, "error")
	}
}

func GoodStatus(c *gin.Context) {
	if err := db.Delete(&Book{}, "id = ?", c.Param("id")).Error; err != nil {
		c.JSON(500, "error")
	}
}

func GoodCondition(c *gin.Context, missing func(error) bool) {
	if err := db.Delete(&Book{}, "id = ?", c.Param("id")).Error; err != nil {
		if missing(err) {
			c.JSON(404, "no such book")
		}
	}
}

func recordMetric(code int)     {}
func invalidateCache(id string) {}

func DeleteCached(c *gin.Context) {
	if err := db.Delete(&Book{}, "id = ?", c.Param("id")).Error; err != nil { // want "the program sends the status 404 if Delete"
		c.JSON(404, "no such book")
		return
	}
	invalidateCache(c.Param("id"))
}

func GoodMetric(c *gin.Context) {
	if err := db.Delete(&Book{}, "id = ?", c.Param("id")).Error; err != nil {
		recordMetric(404)
		c.JSON(500, "error")
	}
}

func GoodLength(c *gin.Context) {
	var book Book
	if err := db.Find(&book, "id = ?", c.Param("id")).Error; err != nil {
		c.JSON(404, "error")
		return
	}
	if len(book.Name) == 0 {
		c.JSON(404, "no such book")
	}
}

func GoodAudit(w http.ResponseWriter, r *http.Request) {
	if _, err := conn.Exec("INSERT INTO audit (action, id) VALUES ($1, $2)", "DELETE", r.PathValue("id")); err != nil {
		http.Error(w, "error", http.StatusNotFound)
	}
}

func GoodInsert(w http.ResponseWriter, r *http.Request) {
	if _, err := conn.Exec("INSERT INTO books (id) VALUES ($1)", r.PathValue("id")); err != nil {
		http.Error(w, "error", http.StatusNotFound)
	}
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleImpossibleNotFound: true}}), "p")
}
