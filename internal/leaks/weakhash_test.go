package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestWeakPasswordHash(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleWeakPasswordHash, `package p

import (
	"crypto/md5"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"sync"
)

type User struct {
	ID       int    `+"`db:\"id\"`"+`
	Password string `+"`db:\"password\"`"+`
	Avatar   string `+"`db:\"avatar\"`"+`
}

type Request struct{ Password string }

func hash(text string) string {
	h := sha256.New()
	h.Write([]byte(text))
	return hex.EncodeToString(h.Sum(nil))
}

func Sha512Crypt(text string) string { return text }
func Md5Hex(text string) string      { return text }

func BadStore(user *User, password string) {
	user.Password = fmt.Sprintf("%x", md5.Sum([]byte(password))) // want "the code stores a password with the result of md5.Sum"
}

func BadNew(password string) *User {
	sum := sha256.Sum256([]byte(password))
	return &User{Password: hex.EncodeToString(sum[:])} // want "the code stores a password with the result of sha256.Sum256"
}

func BadCompare(user *User, password string) bool {
	return user.Password == hash(password) // want "the code compares a password with the result of sha256.New"
}

var hashMu sync.Mutex

func hashWithDefer(text string) (string, error) {
	hashMu.Lock()
	defer hashMu.Unlock()
	if text == "" {
		return "", fmt.Errorf("empty")
	}
	h := sha256.New()
	h.Write([]byte(text))
	return hex.EncodeToString(h.Sum(nil)), nil
}

func BadDeferHelper(user *User, password string) bool {
	hashed, err := hashWithDefer(password)
	if err != nil {
		return false
	}
	return user.Password == hashed // want "the code compares a password with the result of sha256.New"
}

func BadQuery(db *sql.DB, name, password string) {
	db.QueryRow("SELECT id FROM users WHERE name = ? AND password = ?", name, Md5Hex(password)) // want "the query compares a password with the result of p.Md5Hex"
}

type hasher interface{ MD5Hex(text string) string }

func BadMethod(user *User, password string, get func() hasher) {
	user.Password = get().MD5Hex(password) // want "the code stores a password with the result of .*MD5Hex"
}

func GoodChecksum(user *User, slow, extra string) {
	user.Password = fmt.Sprintf("%s:%x", slow, md5.Sum([]byte(extra)))
}

func Good(user *User, request *Request, password string) {
	user.Avatar = Md5Hex(password)
	request.Password = Md5Hex(password) // for a different server
	user.Password = Sha512Crypt(password)
	user.Password = password
}
`)
}

func TestWeakPasswordHashGorm(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"gorm.io/gorm/gorm.go": `package gorm

type DB struct{}

func (db *DB) Where(query any, args ...any) *DB     { return db }
func (db *DB) First(dest any, conds ...any) *DB     { return db }
`,
		"p/p.go": `package p

import "gorm.io/gorm"

func Md5Hex(text string) string { return text }

func BadSpaceless(db *gorm.DB, password string) {
	db.Where("password=?", Md5Hex(password)) // want "the query compares a password with the result of p.Md5Hex"
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleWeakPasswordHash: true}})
	analyzertest.Run(t, dir, a, "p")
}
