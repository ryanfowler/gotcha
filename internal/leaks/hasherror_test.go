package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestIgnoredHashError checks the hashes that are empty for a long password.
func TestIgnoredHashError(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"golang.org/x/crypto/bcrypt/bcrypt.go": `package bcrypt

import "errors"

var ErrPasswordTooLong = errors.New("too long")

const DefaultCost = 10

func GenerateFromPassword(password []byte, cost int) ([]byte, error) { return nil, nil }
`,
		"p/p.go": `package p

import (
	"crypto/sha256"
	"net/http"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

type user struct {
	Password string
	Limited  string ` + "`validate:\"required,max=72\"`" + `
	Large  string ` + "`validate:\"required,max=128\"`" + `
}

func Hash(password string) string {
	hash, _ := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost) // want "the code ignores the error"
	return string(hash)
}

func Create(u *user) {
	hash, _ := bcrypt.GenerateFromPassword([]byte(u.Password), bcrypt.DefaultCost) // want "the code ignores the error"
	u.Password = string(hash)
}

func Register(r *http.Request) []byte {
	hash, _ := bcrypt.GenerateFromPassword([]byte(r.FormValue("password")), 10) // want "the code ignores the error"
	return hash
}

func GoodError(password string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), 10)
	return string(hash), err
}

func GoodLimit(u *user) []byte {
	hash, _ := bcrypt.GenerateFromPassword([]byte(u.Limited), 10)
	return hash
}

func GoodCheck(password string) []byte {
	if len(password) > 72 {
		return nil
	}
	hash, _ := bcrypt.GenerateFromPassword([]byte(password), 10)
	return hash
}

func Trimmed(r *http.Request) []byte {
	hash, _ := bcrypt.GenerateFromPassword([]byte(strings.TrimSpace(r.FormValue("password"))), 10) // want "the code ignores the error"
	return hash
}

func LargeLimit(u *user) []byte {
	hash, _ := bcrypt.GenerateFromPassword([]byte(u.Large), 10) // want "the code ignores the error"
	return hash
}

func GoodReversedCheck(password string) []byte {
	if 72 < len(password) {
		return nil
	}
	hash, _ := bcrypt.GenerateFromPassword([]byte(password), 10)
	return hash
}

func GoodMeasured(password string) []byte {
	hash, _ := bcrypt.GenerateFromPassword([]byte(password), 10)
	if len(hash) == 0 {
		return nil
	}
	return hash
}

func GoodDigest(password string) []byte {
	sum := sha256.Sum256([]byte(password))
	hash, _ := bcrypt.GenerateFromPassword(sum[:], 10)
	return hash
}

func GoodConstant() []byte {
	hash, _ := bcrypt.GenerateFromPassword([]byte("dummy"), 10)
	return hash
}

var defaults = user{Password: "admin"}

func GoodDefault() []byte {
	hash, _ := bcrypt.GenerateFromPassword([]byte(defaults.Password), 10)
	return hash
}

func GoodTime(password string) {
	_, _ = bcrypt.GenerateFromPassword([]byte(password), 10)
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleIgnoredHashError: true}}), "p")
}

// TestIgnoredHashErrorOld checks a version of bcrypt that accepts each length.
func TestIgnoredHashErrorOld(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"golang.org/x/crypto/bcrypt/bcrypt.go": `package bcrypt

const DefaultCost = 10

func GenerateFromPassword(password []byte, cost int) ([]byte, error) { return nil, nil }
`,
		"p/p.go": `package p

import "golang.org/x/crypto/bcrypt"

// This version of bcrypt ignores the bytes after 72.
func GoodOld(password string) []byte {
	hash, _ := bcrypt.GenerateFromPassword([]byte(password), 10)
	return hash
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleIgnoredHashError: true}}), "p")
}
