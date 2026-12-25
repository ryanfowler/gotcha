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
		"utils/utils.go": `package utils

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"golang.org/x/crypto/bcrypt"
)

func HashPassword(password string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), 14)
	return string(hash), err
}

type Hasher struct{ Cost int }

func (h *Hasher) Hash(password string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), h.Cost)
	if err != nil {
		return "", fmt.Errorf("hash: %w", err)
	}
	return string(hash), nil
}

func HashShort(password string) (string, error) {
	if len(password) > 72 {
		password = password[:72]
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), 14)
	return string(hash), err
}

func HashOther(password string) (string, error) { return password, nil }

func HashLong(password string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), 10)
	if errors.Is(err, bcrypt.ErrPasswordTooLong) {
		sum := sha256.Sum256([]byte(password))
		hash, err = bcrypt.GenerateFromPassword(sum[:], 10)
	}
	return string(hash), err
}
`,
		"q/q.go": `package q

import "utils"

type user struct{ Name, Password string }

func Again(password string) (string, error) { return utils.HashPassword(password) }

func Create(u *user, h *utils.Hasher) {
	u.Password, _ = utils.HashPassword(u.Password) // want "utils.HashPassword returns no hash and an error"
	u.Password, _ = h.Hash(u.Password)             // want "utils.Hash returns no hash and an error"
	u.Password, _ = Again(u.Password)              // want "q.Again returns no hash and an error"
}

func GoodCompared(u *user) {
	if hash, _ := utils.HashPassword(u.Password); hash != "" {
		u.Password = hash
	}
}

func GoodLiteral(u *user) {
	hash := func(password string) string {
		text, _ := utils.HashPassword(password)
		return text
	}
	u.Password = hash("admin")
}

func SeedGood(users []user) {
	for _, u := range users {
		u.Password, _ = utils.HashPassword(u.Password)
	}
}

func Good(u *user) error {
	u.Name, _ = utils.HashPassword("admin")
	u.Name, _ = utils.HashShort(u.Password)
	u.Name, _ = utils.HashOther(u.Password)
	u.Name, _ = utils.HashLong(u.Password)
	var err error
	u.Password, err = utils.HashPassword(u.Password)
	return err
}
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
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleIgnoredHashError: true}}), "p", "q")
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
