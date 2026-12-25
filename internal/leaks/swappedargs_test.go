package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestSwappedArguments checks the calls with two text arguments in the wrong order.
func TestSwappedArguments(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleSwappedArguments, `package p

import (
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func Bad(text string) {
	strings.Split(",", text)                 // want "expects first the text and then the separator"
	strings.SplitN(",", text, 2)             // want "expects first the text and then the separator"
	strings.TrimPrefix("/", text)            // want "expects first the text and then the prefix"
	regexp.MatchString(text, "^[a-z]+$")     // want "expects first the pattern and then the text"
	time.Parse(text, "2006-01-02")           // want "expects first the layout and then the text"
	filepath.Match(text, "*.go")             // want "expects first the pattern and then the name"
}

func BadNumber(text string) {
	strconv.ParseInt(text, 64, 10)  // want "expects first the base and then the number of bits"
	strconv.ParseUint(text, 32, 10) // want "expects first the base and then the number of bits"
}

func Good(text, sep string) {
	strconv.ParseInt(text, 10, 64)
	strconv.ParseInt(text, 16, 32)
	strconv.ParseInt(text, 16, 10)
	strconv.ParseInt(text, 0, 64)
	strings.SplitN(text, ",", 2)
	strings.Split(text, ",")
	strings.Split("a b c", sep)
	strings.TrimPrefix(text, "/")
	strings.TrimPrefix("interactive", text)
	regexp.MatchString("^[a-z]+$", text)
	regexp.MatchString(text, "example")
	regexp.MatchString(text, "price: $")
	regexp.MatchString(text, "[info] started")
	time.Parse("2006-01-02", text)
	time.Parse(text, "yesterday")
	filepath.Match("*.go", text)
	strings.Split(text, sep)
}
`)
}

// TestSwappedPasswordHash checks the order of a hash and a password, which only the names of the variables show.
func TestSwappedPasswordHash(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"golang.org/x/crypto/bcrypt/bcrypt.go": `package bcrypt

func CompareHashAndPassword(hashedPassword, password []byte) error { return nil }
`,
		"p/p.go": `package p

import "golang.org/x/crypto/bcrypt"

type User struct {
	Password     string
	PasswordHash string
}

type (
	Secret string
	Hash   string
)

func Bad(user User, login *User, password, hashedPassword string, plainText Secret, hash Hash) {
	bcrypt.CompareHashAndPassword([]byte(password), []byte(hashedPassword))    // want "expects first the hash and then the password"
	bcrypt.CompareHashAndPassword([]byte(password), []byte(user.PasswordHash)) // want "expects first the hash and then the password"
	bcrypt.CompareHashAndPassword([]byte(login.Password), []byte(user.PasswordHash)) // want "expects first the hash and then the password"
	bcrypt.CompareHashAndPassword([]byte(plainText), []byte(hash)) // want "expects first the hash and then the password"
}

func Good(user User, login *User, password, hashedPassword, decryptedPassword, unhashedPassword, hash string) {
	bcrypt.CompareHashAndPassword([]byte(hashedPassword), []byte(password))
	bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(login.Password))
	bcrypt.CompareHashAndPassword([]byte(user.Password), []byte(login.Password))
	bcrypt.CompareHashAndPassword([]byte(user.Password), []byte(decryptedPassword))
	bcrypt.CompareHashAndPassword([]byte(user.Password), []byte(unhashedPassword))
	bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
	bcrypt.CompareHashAndPassword([]byte(user.Password), []byte(hash)) // a digest of the password that the user gave
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleSwappedArguments: true}})
	analyzertest.Run(t, dir, a, "p")
}
