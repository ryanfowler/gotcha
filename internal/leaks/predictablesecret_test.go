package leaks_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// runPredictableSecret runs the rule on the package example.com/p of a module for the given version of Go.
func runPredictableSecret(t *testing.T, version string, files map[string]string) {
	t.Helper()
	dir := filepath.Join(analyzertest.WriteFiles(t, files), "src")
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com\n\ngo "+version+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RulePredictableSecret: true}})
	analyzertest.Run(t, dir, a, "./p")
}

func TestPredictableSecret(t *testing.T) {
	t.Parallel()
	const seeds = `package p

import (
	crypto "crypto/rand"
	"encoding/hex"
	"fmt"
	"math"
	"math/rand"
	"strconv"
	"strings"
	"time"
	"encoding/binary"
)

const letters = "abcdef"

func init() { rand.Seed(time.Now().UnixNano()) }
`
	runPredictableSecret(t, "1.23", map[string]string{"p/p.go": seeds + `
func GenerateSessionID() string {
	b := make([]byte, 20)
	for i := range b {
		b[i] = letters[rand.Intn(len(letters))] // want "the function GenerateSessionID makes its result with math/rand"
	}
	return string(b)
}

func newPassword() string {
	var text strings.Builder
	for range 10 {
		text.WriteByte(letters[rand.Intn(len(letters))]) // want "the function newPassword makes its result with math/rand"
	}
	return text.String()
}

func randomText(random *rand.Rand, n int) string {
	b := make([]byte, n)
	random.Read(b) // want "the function createResetToken makes its result with math/rand"
	return hex.EncodeToString(b)
}

func createResetToken() string { return "s" + randomText(rand.New(rand.NewSource(1)), 8) }

func GenerateOTP() (string, error) {
	return fmt.Sprintf("%06d", rand.Intn(1000000)), nil // want "the function GenerateOTP makes its result with math/rand"
}

func newOTP() int { return 1000 + rand.Intn(9000) } // want "the function newOTP makes its result with math/rand"

func digits() string { return strconv.Itoa(rand.Intn(1000000)) }

func newCSRFToken() string {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], rand.Uint64()) // want "the function newCSRFToken makes its result with math/rand"
	var text strings.Builder
	text.Write(b[:])
	_ = text.Len()
	return text.String()
}

type user struct {
	ID         int
	ResetToken string
	Color      string
}

type passwordReset struct{ Token string }

type link struct{ Token string }

func uses(u *user, r *passwordReset, l *link) {
	u.ID = rand.Intn(1000)
	u.Color = digits()
	u.ResetToken = strconv.Itoa(rand.Intn(1000000)) // want "uses makes the field ResetToken with math/rand"
	r.Token = strconv.Itoa(rand.Intn(1000000))      // want "uses makes the field Token with math/rand"
	l.Token = digits()
}

type cache interface{ Set(key string, value any) }

func send(phone string, codes cache, colors cache) string {
	code := rand.Intn(9000) + 1000
	colors.Set("color:"+phone, rand.Intn(5))
	codes.Set("otp:"+phone, code) // want "send makes a one-time code with math/rand"
	return fmt.Sprintf("Your OTP is %d", code)
}

func message() string { return fmt.Sprintf("Your verification code is %d", rand.Intn(9000)) } // want "message makes a one-time code"

func login(id int, password string) {}

func register() { login(rand.Intn(5), digits()) } // want "register makes the argument password of login"

func GeneratePassword() string {
	b := make([]byte, 20)
	crypto.Read(b)
	return hex.EncodeToString(b) + digits()
}

func NewAccessToken() string {
	b := make([]byte, 10+rand.Intn(5))
	copy(b, letters)
	return hex.EncodeToString(b)
}

func getNewPassword(fetch func() (string, error)) string {
	for {
		if token, err := fetch(); err == nil {
			return token
		}
		time.Sleep(time.Duration(rand.Intn(100)) * time.Millisecond)
	}
}

func safeText() string {
	b := make([]byte, 20)
	crypto.Read(b)
	return hex.EncodeToString(b)
}

func newSessionToken() string { return safeText() + digits() }

func newSessionID() uint16 { return uint16(rand.Intn(65535)) } // the number of a session in a network protocol

type settings struct{ SessionIDTTL, PasswordMinLen, OTPTimeout int }

func configure(s *settings) {
	s.SessionIDTTL = 60 + rand.Intn(30)
	s.PasswordMinLen = 8 + rand.Intn(4)
	s.OTPTimeout = 5 + rand.Intn(5)
}

func NewROOTPath() string { return digits() }

func fail() error { return fmt.Errorf("no OTP after %d ms", rand.Intn(100)) }

func ends(code string) string { return fmt.Sprintf("Your OTP %s ends in %d minutes", code, 5+rand.Intn(5)) }

func keep(phone, code string, codes interface{ Set(key, value string, ttl time.Duration) }) {
	codes.Set("otp:"+phone, code, time.Duration(rand.Intn(100)))
}

func number() float64 { return math.NaN() + rand.Float64() }

func GenerateToken() string { return digits() } // possibly the name of a short link

func NewHotProduct() string { return digits() }

func GeneratePasswordSalt() string { return digits() }

func RandomPassword() string { return digits() } // data for tests

func seedUsers(u *user) { u.ResetToken = digits() }
`})
	runPredictableSecret(t, "1.23", map[string]string{"p/p.go": `package p

import "math/rand"

func shuffle() int { return rand.New(rand.NewSource(42)).Intn(10) } // a different generator

func GeneratePassword() string { return string(rune('a' + rand.Intn(26))) } // Go selects the seed
`})
	runPredictableSecret(t, "1.23", map[string]string{"p/p.go": `package p

import (
	crypto "crypto/rand"
	"encoding/binary"
	"math/rand"
)

func init() {
	var seed int64
	binary.Read(crypto.Reader, binary.LittleEndian, &seed)
	rand.Seed(seed)
}

func GeneratePassword() string { return string(rune('a' + rand.Intn(26))) }

func shuffle() int { return rand.New(rand.NewSource(42)).Intn(10) }

func createSessionKey() string {
	var seed int64
	binary.Read(crypto.Reader, binary.LittleEndian, &seed)
	return string(rune('a' + rand.New(rand.NewSource(seed)).Intn(26)))
}

func createAPIKey(random *rand.Rand) string { return string(rune('a' + random.Intn(26))) }
`})
	runPredictableSecret(t, "1.23", map[string]string{"p/p.go": `package p

import (
	"math/rand"
	"time"
)

const letters = "abcdef"

var rng = rand.New(rand.NewSource(time.Now().UnixNano()))

func NewAPIKey() string {
	b := make([]byte, 16)
	for i := range b {
		b[i] = letters[rng.Intn(len(letters))] // want "the function NewAPIKey makes its result with math/rand"
	}
	return string(b)
}
`})
}

// TestPredictableSecretOfTestSeed checks that a seed in a file for tests does not change the result for other files.
func TestPredictableSecretOfTestSeed(t *testing.T) {
	t.Parallel()
	runPredictableSecret(t, "1.23", map[string]string{
		"p/fake.go": "package p\n\nimport \"math/rand\"\n\nfunc fake() { rand.Seed(1) }\n",
		"p/p.go":    "package p\n\nimport (\n\t\"math/rand\"\n\t\"strconv\"\n)\n\nfunc newOTP() string { return strconv.Itoa(rand.Intn(1000000)) }\n",
	})
}

// TestPredictableSecretOfNewGo checks that the rule knows that Go 1.24 ignores rand.Seed.
func TestPredictableSecretOfNewGo(t *testing.T) {
	t.Parallel()
	runPredictableSecret(t, "1.24", map[string]string{"p/p.go": `package p

import (
	"math/rand"
	random "math/rand/v2"
	"strconv"
	"time"
)

func init() { rand.Seed(time.Now().UnixNano()) }

var rng = random.New(random.NewPCG(uint64(time.Now().UnixNano()), 1))

func newPassword() string { return strconv.Itoa(rand.Intn(1000000)) }

func newOTP() string { return strconv.Itoa(rng.IntN(1000000)) } // want "the function newOTP makes its result with math/rand"
`})
}

func TestPredictableSecretOfOtherPackage(t *testing.T) {
	t.Parallel()
	runPredictableSecret(t, "1.23", map[string]string{
		"util/util.go": `package util

import (
	"math/rand"
	"strconv"
	"time"
)

func init() { rand.Seed(time.Now().UnixNano()) }

func Digits() string { return strconv.Itoa(rand.Intn(1000000)) }

func Letter() string { return string(rune('a' + rand.Intn(26))) }

func GenerateOTP() string { return Digits() }

func Fixed() string { return "1" }
`,
		"p/p.go": `package p

import "example.com/util"

type user struct{ OTP, ResetToken, Name string }

func reset(u *user) {
	u.OTP = util.GenerateOTP() // the rule reports GenerateOTP
	u.Name = util.Digits()
	u.ResetToken = util.Digits() // want "reset makes the field ResetToken with math/rand"
}

func newPassword() string { return util.Letter() } // want "the function newPassword makes its result with math/rand"

func confirm(u *user) { u.ResetToken = util.Digits() } // the same function of util: one finding is sufficient

func newAPIKey() string { return util.Fixed() }
`,
	})
}
