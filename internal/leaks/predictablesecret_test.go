package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestPredictableSecret(t *testing.T) {
	t.Parallel()
	runRule(t, report.RulePredictableSecret, `package p

import (
	crypto "crypto/rand"
	"encoding/hex"
	"math/rand"
	"strings"
	"time"
)

const letters = "abcdef"

func init() { rand.Seed(time.Now().UnixNano()) }

func GenerateToken() string {
	b := make([]byte, 20)
	for i := range b {
		b[i] = letters[rand.Intn(len(letters))] // want "the function GenerateToken makes its result with math/rand"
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
	random.Read(b) // want "the function createSessionID makes its result with math/rand"
	return hex.EncodeToString(b)
}

func createSessionID() string { return "s" + randomText(rand.New(rand.NewSource(1)), 8) }

func measure(b []byte, sample int) {}

func NewSecret() string {
	b := make([]byte, 20)
	crypto.Read(b)
	measure(b, rand.Intn(100))
	return hex.EncodeToString(b)
}

func getNewToken(fetch func() (string, error)) string {
	for {
		if token, err := fetch(); err == nil {
			return token
		}
		time.Sleep(time.Duration(rand.Intn(100)) * time.Millisecond)
	}
}

func RandomPassword() string { return randomText(rand.New(rand.NewSource(1)), 8) } // data for tests

func Shuffled() string { return string(letters[rand.Intn(5)]) }
`)
	runRule(t, report.RulePredictableSecret, `package p

import "math/rand"

func shuffle() int { return rand.New(rand.NewSource(42)).Intn(10) } // a different generator

func GenerateToken() string { return string(rune('a' + rand.Intn(26))) } // Go selects the seed
`)
	runRule(t, report.RulePredictableSecret, `package p

import (
	"math/rand"
	"time"
)

const letters = "abcdef"

var rng = rand.New(rand.NewSource(time.Now().UnixNano()))

func NewToken() string {
	b := make([]byte, 16)
	for i := range b {
		b[i] = letters[rng.Intn(len(letters))] // want "the function NewToken makes its result with math/rand"
	}
	return string(b)
}
`)
}
