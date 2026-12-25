package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestWrongTokenTime(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/golang-jwt/jwt/v4/jwt.go": `package jwt

type MapClaims map[string]any

type StandardClaims struct {
	Issuer    string
	ExpiresAt int64
}
`,
		"p/p.go": `package p

import (
	"time"

	"github.com/golang-jwt/jwt/v4"
)

type claims struct {
	User string
	jwt.StandardClaims
}

func Bad(ttl time.Duration) []any {
	end := time.Now().Add(ttl)
	named := jwt.MapClaims{}
	named["exp"] = end.UnixNano() // want "the code gives a number of nanoseconds, so the token stays valid for thousands of years"
	return []any{
		named,
		jwt.MapClaims{"exp": end.UnixMilli()},           // want "number of milliseconds"
		jwt.MapClaims{"exp": time.Now().Unix() * 1000},  // want "number of milliseconds"
		jwt.MapClaims{"exp": end},                       // want "the code gives a time.Time, which is not such a number"
		jwt.MapClaims{"exp": ttl},                       // want "the code gives a time.Duration"
		claims{"a", jwt.StandardClaims{
			ExpiresAt: end.UnixNano(), // want "number of nanoseconds"
		}},
	}
}

func NilMap() {
	var claims jwt.MapClaims
	claims["exp"] = time.Now().UnixMilli() // want "number of milliseconds"
}

func Good(ttl time.Duration, end int64) []any {
	return []any{
		jwt.MapClaims{"exp": time.Now().Add(ttl).Unix(), "created": time.Now().UnixMilli()},
		jwt.MapClaims{"exp": time.Now().UnixMilli() / 1000},
		jwt.MapClaims{"exp": time.Now().Add(ttl).UnixNano() / int64(time.Second)},
		jwt.MapClaims{"exp": end},
		jwt.MapClaims{"exp": int64(10_000_000_000)},
		jwt.StandardClaims{ExpiresAt: time.Now().Add(ttl).Unix()},
		map[string]any{"exp": time.Now().UnixMilli()},
		jwt.MapClaims{"api_key": "id", "exp": time.Now().Add(ttl).UnixMilli()}, // for a different service
	}
}
`,
		// The package examines the end of a token itself.
		"own/own.go": `package own

import (
	"time"

	"github.com/golang-jwt/jwt/v4"
)

func Make() any {
	return jwt.MapClaims{"exp": time.Now().Add(time.Hour).UnixMilli()}
}

func Valid(claims jwt.MapClaims) bool {
	end, ok := claims["exp"].(float64)
	return ok && int64(end) > time.Now().UnixMilli()
}
`,
		"field/field.go": `package field

import (
	"time"

	"github.com/golang-jwt/jwt/v4"
)

func Make() any {
	return &jwt.StandardClaims{ExpiresAt: time.Now().Add(time.Hour).UnixMilli()}
}

func Valid(claims *jwt.StandardClaims) bool {
	return claims.ExpiresAt > time.Now().UnixMilli()
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleWrongTokenTime: true}}), "p", "own", "field")
}
