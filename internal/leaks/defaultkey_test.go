package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestDefaultTokenKey checks the constants that replace a missing setting for a key.
func TestDefaultTokenKey(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"a/a.go": `package a

import (
	"os"
)

var key = []byte(getEnv("JWT_SECRET", "secret-1")) // want "if the setting JWT_SECRET is missing"

func getEnv(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

type config struct{ Secret, URL string }

func Load() config {
	return config{
		Secret: getEnv("SESSION_SECRET", "secret-2"), // want "if the setting SESSION_SECRET is missing"
		URL:    getEnv("DATABASE_URL", "localhost"),
	}
}

func Variable() []byte {
	secret := os.Getenv("JWT_KEY") // want "if the setting JWT_KEY is missing"
	if secret == "" {
		secret = "secret-3"
	}
	return []byte(secret)
}

func Return() string {
	if secret := os.Getenv("TOKEN_SECRET"); secret != "" {
		return secret
	}
	return "secret-4" // want "if the setting TOKEN_SECRET is missing"
}

func Found() string {
	secret, ok := os.LookupEnv("REFRESH_TOKEN_SECRET")
	if !ok {
		return "secret-5" // want "if the setting REFRESH_TOKEN_SECRET is missing"
	}
	return secret
}

func Other(user, header string) bool { return len(user) < 32 || header == "secret" }

var global []byte

func Init() {
	global = []byte(os.Getenv("ACCESS_SECRET"))
	if len(global) == 0 {
		global = []byte("secret-6") // want "if the setting ACCESS_SECRET is missing"
	}
}
`,
		"gooda/gooda.go": `package gooda

import (
	"os"
)

func getEnv(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

type config struct{ A, B, C, D, E string }

func Load() config {
	return config{
		A: getEnv("JWT_SECRET", ""),
		B: getEnv("JWT_SECRET_FILE", "/run/secrets/jwt"),
		C: getEnv("OAUTH_CLIENT_SECRET", "secret"),
		D: getEnv("AWS_SECRET_KEY", "secret"),
		E: getEnv("JWT_ISSUER", "example"),
	}
}

func Mode() string {
	secret := os.Getenv("JWT_SECRET")
	if secret == "" {
		if os.Getenv("APP_ENV") == "production" {
			panic("no key")
		}
		secret = "secret"
	}
	return secret
}

func Error() (string, string) {
	secret := os.Getenv("TOKEN_SECRET")
	if secret == "" {
		return "", "TOKEN_SECRET is missing"
	}
	return secret, ""
}

func Failure() (string, bool) {
	secret := os.Getenv("TOKEN_SECRET")
	if secret == "" {
		return "missing", false
	}
	return secret, true
}

func bindEnv(name, env string)                   {}
func requireEnv(name, message string) string     { return os.Getenv(name) }

func Other() {
	bindEnv("jwt.secret", "JWT_SECRET")
	os.Setenv("JWT_SECRET", "secret")
	requireEnv("JWT_SECRET", "select a key")
	getEnv("COOKIE_KEY", "session_id")
	getEnv("REDIS_SESSION_KEY", "sess:")
}

func Message() string {
	secret, message := os.Getenv("SESSION_SECRET"), ""
	if secret == "" {
		message = "no key"
	}
	return secret + message
}
`,
		"goodb/goodb.go": `package goodb

import (
	"strings"
)

func setting(name, fallback string) string { return fallback }

func envOr(name, fallback string) string { return fallback }

func Load() string {
	secret := envOr("JWT_SECRET", "change-me-now")
	if strings.Contains(secret, "change-me") {
		panic("select a key")
	}
	return secret
}
`,
		"tags/tags.go": `package tags

type Config struct {
	A string "env:\"JWT_SECRET\" envDefault:\"my-secret\""      // want "if the setting JWT_SECRET is missing"
	B string "env:\"TOKEN_SECRET\" env-default:\"my-secret\""   // want "if the setting TOKEN_SECRET is missing"
	C string "envconfig:\"JWT_KEY\" default:\"my-secret\""      // want "if the setting JWT_KEY is missing"
	D string "env:\"SESSION_SECRET, default=my-secret\""        // want "if the setting SESSION_SECRET is missing"
	E string "env:\"JWT_SECRET,required\""
	F string "env:\"JWT_SECRET\" envDefault:\"\""
	G string "env:\"JWT_SECRET\" envDefault:\"short\" validate:\"required,min=32\""
	J string "env:\"JWT_SECRET\" envDefault:\"short\" binding:\"min=32\""
	K string "env:\"JWT_SECRET\" envDefault:\"changeme\" validate:\"ne=changeme\""
	L string "env:\"JWT_SECRET\" envDefault:\"my-secret\" validate:\"nefield=A\"" // want "if the setting JWT_SECRET is missing"
	H string "env:\"GITHUB_CLIENT_SECRET\" envDefault:\"none\""
	I string "env:\"JWT_TTL\" envDefault:\"24h\""
}
`,
		"goodtags/goodtags.go": `package goodtags

type Config struct {
	Secret string "env:\"JWT_SECRET\" envDefault:\"my-secret\""
}

func (c Config) Validate() bool { return c.Secret != "my-secret" }
`,
		"goodc/goodc.go": `package goodc

import (
	"os"
)

func envOr(name, fallback string) string { return fallback }

func Load() string {
	secret := envOr("JWT_SECRET", "short")
	if len(secret) < 32 {
		os.Exit(1)
	}
	return secret
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleDefaultTokenKey: true}}), "a", "gooda", "goodb", "goodc", "tags", "goodtags")
}
