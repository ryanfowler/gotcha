package leaks_test

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

const godotenvStub = `package godotenv

func Load(files ...string) error { return nil }
`

// earlyEnv runs the rule on a program with the given files.
func earlyEnv(t *testing.T, files map[string]string, pkgs ...string) {
	t.Helper()
	files["github.com/joho/godotenv/godotenv.go"] = godotenvStub
	files["github.com/joho/godotenv/autoload/autoload.go"] = "package autoload\n\nimport \"github.com/joho/godotenv\"\n\nfunc init() { godotenv.Load() }\n"
	files["github.com/spf13/viper/viper.go"] = `package viper

func ReadInConfig() error              { return nil }
func AutomaticEnv()                    {}
func GetString(key string) string      { return "" }
`
	dir, cleanup, err := analysistest.WriteFiles(files)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleEarlyEnv: true}})
	analyzertest.Run(t, dir, a, pkgs...)
}

// TestEarlyEnv checks the variables of a different package.
func TestEarlyEnv(t *testing.T) {
	t.Parallel()
	earlyEnv(t, map[string]string{
		"env/env.go": `package env

import "os"

func Or(name, other string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return other
}
`,
		"auth/auth.go": `package auth

import (
	"env"
	"os"
	"strings"
)

var Key = []byte(os.Getenv("JWT_SECRET"))

var issuer = env.Or("ISSUER", "me")

var unnamed = os.Getenv("")

var home = os.Getenv("HOME")

var changed = os.Getenv("CHANGED")

func Setup() { changed = strings.ToUpper(os.Getenv("CHANGED")) }

func Sign() string { return issuer + string(Key) + unnamed + home + changed + os.Getenv("LATE") }
`,
		"config/config.go": `package config

import (
	"sync"

	"github.com/joho/godotenv"
)

var once sync.Once

func load() { godotenv.Load() }

func Read() { once.Do(load) }
`,
		"app/main.go": `package main

import (
	"auth"
	"config"
)

func main() {
	config.Read() // want "this code loads the file after Go initialized auth.Key, which reads JWT_SECRET at auth.go:9 .and 1 more."
	config.Read()
	auth.Sign()
}
`,
	}, "app")
}

// TestEarlyEnvOwn checks the variables of the package that loads the file.
func TestEarlyEnvOwn(t *testing.T) {
	t.Parallel()
	earlyEnv(t, map[string]string{
		"db/db.go": `package db

import (
	"os"

	"github.com/joho/godotenv"
)

var dsn = os.Getenv("DSN") // want "Go initializes dsn before the code at db.go:11 loads the file"

func init() { godotenv.Load() }

func DSN() string { return dsn }
`,
		"app/main.go": `package main

import "github.com/spf13/viper"

var port = viper.GetString("port") // want "Go initializes port before the code at main.go:8 loads the file"

func main() {
	if err := viper.ReadInConfig(); err != nil {
		panic(err)
	}
	println(port)
}
`,
	}, "db", "app")
}

// TestEarlyEnvPrepared has programs that can load the file before the variables.
func TestEarlyEnvPrepared(t *testing.T) {
	t.Parallel()
	auth := `package auth

import "os"

var Key = []byte(os.Getenv("JWT_SECRET"))
`
	main := `package main

import (
	"auth"
	_ "config"

	"github.com/joho/godotenv"
)

func main() {
	godotenv.Load()
	println(auth.Key)
}
`
	for name, config := range map[string]string{
		"init":     "package config\n\nimport \"github.com/joho/godotenv\"\n\nfunc init() { godotenv.Load() }\n",
		"variable": "package config\n\nimport \"github.com/joho/godotenv\"\n\nvar err = godotenv.Load()\n",
		"autoload": "package config\n\nimport _ \"github.com/joho/godotenv/autoload\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			earlyEnv(t, map[string]string{"auth/auth.go": auth, "config/config.go": config, "app/main.go": main}, "auth", "config", "app")
		})
	}
	t.Run("same package", func(t *testing.T) {
		t.Parallel()
		earlyEnv(t, map[string]string{"config/config.go": `package config

import (
	"os"

	"github.com/joho/godotenv"
	"github.com/spf13/viper"
)

var loaded = godotenv.Load()

var Key = os.Getenv("KEY")

func load(name string) string {
	godotenv.Load()
	return os.Getenv(name)
}

var Port = load("PORT")

var ready = func() bool { viper.AutomaticEnv(); return true }()

var Name = viper.GetString("name")

func init() {
	godotenv.Load()
	viper.ReadInConfig()
}
`}, "config")
	})
}

// TestEarlyEnvChanged has variables that get the value again after the load.
func TestEarlyEnvChanged(t *testing.T) {
	t.Parallel()
	earlyEnv(t, map[string]string{
		"settings/settings.go": `package settings

import "os"

type Settings struct{ Secret string }

var Secret = os.Getenv("SECRET")

var Pointer = &Settings{Secret: os.Getenv("SECRET")}

var Value = Settings{Secret: os.Getenv("SECRET")}

var Shared = &Settings{Secret: os.Getenv("SECRET")}

func Setup() { Pointer.Secret = os.Getenv("SECRET") }

func (s *Settings) Reload() { s.Secret = os.Getenv("SECRET") }

func Get() *Settings { return Shared }
`,
		"boot/boot.go": `package boot

import (
	"os"

	"github.com/joho/godotenv"
	"settings"
)

func Run() {
	godotenv.Load()
	settings.Secret = os.Getenv("SECRET")
	settings.Setup()
	settings.Value.Reload()
	settings.Get().Reload()
}
`,
		"own/own.go": `package own

import (
	"os"

	"github.com/joho/godotenv"
)

var key = os.Getenv("KEY")

func init() {
	godotenv.Load()
	key = os.Getenv("KEY")
}

func Key() string { return key }
`,
		"app/main.go": `package main

import (
	"boot"
	"settings"
)

func main() {
	boot.Run()
	println(settings.Secret, settings.Pointer.Secret, settings.Value.Secret)
}
`,
	}, "own", "app")
}

// TestEarlyEnvDefault has a function init that only sets a default value, before the load.
func TestEarlyEnvDefault(t *testing.T) {
	t.Parallel()
	earlyEnv(t, map[string]string{
		"auth/auth.go": `package auth

import "os"

type Keys struct{ Secret string }

var keys = &Keys{Secret: os.Getenv("SECRET")}

func init() {
	if keys.Secret == "" {
		keys.Secret = "default"
	}
}

func Secret() string { return keys.Secret }
`,
		"app/main.go": `package main

import (
	"auth"

	"github.com/joho/godotenv"
)

func main() {
	godotenv.Load() // want "Go initialized auth.keys, which reads SECRET"
	println(auth.Secret())
}
`,
	}, "app")
}

// TestEarlyEnvRecursion checks that the search ends for functions that exchange their parameters.
func TestEarlyEnvRecursion(t *testing.T) {
	t.Parallel()
	earlyEnv(t, map[string]string{"loop/loop.go": `package loop

import "os"

func f(a, b string) string { return g(b, a) }

func g(x, y string) string {
	if v := os.Getenv(x); v != "" {
		return v
	}
	return f(x, y)
}
`}, "loop")
}

// TestEarlyEnvMain has reads and changes in package main itself. It uses a module, so the package http is not a part of
// the program.
func TestEarlyEnvMain(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/joho/godotenv/godotenv.go": godotenvStub,
		"github.com/joho/godotenv/go.mod":      "module github.com/joho/godotenv\n",
		"app/main.go": `package main

import (
	"net/http"
	"os"

	"github.com/joho/godotenv"
)

var key = os.Getenv("KEY") // want "Go initializes key before"

var late string

var server = &http.Server{Addr: os.Getenv("ADDR")}

var keys = []string{os.Getenv("KEY")}

var fixed = []byte(os.Getenv("FIXED")) // want "Go initializes fixed before"

func init() {
	if key == "" {
		key = "default"
	}
	late = os.Getenv("LATE") // want "Go initializes late before"
}

func reload() {
	server.Addr = os.Getenv("ADDR")
	keys[0] = os.Getenv("KEY")
}

func show(b []byte) { println(len(b), fixed[0]) }

func main() {
	godotenv.Load()
	reload()
	show(fixed)
	println(key, late, server.Addr, keys[0])
}
`})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	module := "module example.com\n\ngo 1.21\n\nrequire github.com/joho/godotenv v1.0.0\n\nreplace github.com/joho/godotenv => ./src/github.com/joho/godotenv\n"
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(module), 0o644); err != nil {
		t.Fatal(err)
	}
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleEarlyEnv: true}})
	analyzertest.Run(t, dir, a, "./src/app")
}
