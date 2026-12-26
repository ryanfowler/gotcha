package integration

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestReusedRequestTextSetting tests a handler in a different package than the configuration of fiber.
func TestReusedRequestTextSetting(t *testing.T) {
	for _, tc := range []struct {
		name, variable, argument string // the package variable config, and the argument of fiber.New
		found                    int
	}{
		{name: "no configuration", variable: "0", found: 1},
		{name: "false", variable: "0", argument: "fiber.Config{Immutable: false}", found: 1},
		{name: "true", variable: "0", argument: "fiber.Config{Immutable: true}"},
		{name: "variable", variable: "fiber.Config{Immutable: true}", argument: "config"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clitest.Module(t, map[string]string{
				"go.mod":       "module example.com/demo\n\ngo 1.24\n\nrequire github.com/gofiber/fiber/v2 v2.0.0\n\nreplace github.com/gofiber/fiber/v2 => ./fiber\n",
				"fiber/go.mod": "module github.com/gofiber/fiber/v2\n\ngo 1.24\n",
				"fiber/fiber.go": `package fiber

type App struct{}
type Ctx struct{}
type Config struct{ Immutable bool }

func New(config ...Config) *App                               { return &App{} }
func (a *App) Get(path string, handler func(*Ctx) error)     {}
func (c *Ctx) Params(key string, defaults ...string) string { return "" }
`,
				"web/web.go": `package web

import "github.com/gofiber/fiber/v2"

var counts = map[string]int{}

func Count(c *fiber.Ctx) error {
	counts[c.Params("id")]++
	return nil
}
`,
				"main.go": `package main

import (
	"github.com/gofiber/fiber/v2"

	"example.com/demo/web"
)

var config = ` + tc.variable + `

func main() {
	app := fiber.New(` + tc.argument + `)
	app.Get("/:id", web.Count)
}
`,
			})
			rep := clitest.JSONReport(t, "--enable="+report.RuleReusedRequestText, "./...")
			if len(rep.Findings) != tc.found {
				t.Errorf("got %d findings, want %d:\n%+v", len(rep.Findings), tc.found, rep.Findings)
			}
		})
	}
}
