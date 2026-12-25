package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// fiberFiles has the packages that the tests of request-stops-server use.
var fiberFiles = map[string]string{
	"github.com/gofiber/fiber/v2/fiber.go": `package fiber

type Ctx struct{}
type Handler = func(*Ctx) error
type App struct{}

func New() *App                                          { return &App{} }
func (a *App) Use(args ...any) *App                      { return a }
func (a *App) Get(path string, handlers ...Handler) *App { return a }
func (a *App) Listen(addr string) error                  { return nil }

func (c *Ctx) Get(key string, defaults ...string) string     { return "" }
func (c *Ctx) Params(key string, defaults ...string) string  { return "" }
func (c *Ctx) Query(key string, defaults ...string) string   { return "" }
func (c *Ctx) Cookies(key string, defaults ...string) string { return "" }
func (c *Ctx) BodyParser(out any) error                      { return nil }
func (c *Ctx) Body() []byte                                  { return nil }
func (c *Ctx) SendString(s string) error                     { return nil }
func (c *Ctx) SendStatus(status int) error                   { return nil }
func (c *Ctx) Next() error                                   { return nil }
`,
	"github.com/gofiber/fiber/v2/middleware/recover/recover.go": `package recover

import "github.com/gofiber/fiber/v2"

func New() fiber.Handler { return nil }
`,
	"github.com/gofiber/contrib/jwt/jwt.go": `package jwtware

import "github.com/gofiber/fiber/v2"

func New() fiber.Handler { return nil }
`,
	"github.com/google/uuid/uuid.go": `package uuid

type UUID [16]byte

func MustParse(s string) UUID       { return UUID{} }
func Parse(s string) (UUID, error) { return UUID{}, nil }
`,
}

func withFiber(files map[string]string) map[string]string {
	all := map[string]string{}
	for _, set := range []map[string]string{fiberFiles, files} {
		for name, text := range set {
			all[name] = text
		}
	}
	return all
}

func TestRequestStopsServer(t *testing.T) {
	t.Parallel()
	for name, handlers := range map[string]string{
		"header": `
func Auth(c *fiber.Ctx) error {
	token := strings.Split(c.Get("Authorization"), " ")[1]
	if token == "" {
		return c.SendStatus(401)
	}
	return c.Next()
}`,
		"empty": `
func Auth(c *fiber.Ctx) error {
	header := c.Get("Authorization")
	if header == "" {
		return c.SendStatus(401)
	}
	_ = strings.Split(header, " ")[1]
	return c.Next()
}`,
		"helper": `
func token(c *fiber.Ctx) string { return strings.Split(c.Get("Authorization"), " ")[1] }

func Auth(c *fiber.Ctx) error { return c.SendString(token(c)) }`,
		"uuid": `
func Auth(c *fiber.Ctx) error {
	_ = c.Params("id") + "-"
	_ = uuid.MustParse(c.Params("id"))
	return c.SendString(c.Params("id"))
}`,
		"other length": `
func Auth(c *fiber.Ctx) error {
	if len(strings.Split(c.Query("tags"), ",")) > 5 {
		return c.SendStatus(400)
	}
	_ = strings.Split(c.Get("X-Token"), " ")[1]
	return c.Next()
}`,
		"goroutine recovers": `
func Auth(c *fiber.Ctx) error {
	go func() {
		defer func() { recover() }()
	}()
	_ = uuid.MustParse(c.Params("id"))
	return nil
}`,
		"body": `
func Auth(c *fiber.Ctx) error {
	var body map[string]any
	if err := c.BodyParser(&body); err != nil {
		return err
	}
	return c.SendString(body["name"].(string))
}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			runFiles(t, report.RuleRequestStopsServer, withFiber(map[string]string{
				"p/web/web.go": handlersFile(handlers),
				"p/p.go": `package p

import (
	"github.com/gofiber/fiber/v2"
	"p/web"
)

func run() {
	app := fiber.New()
	app.Get("/:id", web.Auth)
	app.Listen(":3000") // want "the handler at web.go:.* panics if"
}
`,
			}), "p")
		})
	}
}

func handlersFile(handlers string) string {
	return `package web

import (
	"strings"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

var _ = strings.Split
var _ uuid.UUID
` + handlers
}

func TestRequestStopsServerSilent(t *testing.T) {
	t.Parallel()
	for name, handlers := range map[string]string{
		"length": `
func Auth(c *fiber.Ctx) error {
	parts := strings.Split(c.Get("Authorization"), " ")
	if len(parts) != 2 {
		return c.SendStatus(401)
	}
	_ = parts[1]
	return c.Next()
}`,
		"prefix": `
func Auth(c *fiber.Ctx) error {
	header := c.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer ") {
		return c.SendStatus(401)
	}
	_ = strings.Split(header, " ")[1]
	return c.Next()
}`,
		"last": `
func Auth(c *fiber.Ctx) error { return c.SendString(strings.Split(c.Get("Authorization"), " ")[1]) }`,
		"first": `
func Auth(c *fiber.Ctx) error { return c.SendString(strings.Split(c.Query("sort"), ",")[0]) }`,
		"uuid": `
func Auth(c *fiber.Ctx) error {
	if _, err := uuid.Parse(c.Params("id")); err != nil {
		return err
	}
	_ = uuid.MustParse(c.Params("id"))
	return nil
}`,
		"earlier": `
func check(token string) error { return nil }

func Auth(c *fiber.Ctx) error { return nil }

func routes(app *fiber.App) {
	app.Use(func(c *fiber.Ctx) error {
		if err := check(c.Get("Authorization")); err != nil {
			return err
		}
		return c.Next()
	})
	app.Use(func(c *fiber.Ctx) error {
		_ = strings.Split(c.Get("Authorization"), " ")[1]
		return c.Next()
	})
}`,
		"validator": `
func validate(c *fiber.Ctx, name string) []string {
	if _, err := uuid.Parse(c.Params(name)); err != nil {
		return []string{err.Error()}
	}
	return nil
}

func Auth(c *fiber.Ctx) error {
	if errors := validate(c, "id"); len(errors) > 0 {
		return c.SendStatus(422)
	}
	_ = uuid.MustParse(c.Params("id"))
	return nil
}`,
		"body": `
func Auth(c *fiber.Ctx) error {
	var body map[string]any
	if err := c.BodyParser(&body); err != nil {
		return err
	}
	if body["name"] == nil {
		return c.SendStatus(400)
	}
	if _, ok := body["mail"].(string); !ok {
		return c.SendStatus(400)
	}
	return c.SendString(body["name"].(string) + body["mail"].(string))
}`,
		"default": `
func Auth(c *fiber.Ctx) error {
	var body map[string]any
	if err := c.BodyParser(&body); err != nil {
		return err
	}
	body["name"] = "unknown"
	return c.SendString(body["name"].(string))
}`,
		"checked type": `
func isText(v any) bool { return false }

func Auth(c *fiber.Ctx) error {
	var body map[string]any
	if err := c.BodyParser(&body); err != nil {
		return err
	}
	if !isText(body["name"]) {
		return c.SendStatus(400)
	}
	return c.SendString(body["name"].(string))
}`,
		"deferred": `
func handlePanic() { recover() }

func Auth(c *fiber.Ctx) error {
	_ = uuid.MustParse(c.Params("id"))
	return nil
}

func Recover(c *fiber.Ctx) error {
	defer handlePanic()
	return c.Next()
}`,
		"recovers": `
func Auth(c *fiber.Ctx) error {
	_ = uuid.MustParse(c.Params("id"))
	return nil
}

func Recover(c *fiber.Ctx) error {
	defer func() { recover() }()
	return c.Next()
}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			runFiles(t, report.RuleRequestStopsServer, withFiber(map[string]string{
				"p/web/web.go": handlersFile(handlers),
				"p/p.go": `package p

import (
	"github.com/gofiber/fiber/v2"
	"p/web"
)

func run() {
	app := fiber.New()
	app.Get("/:id", web.Auth)
	app.Listen(":3000")
}
`,
			}), "p")
		})
	}
	const auth = `
func Auth(c *fiber.Ctx) error {
	_ = strings.Split(c.Get("Authorization"), " ")[1]
	return c.Next()
}`
	for name, middleware := range map[string]string{
		"middleware": `recover "github.com/gofiber/fiber/v2/middleware/recover"`,
		"login":      `recover "github.com/gofiber/contrib/jwt"`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			runFiles(t, report.RuleRequestStopsServer, withFiber(map[string]string{
				"p/web/web.go": handlersFile(auth),
				"p/p.go": `package p

import (
	"github.com/gofiber/fiber/v2"
	` + middleware + `
	"p/web"
)

func run() {
	app := fiber.New()
	app.Use(recover.New())
	app.Get("/:id", web.Auth)
	app.Listen(":3000")
}
`,
			}), "p")
		})
	}
}
