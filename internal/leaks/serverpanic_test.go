package leaks_test

import (
	"strings"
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
		"zero": `
func Auth(c *fiber.Ctx) error {
	limit, _ := strconv.Atoi(c.Query("limit"))
	return c.SendString(strconv.Itoa(100 / limit))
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
	app.Listen(":3000") // want "the handler at web/web.go:.* panics if"
}
`,
			}), "p")
		})
	}
}

func handlersFile(handlers string) string {
	return `package web

import (
	"strconv"
	"strings"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

var _, _ = strings.Split, strconv.Atoi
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

// grpcFiles has the packages for a server of gRPC.
var grpcFiles = map[string]string{
	"google.golang.org/grpc/grpc.go": `package grpc

import (
	"context"
	"net"
)

type Server struct{}
type ServerOption interface{}
type UnaryServerInfo struct{}
type UnaryHandler func(ctx context.Context, req any) (any, error)

func NewServer(opts ...ServerOption) *Server  { return &Server{} }
func (s *Server) Serve(l net.Listener) error { return nil }
`,
	"google.golang.org/grpc/metadata/metadata.go": `package metadata

import "context"

type MD map[string][]string

func (md MD) Get(key string) []string                                    { return nil }
func FromIncomingContext(ctx context.Context) (MD, bool)               { return nil, false }
func ValueFromIncomingContext(ctx context.Context, key string) []string { return nil }
`,
	"github.com/grpc-ecosystem/go-grpc-middleware/recovery/recovery.go": `package recovery

func Interceptor() any { return nil }
`,
	"p/pb/pb.go": `package pb

type UnimplementedUsersServer struct{}

type Address struct{ City string }

func (*Address) ProtoMessage()     {}
func (a *Address) GetCity() string { return "" }

type User struct {
	Name    string
	Address *Address
}

func (*User) ProtoMessage()           {}
func (u *User) GetName() string       { return "" }
func (u *User) GetAddress() *Address { return nil }

type Request struct {
	User  *User
	Limit *int32
	Users []*User
	Address *Address
}

func (r *Request) GetOrDefaultUser() *User { return &User{} }

func (*Request) ProtoMessage()      {}
func (r *Request) GetUser() *User { return nil }

type Reply struct{ Name string }

func (*Reply) ProtoMessage() {}
`,
}

func TestRequestStopsServerGRPC(t *testing.T) {
	t.Parallel()
	const (
		handler = "func (s *Users) Add(ctx context.Context, req *pb.Request) (*pb.Reply, error) {\n"
		end     = "\n}\n"
		reply   = "\n\treturn &pb.Reply{Name: name}, nil" + end
	)
	for name, tc := range map[string]struct {
		code, imports string
		want          string
	}{
		"field":           {code: handler + "name := req.User.Name" + reply, want: "field User"},
		"getter":          {code: handler + "name := req.GetUser().Address.City" + reply, want: "field User"},
		"optional":        {code: handler + "name := fmt.Sprint(*req.Limit)" + reply, want: "field Limit"},
		"index":           {code: handler + "md, _ := metadata.FromIncomingContext(ctx)\nname := md[\"tenant\"][0]" + reply, want: "no value for tenant"},
		"get":             {code: handler + "md, ok := metadata.FromIncomingContext(ctx)\nif !ok {\nreturn nil, nil\n}\nname := md.Get(\"Tenant\")[0]" + reply, want: "no value for tenant"},
		"value":           {code: handler + "name := metadata.ValueFromIncomingContext(ctx, \"tenant\")[0]" + reply, want: "no value for tenant"},
		"other field":     {code: handler + "if req.Limit == nil {\nreturn nil, nil\n}\nname := req.User.Name" + reply, want: "field User"},
		"later":           {code: handler + "name := req.User.Name\nif err := s.check(req); err != nil {\nreturn nil, err\n}" + reply + "func (s *Users) check(req *pb.Request) error { return nil }", want: "field User"},
		"nil later":       {code: handler + "name := req.User.Name\nif req.User == nil {\nreturn nil, nil\n}" + reply, want: "field User"},
		"length later":    {code: handler + "md, _ := metadata.FromIncomingContext(ctx)\nname := md[\"tenant\"][0]\nif len(md[\"tenant\"]) == 0 {\nreturn nil, nil\n}" + reply, want: "no value for tenant"},
		"other owner":     {code: handler + "if req.User == nil {\nreturn nil, nil\n}\nreq.Address = &pb.Address{}\nname := req.User.Address.City" + reply, want: "field User.Address"},
		"other recovers":  {code: handler + "name := req.User.Name" + reply + "func (s *Users) Safe(ctx context.Context, req *pb.Request) (*pb.Reply, error) {\ndefer func() { recover() }()\nreturn nil, nil\n}", want: "field User"},
		"other handler":   {code: handler + "md, _ := metadata.FromIncomingContext(ctx)\nname := md[\"tenant\"][0]" + reply + "func (s *Users) Get(ctx context.Context, req *pb.Request) (*pb.Reply, error) {\nmd, _ := metadata.FromIncomingContext(ctx)\nif len(md[\"tenant\"]) == 0 {\nreturn nil, nil\n}\nreturn nil, nil\n}", want: "no value for tenant"},
		"list of errors":  {code: handler + "if len(check(req)) > 0 {\nreturn nil, nil\n}\nname := req.User.Name" + reply + "func check(req *pb.Request) []string { return nil }"},
		"metadata helper": {code: handler + "md, _ := metadata.FromIncomingContext(ctx)\nif !hasTenant(md) {\nreturn nil, nil\n}\nname := md[\"tenant\"][0]" + reply + "func hasTenant(md metadata.MD) bool { return len(md) > 0 }"},
		"own method":      {code: handler + "name := req.GetOrDefaultUser().Name" + reply},
		"getters":         {code: handler + "name := req.GetUser().GetAddress().GetCity()" + reply},
		"nil":             {code: handler + "if req.User == nil {\nreturn nil, nil\n}\nname := req.User.Name" + reply},
		"nil getter":      {code: handler + "if req.GetUser() == nil {\nreturn nil, nil\n}\nname := req.User.Name" + reply},
		"set":             {code: handler + "req.User = &pb.User{}\nname := req.User.Name" + reply},
		"validated":       {code: handler + "if err := s.check(req); err != nil {\nreturn nil, err\n}\nname := req.User.Name" + reply + "func (s *Users) check(req *pb.Request) error { return nil }"},
		"elements":        {code: handler + "name := \"\"\nfor _, user := range req.Users {\nname += user.Name\n}" + reply},
		"length":          {code: handler + "md, _ := metadata.FromIncomingContext(ctx)\nif len(md[\"tenant\"]) == 0 {\nreturn nil, nil\n}\nname := md[\"tenant\"][0]" + reply},
		"exists":          {code: handler + "md, _ := metadata.FromIncomingContext(ctx)\ntenant, ok := md[\"tenant\"]\nif !ok {\nreturn nil, nil\n}\nname := tenant[0]" + reply},
		"always sent":     {code: handler + "md, _ := metadata.FromIncomingContext(ctx)\nname := md[\":authority\"][0]" + reply},
		"no server":       {code: "func help(ctx context.Context, req *pb.Request) string { return req.User.Name }"},
		"recovery":        {code: handler + "name := req.User.Name" + reply, imports: `_ "github.com/grpc-ecosystem/go-grpc-middleware/recovery"`},
		"own recovery":    {code: handler + "name := req.User.Name" + reply + "func guard(ctx context.Context, req any, info *grpc.UnaryServerInfo, next grpc.UnaryHandler) (reply any, err error) {\ndefer func() {\nif recover() != nil {\nerr = context.Canceled\n}\n}()\nreturn next(ctx, req)\n}"},
		"in interceptor":  {code: handler + "md, _ := metadata.FromIncomingContext(ctx)\nname := md[\"tenant\"][0]" + reply + "func auth(ctx context.Context, req any, info *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {\nmd, _ := metadata.FromIncomingContext(ctx)\nif len(md.Get(\"tenant\")) == 0 {\nreturn nil, context.Canceled\n}\nreturn next(ctx, req)\n}"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			files := map[string]string{
				"p/users/users.go": `package users

import (
	"context"
	"fmt"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"p/pb"
	` + tc.imports + `
)

var (
	_ = fmt.Sprint
	_ metadata.MD
	_ grpc.Server
)

type Users struct{ pb.UnimplementedUsersServer }

` + tc.code + "\n",
				"p/p.go": `package p

import (
	"net"

	"google.golang.org/grpc"
	"p/users"
)

func run(l net.Listener) {
	_ = users.Users{}
	server := grpc.NewServer()
	server.Serve(l)WANT
}
`,
			}
			want := ""
			if tc.want != "" {
				want = ` // want "` + tc.want + `. gRPC does not recover"`
			}
			files["p/p.go"] = strings.Replace(files["p/p.go"], "WANT", want, 1)
			for name, text := range grpcFiles {
				files[name] = text
			}
			runFiles(t, report.RuleRequestStopsServer, files, "p")
		})
	}
}
