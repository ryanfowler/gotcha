package reach

import (
	"go/constant"
	"go/types"
	"net/http"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
)

// settings finds the settings that the functions of a package make.
type settings struct {
	usesHTTP bool            // only a package that imports net/http can have the constants for SameSite
	found    []claim.Setting // sorted
}

func newSettings(pkg *types.Package) *settings {
	return &settings{usesHTTP: slices.ContainsFunc(pkg.Imports(), func(imported *types.Package) bool { return imported.Path() == "net/http" })}
}

// examine adds the settings that fn makes. fn can be nil.
func (s *settings) examine(fn *ssa.Function) {
	if fn == nil {
		return
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if copiesFiberTexts(instr) {
				s.add(claim.FiberCopies)
			}
			if s.usesHTTP {
				s.examineSameSite(instr)
			}
			switch x := instr.(type) {
			case *ssa.Store:
				s.examineFiberCookie(x)
			case *ssa.Alloc:
				if replacesSessionOptions(x) {
					s.add(claim.SameSiteCookies)
				}
			case *ssa.Call:
				if makesCrossSiteSessions(x) {
					s.add(claim.CrossSiteSessions)
				}
			}
		}
	}
}

func (s *settings) add(setting claim.Setting) {
	if index, known := slices.BinarySearch(s.found, setting); !known {
		s.found = slices.Insert(s.found, index, setting)
	}
}

// fiberCookies has the types of the cookies and the sessions of fiber.
var fiberCookies = []string{
	"*github.com/gofiber/fiber.Cookie", "*github.com/gofiber/fiber/v2.Cookie", "*github.com/gofiber/fiber/v3.Cookie",
	"*github.com/gofiber/fiber/v2/middleware/session.Config", "*github.com/gofiber/fiber/v3/middleware/session.Config",
}

// examineFiberCookie adds the setting that store gives to a cookie or a session of fiber, for which SameSite is a text.
func (s *settings) examineFiberCookie(store *ssa.Store) {
	value, ok := store.Val.(*ssa.Const)
	if !ok || value.Value == nil || value.Value.Kind() != constant.String {
		return
	}
	address, ok := store.Addr.(*ssa.FieldAddr)
	if !ok {
		return
	}
	if !slices.ContainsFunc(fiberCookies, func(name string) bool { return engine.TypeIs(address.X.Type(), name) }) {
		return
	}
	if field, ok := engine.FieldVar(address); !ok || field.Name() != "SameSite" && field.Name() != "CookieSameSite" {
		return
	}
	switch strings.ToLower(constant.StringVal(value.Value)) {
	case "lax", "strict":
		s.add(claim.SameSiteCookies)
	case "none":
		s.add(claim.CrossSiteCookies)
		s.add(claim.CrossSiteSessions)
	}
}

// examineSameSite adds the settings for the constants SameSiteLaxMode, SameSiteStrictMode, and SameSiteNoneMode that instr
// uses. A comparison with one of them does not count, because a function that writes any cookie has one.
func (s *settings) examineSameSite(instr ssa.Instruction) {
	if _, compares := instr.(*ssa.BinOp); compares {
		return
	}
	var operands [8]*ssa.Value
	for _, operand := range instr.Operands(operands[:0]) {
		if operand == nil {
			continue
		}
		value, ok := (*operand).(*ssa.Const)
		if !ok || value.Value == nil || !engine.TypeIs(value.Type(), "net/http.SameSite") {
			continue
		}
		switch http.SameSite(value.Int64()) {
		case http.SameSiteLaxMode, http.SameSiteStrictMode:
			s.add(claim.SameSiteCookies)
		case http.SameSiteNoneMode:
			s.add(claim.CrossSiteCookies)
			s.add(claim.CrossSiteSessions)
		}
	}
}

// replacesSessionOptions reports whether made has new options for the cookies of gorilla/sessions, without the value None
// for SameSite. A copy of other options does not count, and options that remove a cookie also do not count.
func replacesSessionOptions(made *ssa.Alloc) bool {
	if !engine.PointsTo(made.Type(), "github.com/gorilla/sessions.Options", "github.com/gin-contrib/sessions.Options") {
		return false
	}
	for _, ref := range *made.Referrers() {
		if store, ok := ref.(*ssa.Store); ok && store.Addr == made {
			return false
		}
		address, ok := ref.(*ssa.FieldAddr)
		if !ok {
			continue
		}
		field, ok := engine.FieldVar(address)
		if !ok {
			continue
		}
		for _, use := range *address.Referrers() {
			store, ok := use.(*ssa.Store)
			if !ok {
				continue
			}
			value, ok := store.Val.(*ssa.Const)
			if !ok || value.Value == nil {
				continue
			}
			if field.Name() == "SameSite" && http.SameSite(value.Int64()) == http.SameSiteNoneMode || field.Name() == "MaxAge" && value.Int64() < 0 {
				return false
			}
		}
	}
	return true
}

// makesCrossSiteSessions reports whether call makes a store whose cookies have the value None for SameSite. This is the
// default of NewCookieStore since the version 1.3 of gorilla/sessions. The field Partitioned shows the version 1.4.
func makesCrossSiteSessions(call *ssa.Call) bool {
	callee := engine.CalleeOf(&call.Call)
	if callee == nil || callee.Pkg() == nil {
		return false
	}
	sessions := callee.Pkg()
	switch {
	case sessions.Path() == "github.com/gorilla/sessions" && callee.Name() == "NewCookieStore":
	case sessions.Path() == "github.com/gin-contrib/sessions/cookie" && callee.Name() == "NewStore":
		if sessions = importOf(sessions, "github.com/gorilla/sessions"); sessions == nil {
			return false
		}
	default:
		return false
	}
	options := sessions.Scope().Lookup("Options")
	if options == nil {
		return false
	}
	fields, ok := options.Type().Underlying().(*types.Struct)
	if !ok {
		return false
	}
	for field := range fields.Fields() {
		if field.Name() == "Partitioned" {
			return true
		}
	}
	return false
}

// importOf returns the package with this path that pkg imports, also through one other package, or nil.
func importOf(pkg *types.Package, path string) *types.Package {
	for _, imported := range pkg.Imports() {
		if imported.Path() == path {
			return imported
		}
		for _, indirect := range imported.Imports() {
			if indirect.Path() == path {
				return indirect
			}
		}
	}
	return nil
}

// fiberConfigs has the types of the configuration of fiber.
var fiberConfigs = []string{"*github.com/gofiber/fiber.Settings", "*github.com/gofiber/fiber/v2.Config", "*github.com/gofiber/fiber/v3.Config"}

// copiesFiberTexts reports whether instr sets the field Immutable of the configuration of fiber. A value that is not
// constant can be true.
func copiesFiberTexts(instr ssa.Instruction) bool {
	store, ok := instr.(*ssa.Store)
	if !ok {
		return false
	}
	address, ok := store.Addr.(*ssa.FieldAddr)
	if !ok || !slices.ContainsFunc(fiberConfigs, func(name string) bool { return engine.TypeIs(address.X.Type(), name) }) {
		return false
	}
	if field, ok := engine.FieldVar(address); !ok || field.Name() != "Immutable" {
		return false
	}
	value, ok := store.Val.(*ssa.Const)
	return !ok || value.Value != nil && constant.BoolVal(value.Value)
}
