package leaks

import (
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// A browser discards a cookie with SameSite=None that is not secure:
//
//	http.SetCookie(w, &http.Cookie{Name: "session", Value: id, SameSite: http.SameSiteNoneMode})
//
//	c.SetSameSite(http.SameSiteNoneMode)
//	c.SetCookie("session", id, 3600, "/", "", false, true) // gin
//
// The package fasthttp makes such a cookie secure, so the rule does not examine the cookies of fiber.

// sameSiteNone is the value of http.SameSiteNoneMode.
const sameSiteNone = 4

// The methods of gin that select the mode of the next cookies, and that send a cookie.
const (
	ginSetSameSite = "(*github.com/gin-gonic/gin.Context).SetSameSite"
	ginSetCookie   = "(*github.com/gin-gonic/gin.Context).SetCookie"
)

// checkNoneCookies reports the cookies that a browser discards.
func (c *checker) checkNoneCookies() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			if unreachableBlock(b) {
				continue
			}
			for _, instr := range b.Instrs {
				switch x := instr.(type) {
				case *ssa.Alloc:
					if none := c.discardedCookie(x); none != nil {
						c.reportNoneCookie(fn, none, nil)
					}
				case *ssa.Call:
					if none := c.discardedGinCookie(x); none != nil {
						c.reportNoneCookie(fn, none, x)
					}
				}
			}
		}
	}
}

// discardedCookie returns the instruction that sets SameSite=None in the cookie or the options in the variable v. It
// returns nil if different code can make the cookie secure, or can change SameSite.
func (c *checker) discardedCookie(v *ssa.Alloc) ssa.Instruction {
	if !pointsTo(v.Type(), cookieTypes...) {
		return nil
	}
	var cookie insecureCookie
	if !cookie.examine(v) || !cookie.sent {
		return nil
	}
	return cookie.none
}

// An insecureCookie is the result of the examination of a variable with a cookie.
type insecureCookie struct {
	none ssa.Instruction // sets SameSite=None
	sent bool            // the code sends the cookie, or uses the options
}

// examine adds the uses of v. It returns false if the cookie can be secure, can have a different mode, or gets to code that
// can change it.
func (k *insecureCookie) examine(v *ssa.Alloc) bool {
	for _, ref := range *v.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.UnOp:
			if !setsOptions(x) {
				return false
			}
			k.sent = true
		case *ssa.FieldAddr:
			if !k.examineField(x) {
				return false
			}
		case *ssa.Store:
			if x.Addr != v {
				if !isOptionsOfSession(x) {
					return false
				}
				k.sent = true
				continue
			}
			literal := copiedLiteral(x)
			if literal == nil {
				return false
			}
			for _, use := range *literal.Referrers() {
				if field, ok := use.(*ssa.FieldAddr); ok && !k.examineField(field) {
					return false
				}
			}
		case *ssa.Call:
			callee := calleeOf(&x.Call)
			if callee == nil || !sendsCookie(callee) {
				return false
			}
			k.sent = true
		default:
			return false
		}
	}
	return true
}

// examineField adds the values that the code stores in one field. Its result is the same as the result of examine.
func (k *insecureCookie) examineField(addr *ssa.FieldAddr) bool {
	field, ok := engine.FieldVar(addr)
	if !ok {
		return false
	}
	for _, use := range *addr.Referrers() {
		store, ok := use.(*ssa.Store)
		if !ok {
			if _, reads := use.(*ssa.UnOp); reads || field.Name() != "Secure" && field.Name() != "SameSite" {
				continue
			}
			return false // different code gets the address of the field
		}
		switch field.Name() {
		case "Secure":
			if on, known := boolConstVal(store.Val); on || !known {
				return false
			}
		case "SameSite":
			if mode, known := intConst(store.Val); !known || mode != sameSiteNone || k.none != nil {
				return false
			}
			k.none = store
		}
	}
	return true
}

// copiedLiteral returns the literal that store copies to a variable, as in cookie := http.Cookie{...}. It returns nil for a
// different value.
func copiedLiteral(store *ssa.Store) *ssa.Alloc {
	load, ok := store.Val.(*ssa.UnOp)
	if !ok {
		return nil
	}
	literal, _ := load.X.(*ssa.Alloc)
	if literal == nil || literal.Comment != "complit" {
		return nil
	}
	return literal
}

// sendsCookie reports whether fn adds a cookie to an answer, and does not change the cookie. This is http.SetCookie, or a
// method of a web framework such as echo.
func sendsCookie(fn *types.Func) bool {
	return fn.Name() == "SetCookie" && fn.Pkg() != nil && (fn.Pkg().Path() == "net/http" || withoutVersion(fn.Pkg().Path()) == "github.com/labstack/echo")
}

// setsOptions reports whether options is only the argument of the method Options of a store of sessions of gin.
func setsOptions(options *ssa.UnOp) bool {
	for _, ref := range *options.Referrers() {
		call, ok := ref.(*ssa.Call)
		if !ok {
			return false
		}
		callee := calleeOf(&call.Call)
		if callee == nil || callee.Name() != "Options" || callee.Pkg() == nil || !strings.HasPrefix(callee.Pkg().Path(), "github.com/gin-contrib/sessions") {
			return false
		}
	}
	return len(*options.Referrers()) > 0
}

// isOptionsOfSession reports whether store sets the options of a session or a store of sessions of gorilla, and the
// function does not change them later.
func isOptionsOfSession(store *ssa.Store) bool {
	addr, ok := store.Addr.(*ssa.FieldAddr)
	if !ok {
		return false
	}
	field, ok := engine.FieldVar(addr)
	return ok && field.Name() == "Options" && field.Pkg() != nil && field.Pkg().Path() == "github.com/gorilla/sessions" &&
		!setsSecure(store.Parent()) && !givesToProgram(addr.X, "github.com/gorilla/sessions")
}

// givesToProgram reports whether v is an argument of a function that does not belong to the package with the given path.
func givesToProgram(v ssa.Value, path string) bool {
	refs := v.Referrers()
	return refs != nil && slices.ContainsFunc(*refs, func(ref ssa.Instruction) bool {
		call, ok := ref.(ssa.CallInstruction)
		return ok && !belongsTo(call, path)
	})
}

// belongsTo reports whether call calls a function of the package with the given path.
func belongsTo(call ssa.CallInstruction, path string) bool {
	callee := calleeOf(call.Common())
	return callee != nil && callee.Pkg() != nil && callee.Pkg().Path() == path
}

// setsSecure reports whether fn sets the field Secure through the options of a session.
func setsSecure(fn *ssa.Function) bool {
	return anyInstr(fn, func(instr ssa.Instruction) bool {
		store, ok := instr.(*ssa.Store)
		if !ok {
			return false
		}
		addr, ok := store.Addr.(*ssa.FieldAddr)
		if !ok || !pointsTo(addr.X.Type(), cookieTypes...) {
			return false
		}
		_, own := addr.X.(*ssa.Alloc)
		field, ok := engine.FieldVar(addr)
		return ok && !own && field.Name() == "Secure"
	})
}

// discardedGinCookie returns the call that selects SameSite=None for the cookie that call sets.
func (c *checker) discardedGinCookie(call *ssa.Call) ssa.Instruction {
	const secure = 6
	callee := calleeOf(&call.Call)
	if callee == nil || c.fullName(callee) != ginSetCookie || len(call.Call.Args) <= secure {
		return nil
	}
	if on, known := boolConstVal(call.Call.Args[secure]); on || !known {
		return nil
	}
	context := call.Call.Args[0]
	var modes []*ssa.Call // the calls that can select the mode before call
	anyInstr(call.Parent(), func(instr ssa.Instruction) bool {
		mode, ok := instr.(*ssa.Call)
		if !ok {
			return false
		}
		callee := calleeOf(&mode.Call)
		if callee != nil && c.fullName(callee) == ginSetSameSite && len(mode.Call.Args) == 2 && mode.Call.Args[0] == context && canFollow(mode, call) {
			modes = append(modes, mode)
		}
		return false
	})
	for _, last := range modes {
		value, known := intConst(last.Call.Args[1])
		if !known || value != sameSiteNone || !engine.Dominates(last, call) {
			continue
		}
		if slices.ContainsFunc(modes, func(other *ssa.Call) bool { return other != last && !engine.Dominates(other, last) }) {
			continue // a later call selects a different mode, possibly
		}
		if !changesContext(context, last, call) {
			return last
		}
	}
	return nil
}

// changesContext reports whether a function of the program gets the context between the instructions from and to. It can
// select a different mode.
func changesContext(context ssa.Value, from, to ssa.Instruction) bool {
	return slices.ContainsFunc(*context.Referrers(), func(ref ssa.Instruction) bool {
		call, ok := ref.(ssa.CallInstruction)
		return ok && !belongsTo(call, "github.com/gin-gonic/gin") && canFollow(from, call) && canFollow(call, to)
	})
}

// reportNoneCookie reports the instruction none that selects SameSite=None. sent is the call that sends the cookie, or
// nil if the cookie has the two properties.
func (c *checker) reportNoneCookie(fn *ssa.Function, none, sent ssa.Instruction) {
	pos := engine.PosOf(none)
	evidence := []report.Evidence{{Pos: pos, Label: "the code selects SameSite=None here"}}
	if sent != nil {
		pos = sent.Pos()
		evidence = append(evidence, report.Evidence{Pos: pos, Label: "the code sends a cookie that is not secure here"})
	}
	evidence[len(evidence)-1].Kind = report.StepConflict
	c.emit(fn, report.RuleNoneCookie, pos, engine.Frame(fn).RelString(c.pass.Pkg),
		"a browser discards a cookie with SameSite=None that is not secure",
		"the cookie has SameSite=None but not Secure, so a browser discards it; set Secure, or use SameSite=Lax if other sites do not need the cookie", evidence)
}
