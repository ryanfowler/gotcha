package security

import (
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// writesValues matches the functions that write their arguments to the output or to the log of the program.
	writesValues = engine.NewFuncSet(map[string]string{
		"fmt": "Print Printf Println",
		"log (*log.Logger) github.com/sirupsen/logrus (*github.com/sirupsen/logrus.Logger) (*github.com/sirupsen/logrus.Entry)": "Print* Fatal* Panic* Debug* Info* Warn* Error* Trace*",
		"log/slog (*log/slog.Logger)":          "Debug* Info* Warn* Error* Log",
		"(*go.uber.org/zap.SugaredLogger)":     "Debug* Info* Warn* Error* Fatal* Panic*",
		"(github.com/labstack/echo/v*.Logger)": "Print* Debug* Info* Warn* Error*",
		"github.com/gofiber/fiber/v2/log":      "Trace* Debug* Info* Warn* Error*",
	})
	// passwordFlow follows a password from a request to a message.
	passwordFlow = requestFlow{gives: givesRequestText, builds: engine.NewFuncSet(map[string]string{"fmt": "Sprint Sprintf Sprintln"})}
	// namesPassword has the parts of the names of a password, and otherOfPassword those of different values, in small letters.
	namesPassword   = inspect.Words("password passwd pwd")
	otherOfPassword = inspect.Words("hash token policy expir hint reset length strength")
)

// CheckPasswordLogs reports the passwords of requests that the program writes to its log:
//
//	c.ShouldBindJSON(&req)
//	log.Println(req.Email, req.Password)
//	log.Printf("%+v", req)
func CheckPasswordLogs(c *inspect.Checker) {
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		if !writesValues.Has(name) || isForTests(c, fn, call.Pos()) {
			return
		}
		args := inspect.ArgsOf(&call.Call)
		for i, arg := range args {
			if printsOnlyType(args, i) {
				continue
			}
			if source := passwordFlow.source(arg, 0); source != nil && isPasswordText(source) && !changesPassword(source) {
				reportPasswordLog(c, fn, call, source.Pos(), requestTextName(source))
				return
			}
			if name := printedPassword(arg, call); name != "" {
				reportPasswordLog(c, fn, call, arg.Pos(), "the field "+name+" of the request")
				return
			}
		}
	})
}

// printsOnlyType reports whether the format before the argument with this index selects only its type or address, as in
// log.Printf("%T", req).
func printsOnlyType(args []ssa.Value, index int) bool {
	for i, arg := range args[:index] {
		format, ok := inspect.StringConst(arg)
		if !ok {
			continue
		}
		verbs := inspect.FormatVerbs(format)
		at := index - i - 1
		return at < len(verbs) && (verbs[at].Letter == 'T' || verbs[at].Letter == 'p')
	}
	return false
}

func reportPasswordLog(c *inspect.Checker, fn *ssa.Function, call *ssa.Call, from token.Pos, what string) {
	evidence := []report.Evidence{{Pos: call.Pos(), Label: "the code writes the password to the log here", Kind: report.StepConflict}}
	if from.IsValid() && from != call.Pos() {
		evidence = slices.Insert(evidence, 0, report.Evidence{Pos: from, Label: "the password comes from the request here"})
	}
	c.Emit(fn, report.RulePasswordInLog, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the log contains the password of a person",
		"the message contains "+what+", so each person who can read the log knows the password; omit it from the message", evidence)
}

// isPasswordText reports whether source, a text of a request, is a password.
func isPasswordText(source ssa.Value) bool {
	if load, ok := source.(*ssa.UnOp); ok {
		field, ok := engine.FieldVar(load.X.(*ssa.FieldAddr))
		return ok && isPasswordName(field.Name())
	}
	return isPasswordName(constantKey(source.(*ssa.Call)))
}

// isPasswordName reports whether name is that of a password, and not of a hash or of a token for a new password.
func isPasswordName(name string) bool {
	name = strings.ToLower(name)
	return containsAny(name, namesPassword) && !containsAny(name, otherOfPassword)
}

// printedPassword returns the name of the field with a password, if v is a struct, or a pointer to it, that a function
// filled from a request before the call print, and the code does not change the password.
func printedPassword(v ssa.Value, print *ssa.Call) string {
	v = engine.Origin(v)
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		v = load.X
	}
	variable, ok := v.(*ssa.Alloc)
	if !ok {
		return ""
	}
	kind := variable.Type().Underlying().(*types.Pointer).Elem()
	object, ok := kind.Underlying().(*types.Struct)
	if !ok || selectsOutput(kind) || !isFilledBefore(variable, print) {
		return ""
	}
	for i := range object.NumFields() {
		field := object.Field(i)
		if isPasswordName(field.Name()) && types.Identical(field.Type(), types.Typ[types.String]) && !storesField(variable, i) {
			return field.Name()
		}
	}
	return ""
}

// selectsOutput reports whether the type has a method that selects the text for a log.
func selectsOutput(t types.Type) bool {
	return slices.ContainsFunc([]string{"String", "Format", "GoString", "LogValue", "Error"}, func(name string) bool {
		object, _, _ := types.LookupFieldOrMethod(t, true, nil, name)
		_, ok := object.(*types.Func)
		return ok
	})
}

// isFilledBefore reports whether a function always fills variable from a request before the instruction at runs.
func isFilledBefore(variable *ssa.Alloc, at ssa.Instruction) bool {
	return slices.ContainsFunc(*variable.Referrers(), func(ref ssa.Instruction) bool {
		wrapped, ok := ref.(*ssa.MakeInterface)
		return ok && slices.ContainsFunc(*wrapped.Referrers(), func(ref ssa.Instruction) bool {
			fill, ok := ref.(*ssa.Call)
			return ok && fillsStruct(fill) && engine.Dominates(fill, at)
		})
	})
}

// storesField reports whether the code stores a value in the field with this index of the struct variable, or in the
// complete struct.
func storesField(variable *ssa.Alloc, index int) bool {
	return slices.ContainsFunc(*variable.Referrers(), func(ref ssa.Instruction) bool {
		if store, ok := ref.(*ssa.Store); ok {
			return store.Addr == ssa.Value(variable) && !inspect.IsConst(store.Val)
		}
		addr, ok := ref.(*ssa.FieldAddr)
		return ok && addr.Field == index && slices.ContainsFunc(*addr.Referrers(), func(ref ssa.Instruction) bool {
			store, ok := ref.(*ssa.Store)
			return ok && store.Addr == ssa.Value(addr)
		})
	})
}
