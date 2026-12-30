package security

import (
	"go/token"
	"go/types"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/leaks/textflow"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// writesValues matches the functions that write their arguments to the output or to the log of the program.
	writesValues = engine.NewFuncSet(map[string]string{
		"fmt": "Print Printf Println",
		"log (*log.Logger) github.com/sirupsen/logrus (*github.com/sirupsen/logrus.Logger) (*github.com/sirupsen/logrus.Entry)": "Print* Fatal* Panic* Debug* Info* Warn* Error* Trace*",
		"log/slog (*log/slog.Logger)":          "Debug* Info* Warn* Error* Log",
		"(*go.uber.org/zap.Logger)":            "Debug Info Warn Error Fatal Panic",
		"(*go.uber.org/zap.SugaredLogger)":     "Debug* Info* Warn* Error* Fatal* Panic*",
		"(github.com/labstack/echo/v*.Logger)": "Print* Debug* Info* Warn* Error*",
		"github.com/gofiber/fiber/v2/log":      "Trace* Debug* Info* Warn* Error*",
	})
	// makesField matches the functions that make a field of a message from its name and its value.
	makesField = engine.NewFuncSet(map[string]string{"log/slog go.uber.org/zap": "String Any"})
	// passwordFlow follows a password from a request to a message.
	passwordFlow = requestFlow{gives: givesRequestText, builds: engine.NewFuncSet(map[string]string{"fmt": "Sprint Sprintf Sprintln"})}
	// namesPassword has the parts of the names of a password, and otherOfPassword those of different values, in small letters.
	namesPassword   = inspect.Words("password passwd pwd")
	otherOfPassword = inspect.Words("hash token policy expir hint reset length strength digest salt crypt cipher mask")
)

// CheckPasswordLogs reports the passwords of requests that the program writes to its log:
//
//	c.ShouldBindJSON(&req)
//	log.Println(req.Email, req.Password)
//	log.Printf("%+v", req)
func CheckPasswordLogs(c *inspect.Checker) {
	c.EachCallIn(func(fn *ssa.Function, call *ssa.Call, name string) {
		if isForTests(c, fn, call.Pos()) {
			return
		}
		for _, arg := range writtenValues(call, name) {
			if source := passwordFlow.source(arg, 0); source != nil && isPasswordText(source) && !changesPassword(source) {
				reportPasswordLog(c, fn, call, source.Pos(), requestTextName(source))
				return
			}
			if name := printedPassword(arg, call); name != "" {
				reportPasswordLog(c, fn, call, arg.Pos(), "the field "+name+" of the request")
				return
			}
		}
	}, writesValues)
}

// writtenValues returns the values that call, a function with this name of writesValues, writes. It omits a value of which
// the format selects only the type or the address, as in log.Printf("%T", req).
func writtenValues(call *ssa.Call, name string) []ssa.Value {
	args := argsAfterReceiver(call)
	format := ""
	if strings.HasSuffix(name, "f") && len(args) > 0 {
		format, _ = inspect.StringConst(args[0])
	}
	verbs := inspect.FormatVerbs(format)
	var values []ssa.Value
	for i, arg := range args {
		if i > 0 && i <= len(verbs) && (verbs[i-1].Letter == 'T' || verbs[i-1].Letter == 'p') {
			continue
		}
		if field, ok := engine.Origin(arg).(*ssa.Call); ok && makesField.HasFunc(engine.CalleeOf(&field.Call)) {
			arg = inspect.ArgsOf(&field.Call)[1]
		}
		values = append(values, arg)
	}
	return values
}

// argsAfterReceiver returns the arguments of call without the receiver of a method.
func argsAfterReceiver(call *ssa.Call) []ssa.Value {
	args := inspect.ArgsOf(&call.Call)
	if !call.Call.IsInvoke() && call.Call.Signature().Recv() != nil {
		return args[1:]
	}
	return args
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
	key, _ := inspect.StringConst(argsAfterReceiver(source.(*ssa.Call))[0])
	return isPasswordName(key)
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
	hidden := selectsOutput(v.Type(), print)
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		v = load.X
	}
	variable, ok := v.(*ssa.Alloc)
	if !ok {
		return ""
	}
	object, ok := variable.Type().Underlying().(*types.Pointer).Elem().Underlying().(*types.Struct)
	if !ok || hidden || !isFilledBefore(variable, print) {
		return ""
	}
	for i := range object.NumFields() {
		field := object.Field(i)
		if isPasswordName(field.Name()) && types.Identical(field.Type(), types.Typ[types.String]) &&
			!textflow.IsSetByOther(reflect.StructTag(object.Tag(i))) && !storesFieldBefore(variable, i, print) {
			return field.Name()
		}
	}
	return ""
}

// selectsOutput reports whether a value of type t has a method that selects its text for the call print. Only slog uses
// the method LogValue.
func selectsOutput(t types.Type, print *ssa.Call) bool {
	methods := types.NewMethodSet(t)
	return methods.Lookup(nil, "String") != nil || methods.Lookup(nil, "Error") != nil || methods.Lookup(nil, "Format") != nil ||
		methods.Lookup(nil, "LogValue") != nil && strings.Contains(inspect.CalleeName(print), "log/slog")
}

// isFilledBefore reports whether a function always fills variable from a request before the instruction at runs.
func isFilledBefore(variable *ssa.Alloc, at ssa.Instruction) bool {
	return slices.ContainsFunc(*variable.Referrers(), func(ref ssa.Instruction) bool {
		wrapped, ok := ref.(*ssa.MakeInterface)
		return ok && slices.ContainsFunc(*wrapped.Referrers(), func(ref ssa.Instruction) bool {
			fill, ok := ref.(*ssa.Call)
			return ok && inspect.FillsFromRequest(fill) && engine.Dominates(fill, at)
		})
	})
}

// storesFieldBefore reports whether the code can store a value in the field with this index of the struct variable, or in
// the complete struct, before the instruction at.
func storesFieldBefore(variable *ssa.Alloc, index int, at ssa.Instruction) bool {
	return slices.ContainsFunc(*variable.Referrers(), func(ref ssa.Instruction) bool {
		if store, ok := ref.(*ssa.Store); ok {
			return store.Addr == ssa.Value(variable) && !inspect.IsConst(store.Val) && inspect.CanFollow(store, at)
		}
		addr, ok := ref.(*ssa.FieldAddr)
		return ok && addr.Field == index && slices.ContainsFunc(*addr.Referrers(), func(ref ssa.Instruction) bool {
			store, ok := ref.(*ssa.Store)
			return ok && store.Addr == ssa.Value(addr) && inspect.CanFollow(store, at)
		})
	})
}
