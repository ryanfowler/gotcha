package security

import (
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

const ldapPackages = "github.com/go-ldap/ldap/v* gopkg.in/ldap.v2 gopkg.in/ldap.v3"

// searchFilter is the index of the filter in the arguments of ldap.NewSearchRequest.
const searchFilter = 6

var (
	makesSearch = engine.NewFuncSet(map[string]string{ldapPackages: "NewSearchRequest"})
	// getsLDAPName matches the functions that get a name or a filter, and do not examine it. Bind examines a name if it
	// is before the search: a login with this name and the password is then correct.
	getsLDAPName = engine.NewFuncSet(map[string]string{
		ldapPackages: "New*",
		"(*github.com/go-ldap/ldap/v*.Conn) (github.com/go-ldap/ldap/v*.Client) (*gopkg.in/ldap.v2.Conn) (*gopkg.in/ldap.v3.Conn)": "Search*",
	})
	replacesText = engine.NewFuncSet(map[string]string{"strings": "Replace ReplaceAll"})
	// namesLDAPUser matches the names of parameters and fields with the name that a person gives for a login or a search.
	namesLDAPUser = inspect.NameWords{Contains: inspect.Words("username loginname emailaddr"), Is: inspect.Words("user login uid userid email mail upn")}
	// namesLaterSearch matches the names of functions that read the groups or the attributes of a person. The program normally
	// calls them after a login with the name.
	namesLaterSearch = inspect.NameWords{Contains: inspect.Words("group attribute role member")}
	// namesSettings matches the names of types with the settings of a program.
	namesSettings = inspect.NameWords{Contains: inspect.Words("conf setting option env")}
	// namesSafeText matches the names of texts and functions that tell about a check or a change of the text.
	namesSafeText = inspect.NameWords{Contains: inspect.Words("escap safe sanit clean quot valid check match verif normal")}
)

// ldapFlow follows the name of a person into a filter.
var ldapFlow = requestFlow{
	isText: isPersonName,
	builds: engine.NewFuncSet(map[string]string{
		"strings": "TrimSpace TrimPrefix TrimSuffix ToLower ToUpper",
		"fmt":     "Sprintf",
	}),
	uses: func(call *ssa.Call, name string, arg ssa.Value) bool {
		return getsLDAPName.Has(name) || name == "errors.New" || replacesText.Has(name) && arg == call.Call.Args[2] && arg != call.Call.Args[0]
	},
}

// isPersonName reports whether v is a text of a request, or a parameter or a field with the name of a person.
func isPersonName(v ssa.Value) bool {
	name := ""
	switch x := v.(type) {
	case *ssa.Call:
		return givesRequestText.HasFunc(engine.CalleeOf(&x.Call)) && !inspect.ReadsParsedText(x)
	case *ssa.Parameter:
		name = x.Name()
	case *ssa.UnOp:
		if addr, ok := x.X.(*ssa.FieldAddr); ok {
			// A field UID normally has a value of the directory.
			if field, ok := engine.FieldVar(addr); ok && !hasSettings(addr.X) && !strings.EqualFold(field.Name(), "uid") {
				name = field.Name()
			}
		}
	}
	return inspect.IsString(v.Type()) && namesLDAPUser.Matches(name) && !namesSafeText.Matches(name)
}

// hasSettings reports whether the struct v has the settings of the program, such as the user of its own login: its type has a
// name such as Config, or it is the receiver of the method.
func hasSettings(v ssa.Value) bool {
	param, ok := engine.Origin(v).(*ssa.Parameter)
	return ok && param.Parent().Signature.Recv() != nil && param == param.Parent().Params[0] || namesSettings.Matches(inspect.TypeName(v.Type()))
}

// examinesName reports whether the code possibly examines name, or a different value that reads the same text.
func examinesName(flow requestFlow, name ssa.Value) bool {
	switch x := name.(type) {
	case *ssa.Call:
		return flow.examines(x)
	case *ssa.UnOp:
		addr := x.X.(*ssa.FieldAddr)
		return engine.AnyInstr(x.Parent(), func(instr ssa.Instruction) bool {
			load, ok := instr.(*ssa.UnOp)
			if !ok {
				return false
			}
			other, ok := load.X.(*ssa.FieldAddr)
			return ok && other.Field == addr.Field && inspect.SameOrigin(other.X, addr.X) && flow.examinesText(load, 0)
		})
	}
	return flow.examinesText(name, 0)
}

// CheckLDAPFilters reports a search in a directory if its filter contains the name of a person without a change:
//
//	func (d *Directory) Login(username, password string) error {
//		request := ldap.NewSearchRequest(base, scope, deref, 0, 0, false, "(uid="+username+")", nil, nil)
//
// The text "*" then matches each person, and ")(" adds a condition. The rule is silent if the code possibly examines or
// changes the name, also if only one function of the package that gives it does so. It is also silent for a function that
// reads the groups of a person.
func CheckLDAPFilters(c *inspect.Checker) {
	c.EachCallIn(func(fn *ssa.Function, call *ssa.Call, _ string) {
		if len(call.Call.Args) <= searchFilter || namesLaterSearch.Matches(engine.Frame(fn).Name()) || isForTests(c, fn, call.Pos()) {
			return
		}
		flow := ldapFlow
		flow.at = call
		for _, name := range filterNames(flow, call.Call.Args[searchFilter]) {
			if examinesName(flow, name) || callerExamines(c, name) {
				continue
			}
			c.Emit(fn, report.RuleUnescapedLDAP, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
				"a name can change this LDAP filter",
				"the filter contains "+personName(name)+" without ldap.EscapeFilter, so a client can match other entries of the directory with \"*\" or add conditions; use ldap.EscapeFilter",
				[]report.Evidence{
					{Pos: name.Pos(), Label: "the name comes from here"},
					{Pos: call.Pos(), Label: "the name becomes a part of the filter here", Kind: report.StepConflict},
				})
			return
		}
	}, makesSearch)
}

// personName returns the words for name in a message.
func personName(name ssa.Value) string {
	switch x := name.(type) {
	case *ssa.Parameter:
		return "the parameter " + x.Name()
	case *ssa.UnOp:
		field, _ := engine.FieldVar(x.X.(*ssa.FieldAddr))
		return "the field " + field.Name()
	}
	return requestTextName(name)
}

// filterNames returns the names of persons that are a value in filter, as in "(uid=" + name + ")". It does not return a name
// that selects the attribute, as in "(" + name + "=x)".
func filterNames(flow requestFlow, filter ssa.Value) (names []ssa.Value) {
	if call, ok := engine.Origin(filter).(*ssa.Call); ok {
		args := inspect.ArgsOf(&call.Call)
		switch {
		case replacesText.HasFunc(engine.CalleeOf(&call.Call)): // strings.ReplaceAll(filter, "%s", name)
			if flow.render(args[2], &names) == clientText {
				return names
			}
			return filterNames(flow, args[0])
		case inspect.CalleeName(call) == "fmt.Sprintf" && !inspect.IsConst(args[0]): // the format is a setting of the program
			for _, arg := range args[1:] {
				flow.render(arg, &names)
			}
			return names
		}
	}
	var sources []ssa.Value
	text := flow.render(filter, &sources)
	if strings.Count(text, clientText) != len(sources) {
		return nil // a constant contains the same character
	}
	for i, before := range strings.SplitAfter(text, clientText)[:len(sources)] {
		// The text before a value ends with "(uid=", or with "(uid=" and a different part of the value.
		if last := strings.LastIndexAny(before, "=()"); last >= 0 && before[last] == '=' {
			names = append(names, sources[i])
		}
	}
	return names
}

// callerExamines reports whether a function of the package gives the parameter name, and its text is constant or a function
// possibly made it safe.
func callerExamines(c *inspect.Checker, name ssa.Value) bool {
	param, ok := name.(*ssa.Parameter)
	if !ok {
		return false
	}
	index := slices.Index(param.Parent().Params, param)
	return slices.ContainsFunc(c.Prog.Funcs, func(fn *ssa.Function) bool {
		return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			call, ok := instr.(*ssa.Call)
			return ok && call.Call.StaticCallee() == param.Parent() && isSafeText(call.Call.Args[index])
		})
	})
}

// isSafeText reports whether text is constant, or comes from a function that possibly made it safe, or whether the code gives
// it to a function with a name such as validateName.
func isSafeText(text ssa.Value) bool {
	text = engine.Origin(text)
	if inspect.IsConst(text) || isSafeCall(text) {
		return true
	}
	return text.Referrers() != nil && slices.ContainsFunc(*text.Referrers(), func(ref ssa.Instruction) bool {
		call, ok := ref.(*ssa.Call)
		return ok && isSafeCall(call)
	})
}

func isSafeCall(v ssa.Value) bool {
	call, ok := v.(*ssa.Call)
	if !ok {
		return false
	}
	callee := engine.CalleeOf(&call.Call)
	return callee != nil && namesSafeText.Matches(callee.Name())
}
