package security

import (
	"fmt"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// ldapPackages has the paths of the package ldap without the version.
var ldapPackages = []string{"github.com/go-ldap/ldap", "gopkg.in/ldap.v"}

var (
	// makesSearch matches the function that makes a search in a directory. Its argument searchFilter is the filter.
	makesSearch = engine.NewFuncSet(map[string]string{"github.com/go-ldap/ldap/v* gopkg.in/ldap.v2 gopkg.in/ldap.v3": "NewSearchRequest"})
	// onlyUsesName matches the functions that get a name or a filter, and do not examine it.
	onlyUsesName = engine.NewFuncSet(map[string]string{
		"github.com/go-ldap/ldap/v* gopkg.in/ldap.v2 gopkg.in/ldap.v3":                                                             "New*",
		"(*github.com/go-ldap/ldap/v*.Conn) (github.com/go-ldap/ldap/v*.Client) (*gopkg.in/ldap.v2.Conn) (*gopkg.in/ldap.v3.Conn)": "*",
	})
)

const searchFilter = 6

var ldapSink = textSink{
	place: facts.InLDAPFilter,
	flow: requestFlow{
		gives: givesRequestText,
		builds: engine.NewFuncSet(map[string]string{
			"strings": "TrimSpace TrimPrefix TrimSuffix ToLower ToUpper Replace ReplaceAll",
			"fmt":     "Sprintf",
		}),
		uses: func(_ *ssa.Call, name string, _ ssa.Value) bool {
			return onlyUsesName.Has(name) || name == "errors.New"
		},
	},
	packages: ldapPackages,
	inCall: func(_ *textUses, flow requestFlow, call *ssa.Call, _ string) []ssa.Value {
		if !makesSearch.HasFunc(engine.CalleeOf(&call.Call)) || len(call.Call.Args) <= searchFilter {
			return nil
		}
		return sourcesOf(flow, call.Call.Args[searchFilter])
	},
	inArgument: func(flow requestFlow, call *ssa.Call, param int) []ssa.Value {
		return sourcesOf(flow, argumentOf(call, param))
	},
}

// CheckLDAPFilters reports the filters of a search in a directory that contain a text of a request:
//
//	ldap.NewSearchRequest(base, scope, deref, 0, 0, false, "(uid="+r.FormValue("name")+")", nil, nil)
//
// The text "*" then matches each person, and ")(" adds a condition. The rule is silent if the code possibly examines or
// changes the text.
func CheckLDAPFilters(c *inspect.Checker) {
	eachPlaced(c, &ldapSink, func(fn *ssa.Function, call *ssa.Call, text placedText) {
		why, label := "the filter contains "+requestTextName(text.source), "the text becomes a part of the filter here"
		if text.inside {
			callee := engine.CalleeOf(&call.Call).Name()
			why = fmt.Sprintf("%s puts %s into the filter at %s", callee, requestTextName(text.source), text.at)
			label = callee + " puts the text into a filter"
		}
		c.Emit(fn, report.RuleRequestInLDAP, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"a client can change this LDAP filter",
			why+", so a client can match other entries of the directory with \"*\" or add conditions; give the text to ldap.EscapeFilter first",
			[]report.Evidence{
				{Pos: text.source.Pos(), Label: "the text of the request comes from here"},
				{Pos: call.Pos(), Label: label, Kind: report.StepConflict},
			})
	})
}
