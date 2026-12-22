package report

import (
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"slices"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis"
)

func TestRuleImpacts(t *testing.T) {
	for _, rule := range Rules {
		i := RuleImpact(rule.ID)
		if !slices.Contains(Consequences, i.Consequence) {
			t.Errorf("%s has the consequence %q", rule.ID, i.Consequence)
		}
		if i.Trigger == "" {
			t.Errorf("%s has no trigger", rule.ID)
		}
		if proven := i.Confidence == ConfidenceProven; proven != (len(i.Assumptions) == 0) {
			t.Errorf("%s is %s with %d assumptions", rule.ID, i.Confidence, len(i.Assumptions))
		}
		if rule.Selection != ByDefault && i.Confidence == ConfidenceProven {
			t.Errorf("%s can report correct code, and thus cannot be proven", rule.ID)
		}
	}
	if len(ruleImpacts) != len(Rules) {
		t.Errorf("%d impacts for %d rules", len(ruleImpacts), len(Rules))
	}
}

func TestExposure(t *testing.T) {
	const src = `package main

import "net/http"

func main() { run() }
func run() { /*command*/ }
func init() { register() }
func register() { /*startup*/ http.HandleFunc("/", serve) }
func serve(w http.ResponseWriter, r *http.Request) { store() }
func store() { /*request-handler*/ }
func Start() { go loop(); go func() { /*library*/ }() }
func loop() { step() }
func step() { /*background*/ }
func Lit() { http.HandleFunc("/x", func(http.ResponseWriter, *http.Request) { /*request-handler*/ }) }
func unused() { /*library*/ }
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "p.go", src, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}}
	conf := types.Config{Importer: importer.ForCompiler(fset, "source", nil)}
	pkg, err := conf.Check("main", fset, []*ast.File{file}, info)
	if err != nil {
		t.Fatal(err)
	}
	pass := &analysis.Pass{Fset: fset, Files: []*ast.File{file}, Pkg: pkg, TypesInfo: info}
	for _, group := range file.Comments {
		want := strings.Trim(group.Text(), "/* \n")
		if got := exposure(pass, []token.Pos{group.Pos()}); got != want {
			t.Errorf("%s: exposure %q, want %q", fset.Position(group.Pos()), got, want)
		}
	}
}

func TestRaceConsequence(t *testing.T) {
	str, num := types.Typ[types.String], types.Typ[types.Int]
	for _, c := range []struct {
		typ  types.Type
		want string
	}{
		{num, ConsequenceWrong},
		{types.NewPointer(num), ConsequenceWrong},
		{types.NewMap(str, num), ConsequenceWrong},
		{str, ConsequenceCorruption},
		{types.NewSlice(num), ConsequenceCorruption},
		{types.NewInterfaceType(nil, nil), ConsequenceCorruption},
	} {
		if got := RaceConsequence(c.typ); got != c.want {
			t.Errorf("%s: %s, want %s", c.typ, got, c.want)
		}
	}
	if Worse(ConsequenceLeak, ConsequenceCrash) != ConsequenceCrash || Worse("", ConsequenceLeak) != ConsequenceLeak || Worse(ConsequenceCrash, "") != ConsequenceCrash {
		t.Error("Worse does not return the more severe consequence")
	}
}
