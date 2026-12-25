package driver

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"reflect"
	"slices"
	"testing"

	"golang.org/x/tools/go/analysis"

	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/locks"
	"github.com/ryanfowler/gotcha/internal/suite"
)

// suiteFacts returns the types of all facts of the analyzers.
func suiteFacts(t *testing.T) map[reflect.Type]bool {
	t.Helper()
	s, err := suite.New(suite.Config{Enable: []string{suite.AllRules}, Locks: locks.DefaultConfig()})
	if err != nil {
		t.Fatal(err)
	}
	all := make(map[reflect.Type]bool)
	for a := range newActions(slices.Concat(s.Analyzers, s.DepAnalyzers)) {
		for _, f := range a.FactTypes {
			all[reflect.TypeOf(f)] = true
		}
	}
	return all
}

// fill gives a value that is not zero to v and to all its parts.
func fill(t *testing.T, v reflect.Value) {
	t.Helper()
	switch v.Kind() {
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(3)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(3)
	case reflect.String:
		v.SetString("text")
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 2, 2))
		fill(t, v.Index(0))
		fill(t, v.Index(1))
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(t, v.Elem())
	case reflect.Struct:
		for i := range v.NumField() {
			fill(t, v.Field(i))
		}
	default:
		t.Fatalf("fill does not know the kind %s", v.Kind())
	}
}

func TestCopyFact(t *testing.T) {
	all := suiteFacts(t)
	if len(all) == 0 || !all[reflect.TypeFor[*facts.TextUses]()] {
		t.Fatalf("the suite has only these facts: %v", all)
	}
	for typ := range all {
		t.Run(typ.Elem().Name(), func(t *testing.T) {
			filled := func() analysis.Fact {
				v := reflect.New(typ.Elem())
				fill(t, v.Elem())
				return v.Interface().(analysis.Fact)
			}
			src, want := filled(), filled()
			dst := reflect.New(typ.Elem()).Interface().(analysis.Fact)
			if !copyKnownFact(dst, src) {
				t.Errorf("copyKnownFact does not know %s", typ)
			}
			if !reflect.DeepEqual(dst, want) {
				t.Errorf("copy = %+v, want %+v", dst, want)
			}
			// A new value in the copy, also over an old one, must not change the original.
			copyFact(dst, reflect.New(typ.Elem()).Interface().(analysis.Fact))
			if !reflect.DeepEqual(src, want) {
				t.Errorf("the original changed to %+v", src)
			}
		})
	}
}

type otherFact struct{ List []int }

func (*otherFact) AFact() {}

func TestCopyFactOfOtherType(t *testing.T) {
	src, dst := &otherFact{[]int{1, 2}}, new(otherFact)
	if copyKnownFact(dst, src) {
		t.Error("copyKnownFact knows the type of a test")
	}
	if copyFact(dst, src); !reflect.DeepEqual(dst, src) {
		t.Errorf("copy = %v, want %v", dst, src)
	}
}

// Facts from the disk must have the names of their objects, so that an import of one
// fact does not look for all the objects of the package.
func TestDecodedFactsHaveNames(t *testing.T) {
	const src = `package p
type T struct{}
func (T) Method() {}
func Func() {}
func Other() {}
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "p.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg, err := new(types.Config).Check("example.com/p", fset, []*ast.File{file}, nil)
	if err != nil {
		t.Fatal(err)
	}
	method := types.NewMethodSet(pkg.Scope().Lookup("T").Type()).At(0).Obj()
	registerAnalyzerFacts([]*analysis.Analyzer{{Name: "names", FactTypes: []analysis.Fact{new(facts.Helper), new(facts.NoWait)}}})

	own := newFactSet(pkg, nil)
	own.exportObjectFact(method, &facts.Helper{Resource: "Method"})
	own.exportObjectFact(pkg.Scope().Lookup("Func"), &facts.Helper{Resource: "Func"})
	own.exportObjectFact(pkg.Scope().Lookup("Other"), &facts.Helper{Resource: "Other"})
	own.exportPackageFact(&facts.NoWait{Funcs: []string{"Func"}})
	exported := own.exportOwn()
	data, err := exported.encodeGob(pkg.Path())
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeGobFacts(pkg.Path(), data)
	if err != nil {
		t.Fatal(err)
	}
	if !decoded.hasNames {
		t.Error("the decoded facts have no names")
	}
	if !reflect.DeepEqual(decoded, exported) {
		t.Errorf("decoded = %+v, want %+v", decoded, exported)
	}

	importer := newFactSet(types.NewPackage("example.com/q", "q"), map[*types.Package]*pkgFacts{pkg: decoded})
	got := new(facts.Helper)
	if !importer.importObjectFact(method, got) || got.Resource != "Method" {
		t.Errorf("the fact of the method is %v", got)
	}
	if len(importer.resolvedObj) != 1 || len(importer.resolvedAll) != 0 {
		t.Errorf("the import of one fact found the objects of %d facts", len(importer.resolvedObj))
	}
	if !importer.importPackageFact(pkg, new(facts.NoWait)) {
		t.Error("the fact of the package is missing")
	}
}
