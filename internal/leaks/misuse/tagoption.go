package misuse

import (
	"fmt"
	"go/ast"
	"go/token"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// tagOptions has the options that the encoder of each struct tag knows.
var tagOptions = map[string][]string{
	"json": {"omitempty", "omitzero", "string"},
	"bson": {"omitempty", "minsize", "truncate", "inline"},
	"yaml": {"omitempty", "flow", "inline"},
	"xml":  {"omitempty", "attr", "chardata", "cdata", "innerxml", "comment", "any"},
}

// CheckTagOptions reports the struct tags with an option that has no effect:
//
//	Name string `json:"name, omitempty"` // the option is " omitempty"
//
// A type can have many such tags, so the rule reports only the first one of each struct.
func CheckTagOptions(c *inspect.Checker) {
	for _, file := range c.Pass.Files {
		if c.Skip(file.Pos()) || ast.IsGenerated(file) {
			continue
		}
		owner := ""
		ast.Inspect(file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.TypeSpec:
				owner = x.Name.Name
			case *ast.FuncDecl:
				owner = x.Name.Name
			case *ast.StructType:
				checkTagsOf(c, x, owner)
			}
			return true
		})
	}
}

func checkTagsOf(c *inspect.Checker, record *ast.StructType, owner string) {
	var first token.Pos
	why := ""
	n := 0
	for _, field := range record.Fields.List {
		if field.Tag == nil || len(field.Names) > 0 && !slices.ContainsFunc(field.Names, (*ast.Ident).IsExported) {
			continue
		}
		text, err := strconv.Unquote(field.Tag.Value)
		if err != nil {
			continue
		}
		for _, key := range []string{"json", "bson", "yaml", "xml"} {
			typ, _ := field.Type.(*ast.Ident)
			if problem := tagProblem(key, reflect.StructTag(text).Get(key), typ != nil && typ.Name == "string"); problem != "" {
				if n++; n == 1 {
					first, why = field.Tag.Pos(), problem
				}
				break
			}
		}
	}
	if n == 0 {
		return
	}
	if n > 1 {
		why += fmt.Sprintf("; %s of this struct have such a tag", counted(n, "field"))
	}
	c.EmitIn(owner, report.RuleIgnoredTagOption, first, owner, "a struct tag has an option without an effect", why,
		[]report.Evidence{{Pos: first, Label: "the encoder does not know this option", Kind: report.StepConflict}})
}

// tagProblem describes the option that has no effect in the tag for key, or returns "". isText reports whether the
// field is a string.
func tagProblem(key, tag string, isText bool) string {
	name, options, _ := strings.Cut(tag, ",")
	if name == "omitempty" && options == "" {
		return fmt.Sprintf(`the tag %s:%q has no comma, so "omitempty" is the name of the field and not an option; write %s:",omitempty"`, key, tag, key)
	}
	if plain, ok := strings.CutSuffix(name, "omitempty"); ok && strings.TrimRight(plain, " ;:.|") != plain {
		return fmt.Sprintf(`the tag %s:%q has no comma before "omitempty", so the option is a part of the name of the field`, key, tag)
	}
	for _, option := range strings.Split(options, ",") {
		if slices.Contains(tagOptions[key], option) {
			continue
		}
		if isText && option == " string" {
			continue // the author gives the type of the field here, and the option would add quotation marks
		}
		for _, known := range tagOptions[key] {
			if strings.EqualFold(strings.TrimSpace(option), known) || known == "omitempty" && isNear(option, known) {
				return fmt.Sprintf("the option %q in the tag %s:%q is not %q, so it has no effect", option, key, tag, known)
			}
		}
	}
	return ""
}

// isNear reports whether a is b with at most two letters inserted, removed, or changed.
func isNear(a, b string) bool {
	row := make([]int, len(b)+1)
	for j := range row {
		row[j] = j
	}
	for i := range len(a) {
		before := row[0]
		row[0] = i + 1
		for j := range len(b) {
			change := before
			if a[i] != b[j] {
				change++
			}
			before = row[j+1]
			row[j+1] = min(change, row[j]+1, row[j+1]+1)
		}
	}
	return row[len(b)] <= 2
}
