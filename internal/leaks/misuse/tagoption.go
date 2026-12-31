package misuse

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/tools/go/analysis"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// tagOptions has the options that the encoder of each struct tag knows.
var tagOptions = map[string][]string{
	"json": {"omitempty", "omitzero", "string", "!omitempty"}, // the last one is for github.com/mailru/easyjson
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
	var edits []analysis.TextEdit
	fixable := true // false if a tag is not clear
	for _, field := range record.Fields.List {
		if field.Tag == nil || len(field.Names) > 0 && !slices.ContainsFunc(field.Names, (*ast.Ident).IsExported) {
			continue
		}
		text, err := strconv.Unquote(field.Tag.Value)
		if err != nil {
			continue
		}
		for _, key := range []string{"json", "bson", "yaml", "xml"} {
			tag := reflect.StructTag(text).Get(key)
			if key == "xml" && tag == "omitempty" && givesOwnName(c, field.Type) {
				continue
			}
			if problem := tagProblem(key, tag, isNamedString(field.Type)); problem != "" {
				if n++; n == 1 {
					first, why = field.Tag.Pos(), problem
				}
				fixed, ok := withoutSpaces(field, text, isNumber(c.Pass.TypesInfo.TypeOf(field.Type)))
				if fixable = fixable && ok; fixable {
					edits = append(edits, inspect.Replace(field.Tag, fixed))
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
	// The finding is about all the tags, so the fix must correct all of them.
	var fixes []analysis.SuggestedFix
	if fixable {
		fixes = c.Fix("Remove the space before the option", edits...)
	}
	c.EmitIn(owner, report.RuleIgnoredTagOption, first, owner, "a struct tag has an option without an effect", why,
		[]report.Evidence{{Pos: first, Label: "the encoder does not know this option", Kind: report.StepConflict}}, fixes)
}

// givesOwnName reports whether the elements of a field with the type e have the name in their field XMLName. Package encoding/xml then does
// not use the name in the tag of the field. The code must use XMLName, because the tag gives the name if XMLName is empty.
func givesOwnName(c *inspect.Checker, e ast.Expr) bool {
	t := c.Pass.TypesInfo.TypeOf(e).Underlying()
	if list, ok := t.(*types.Slice); ok {
		t = list.Elem().Underlying()
	}
	record, ok := engine.Deref(t).Underlying().(*types.Struct)
	if !ok {
		return false
	}
	for i := range record.NumFields() {
		if name := record.Field(i); name.Name() == "XMLName" && engine.TypeIs(name.Type(), "encoding/xml.Name") {
			own, _, _ := strings.Cut(reflect.StructTag(record.Tag(i)).Get("xml"), ",")
			for _, used := range c.Pass.TypesInfo.Uses {
				if used == name {
					return own == "" // two different names are an error
				}
			}
		}
	}
	return false
}

func isNamedString(e ast.Expr) bool {
	name, ok := e.(*ast.Ident)
	return ok && name.Name == "string"
}

// isNumber reports whether t is a number, or a pointer to one.
func isNumber(t types.Type) bool {
	if pointer, ok := t.Underlying().(*types.Pointer); ok {
		t = pointer.Elem()
	}
	basic, ok := t.Underlying().(*types.Basic)
	return ok && basic.Info()&(types.IsInteger|types.IsFloat) != 0
}

// harmlessOptions has the options that are correct for each type of a field. An encoder can refuse a type with a
// different option, such as inline, and package encoding/xml refuses some sets of options. The option string of json is
// also here if the field is a number.
var harmlessOptions = map[string][]string{
	"json": {"omitempty", "omitzero"},
	"bson": {"omitempty", "minsize", "truncate"},
	"yaml": {"omitempty", "flow"},
}

// withoutSpaces returns the literal for the tag of field, without the spaces around the options. text is the value of the
// tag. The result is false if this does not correct all the options of the tag.
func withoutSpaces(field *ast.Field, text string, number bool) (string, bool) {
	if field.Tag.Value != "`"+text+"`" || strings.Contains(text, "\n") {
		return "", false
	}
	for _, key := range []string{"json", "bson", "yaml", "xml"} {
		tag := reflect.StructTag(text).Get(key)
		if tagProblem(key, tag, isNamedString(field.Type)) == "" {
			continue
		}
		options := strings.Split(tag, ",")
		for i, option := range options[1:] {
			known := strings.TrimSpace(option)
			if slices.Contains(harmlessOptions[key], known) || key == "json" && known == "string" && number {
				options[i+1] = known
			}
		}
		fixed := strings.Join(options, ",")
		// The text can occur two times, for example in the tag of a key that ends with this key.
		from := key + ":" + strconv.Quote(tag)
		if tagProblem(key, fixed, isNamedString(field.Type)) != "" || strings.Count(text, from) != 1 {
			return "", false
		}
		text = strings.Replace(text, from, key+":"+strconv.Quote(fixed), 1)
	}
	return "`" + text + "`", true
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
