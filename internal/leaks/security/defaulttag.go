package security

import (
	"go/ast"
	"reflect"
	"strconv"
	"strings"

	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// checkDefaultTags reports the struct tags that give the key of tokens a constant if the setting is missing:
//
//	Secret string `env:"JWT_SECRET" envDefault:"my-secret"`
func checkDefaultTags(c *inspect.Checker) {
	for _, file := range c.Pass.Files {
		if c.Skip(file.Pos()) || isForTests(c, nil, file.Pos()) {
			continue
		}
		owner := ""
		ast.Inspect(file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.TypeSpec:
				owner = x.Name.Name
			case *ast.FuncDecl:
				owner = x.Name.Name
			case *ast.Field:
				if x.Tag == nil {
					return true
				}
				name, key := defaultInTag(x.Tag.Value)
				if !isTokenKey(name) || key == "" || refusesKey(c.Prog.Funcs, nil, name, key) {
					return true
				}
				c.EmitIn(owner, report.RuleDefaultTokenKey, x.Tag.Pos(), owner, defaultKeyTitle, defaultKeyMessage(name),
					[]report.Evidence{{Pos: x.Tag.Pos(), Label: "the tag gives the key a constant here", Kind: report.StepConflict}}, nil)
			}
			return true
		})
	}
}

// defaultInTag returns the name of the setting that a package such as caarlos0/env, cleanenv, or envconfig reads for a
// field with this tag, and the constant that it uses if the setting is missing. It returns no constant if a validator
// refuses it.
func defaultInTag(literal string) (name, key string) {
	text, err := strconv.Unquote(literal)
	if err != nil {
		return "", ""
	}
	tag := reflect.StructTag(text)
	setting := tag.Get("env")
	if setting == "" {
		setting = tag.Get("envconfig")
	}
	name, options, _ := strings.Cut(setting, ",")
	for option := range strings.SplitSeq(options, ",") { // sethvargo/go-envconfig: env:"JWT_SECRET,default=my-secret"
		if value, ok := strings.CutPrefix(strings.TrimSpace(option), "default="); ok {
			key = value
		}
	}
	for _, option := range []string{"envDefault", "env-default", "default"} {
		if value := tag.Get(option); value != "" {
			key = value
		}
	}
	for option := range strings.SplitSeq(tag.Get("validate"), ",") {
		rule, value, _ := strings.Cut(option, "=")
		if limit, err := strconv.Atoi(value); rule == "min" && err == nil && len(key) < limit || strings.HasPrefix(rule, "ne") {
			return name, ""
		}
	}
	return name, key
}
