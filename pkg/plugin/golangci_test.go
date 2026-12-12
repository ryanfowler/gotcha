package plugin

import (
	"slices"
	"testing"

	"github.com/golangci/plugin-module-register/register"
	"golang.org/x/tools/go/analysis"
)

// names returns the analyzers that the plugin runs for the settings, as
// golangci-lint passes them: decoded YAML.
func names(t *testing.T, conf any) []string {
	t.Helper()
	newPlugin, err := register.GetPlugin("goguard")
	if err != nil {
		t.Fatal(err)
	}
	p, err := newPlugin(conf)
	if err != nil {
		t.Fatal(err)
	}
	if p.GetLoadMode() != register.LoadModeTypesInfo {
		t.Errorf("load mode = %q", p.GetLoadMode())
	}
	analyzers, err := p.BuildAnalyzers()
	if err != nil {
		t.Fatal(err)
	}
	if err := analysis.Validate(analyzers); err != nil {
		t.Errorf("the analyzers are not valid: %v", err)
	}
	// golangci-lint gets one analyzer, with the name of the linter.
	if len(analyzers) != 1 || analyzers[0].Name != "goguard" {
		t.Fatalf("want one analyzer with the name goguard, got %v", analyzers)
	}
	var out []string
	for _, a := range analyzers[0].Requires {
		out = append(out, a.Name)
	}
	return out
}

func TestPlugin(t *testing.T) {
	all := []string{"goguardlocks", "goguardprovenance", "goguardunsafe", "goguardraces"}
	for _, tc := range []struct {
		name string
		conf any
		want []string
	}{
		{"no settings", nil, all},
		{"empty settings", map[string]any{}, all},
		{"tuning", map[string]any{"min-accesses": 6, "dominance-ratio": 0.9, "include-tests": true}, all},
		{"enable locks", map[string]any{"enable": []any{"locks"}}, all[:1]},
		{"disable locks", map[string]any{"disable": []any{"locks"}}, all[1:]},
		// The names of rules are valid too, as in the command-line tool.
		{"disable a rule", map[string]any{"disable": []any{"legacy-header"}}, all},
		{"enable a rule", map[string]any{"enable": []any{"write-under-rlock"}}, all[:1]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := names(t, tc.conf); !slices.Equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// TestPluginSettings checks that the settings reach the lock analyzer.
func TestPluginSettings(t *testing.T) {
	p, err := New(map[string]any{"min-accesses": 6, "dominance-ratio": 0.9, "include-tests": true})
	if err != nil {
		t.Fatal(err)
	}
	analyzers, _ := p.BuildAnalyzers()
	flags := analyzers[0].Requires[0].Flags
	for name, want := range map[string]string{"min-accesses": "6", "dominance-ratio": "0.9", "include-tests": "true"} {
		if got := flags.Lookup(name).Value.String(); got != want {
			t.Errorf("flag %s = %s, want %s", name, got, want)
		}
	}
}

func TestPluginErrors(t *testing.T) {
	for name, conf := range map[string]any{
		"unknown setting": map[string]any{"min-acesses": 4},
		"unknown module":  map[string]any{"enable": []any{"lock"}},
		"nothing enabled": map[string]any{"disable": []any{"locks", "unsafe", "races"}},
		"bad ratio":       map[string]any{"dominance-ratio": 0.2},
		"bad count":       map[string]any{"min-accesses": 0},
		"unknown rule":    map[string]any{"disable": []any{"legacy-headers"}},
	} {
		if _, err := New(conf); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}
