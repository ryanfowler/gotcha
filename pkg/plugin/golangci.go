// Package plugin makes goguard available as a module plugin of
// golangci-lint v2.
//
// Add the plugin to the file .custom-gcl.yml. The plugin is not in the
// root package of the module, so the import line is necessary:
//
//	version: v2.1.0
//	plugins:
//	  - module: github.com/ryanfowler/goguard
//	    import: github.com/ryanfowler/goguard/pkg/plugin
//	    version: v0.1.0
//
// Build golangci-lint with "golangci-lint custom". Then enable the
// linter in .golangci.yml:
//
//	version: "2"
//	linters:
//	  enable:
//	    - goguard
//	  settings:
//	    custom:
//	      goguard:
//	        type: module
//	        settings:
//	          min-accesses: 4
//	          dominance-ratio: 0.75
//	          disable: [unsafe]
package plugin

import (
	"fmt"

	"github.com/golangci/plugin-module-register/register"
	"golang.org/x/tools/go/analysis"

	"github.com/ryanfowler/goguard/internal/locks/inference"
	"github.com/ryanfowler/goguard/internal/suite"
)

func init() {
	register.Plugin("goguard", New)
}

// Settings are the plugin settings in the golangci-lint configuration.
// A setting that is absent keeps the default of goguard.
type Settings struct {
	// MinAccesses and DominanceRatio tune the guard inference of the
	// lock module. See the flags of "goguard check".
	MinAccesses    *int     `json:"min-accesses"`
	DominanceRatio *float64 `json:"dominance-ratio"`
	// IncludeTests makes the modules locks and races count and report
	// accesses in _test.go files.
	IncludeTests bool `json:"include-tests"`
	// Enable and Disable select modules ("locks", "unsafe", "races") and
	// rules, as the flags -enable and -disable of "goguard check" do. The
	// default is all modules. Enable must name an opt-in rule, such as
	// "unlocked-access-outlier" or "mixed-atomic-access", to run it.
	Enable  []string `json:"enable"`
	Disable []string `json:"disable"`
}

// New returns the goguard plugin for the given settings.
func New(conf any) (register.LinterPlugin, error) {
	settings, err := register.DecodeSettings[Settings](conf)
	if err != nil {
		return nil, fmt.Errorf("goguard: %w", err)
	}
	cfg := suite.Config{Locks: inference.DefaultConfig(), Enable: settings.Enable, Disable: settings.Disable}
	cfg.Locks.IncludeTests = settings.IncludeTests
	if settings.MinAccesses != nil {
		cfg.Locks.MinAccesses = *settings.MinAccesses
	}
	if settings.DominanceRatio != nil {
		cfg.Locks.DominanceRatio = *settings.DominanceRatio
	}
	s, err := suite.New(cfg)
	if err != nil {
		return nil, fmt.Errorf("goguard: %w", err)
	}
	return &plugin{s.Reporter()}, nil
}

type plugin struct {
	reporter *analysis.Analyzer
}

// BuildAnalyzers returns one analyzer that reports the findings of the
// selected rules. golangci-lint makes an issue from each diagnostic of
// the analyzers that it gets, and from each related position; the
// reporter gives it exactly one diagnostic for each finding.
func (p *plugin) BuildAnalyzers() ([]*analysis.Analyzer, error) {
	return []*analysis.Analyzer{p.reporter}, nil
}

// GetLoadMode tells golangci-lint that the analyzers need type
// information.
func (p *plugin) GetLoadMode() string {
	return register.LoadModeTypesInfo
}
