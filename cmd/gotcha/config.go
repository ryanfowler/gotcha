package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ryanfowler/gotcha/internal/report"
)

const defaultConfigName = ".gotcha.json"

// formats lists the values of the -format flag and of the format field
// in the config file.
var formats = []string{"auto", "pretty", "text", "json", "sarif"}

// confidences are the values of the flag -confidence, the smallest first.
var confidences = []string{report.ConfidenceUnsupported, report.ConfidenceLikely, report.ConfidenceProven}

// fileConfig is the JSON schema of .gotcha.json.
type fileConfig struct {
	Enable         []string `json:"enable"`
	Disable        []string `json:"disable"`
	IncludeTests   *bool    `json:"include_tests"`
	MinAccesses    *int     `json:"min_accesses"`
	DominanceRatio *float64 `json:"dominance_ratio"`
	Jobs           *int     `json:"jobs"`
	Baseline       string   `json:"baseline"`
	Format         string   `json:"format"`
	Confidence     string   `json:"confidence"`
}

// loadedConfig holds a decoded config file together with its path.
type loadedConfig struct {
	cfg  *fileConfig
	path string
}

// loadConfig loads the configuration file. If explicit is true, path is
// used as given (and an empty path disables auto-discovery). Otherwise,
// gotcha walks up from the working directory to the repository root
// looking for .gotcha.json.
func loadConfig(path string, explicit bool) (*loadedConfig, error) {
	if explicit {
		if path == "" {
			return nil, nil
		}
		cfg, err := readConfigFile(path)
		if err != nil {
			return nil, err
		}
		abs, err := filepath.Abs(path)
		if err != nil {
			abs = path
		}
		return &loadedConfig{cfg: cfg, path: abs}, nil
	}
	found := discoverConfig()
	if found == "" {
		return nil, nil
	}
	cfg, err := readConfigFile(found)
	if err != nil {
		return nil, err
	}
	return &loadedConfig{cfg: cfg, path: found}, nil
}

// discoverConfig walks up from the working directory looking for
// .gotcha.json, stopping after checking the repository root (if any) or
// the filesystem root.
func discoverConfig() string {
	dir, err := os.Getwd()
	if err != nil {
		return ""
	}
	for {
		candidate := filepath.Join(dir, defaultConfigName)
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
		// Stop after checking the git repository root so an unrelated
		// config in a parent directory does not leak into the repo.
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			return ""
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

// readConfigFile reads and strictly decodes a .gotcha.json file.
func readConfigFile(path string) (*fileConfig, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	defer f.Close()

	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var cfg fileConfig
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	// Reject trailing data after the top-level JSON object.
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, fmt.Errorf("config %s: unexpected trailing JSON value", path)
		}
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	if cfg.Format != "" && !slices.Contains(formats, cfg.Format) {
		return nil, fmt.Errorf("config %s: unknown format %q; use one of %s", path, cfg.Format, strings.Join(formats, ", "))
	}
	if cfg.Jobs != nil && *cfg.Jobs < 1 {
		return nil, fmt.Errorf("config %s: jobs must be 1 or more, got %d", path, *cfg.Jobs)
	}
	return &cfg, nil
}

// visitedFlags returns the set of flag names explicitly set on the
// command line.
func visitedFlags(fs *flag.FlagSet) map[string]bool {
	set := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		set[f.Name] = true
	})
	return set
}

// apply merges lc into o (and optionally format and baselinePath when
// not serving) for every option that was not explicitly set on the
// command line.
func (lc *loadedConfig) apply(o *options, set map[string]bool, format, baselinePath, confidence *string) {
	if lc == nil || lc.cfg == nil {
		return
	}
	cfg := lc.cfg
	if !set["enable"] && len(cfg.Enable) > 0 {
		o.enable = strings.Join(cfg.Enable, ",")
	}
	if !set["disable"] && len(cfg.Disable) > 0 {
		o.disable = strings.Join(cfg.Disable, ",")
	}
	if !set["include-tests"] && cfg.IncludeTests != nil {
		o.includeTests = *cfg.IncludeTests
	}
	if !set["min-accesses"] && cfg.MinAccesses != nil {
		o.locks.MinAccesses = *cfg.MinAccesses
	}
	if !set["dominance-ratio"] && cfg.DominanceRatio != nil {
		o.locks.DominanceRatio = *cfg.DominanceRatio
	}
	if !set["jobs"] && cfg.Jobs != nil {
		o.jobs = *cfg.Jobs
	}
	if format != nil && !set["format"] && cfg.Format != "" {
		*format = cfg.Format
	}
	if confidence != nil && !set["confidence"] && cfg.Confidence != "" {
		*confidence = cfg.Confidence
	}
	if baselinePath != nil && !set["baseline"] && cfg.Baseline != "" {
		if filepath.IsAbs(cfg.Baseline) {
			*baselinePath = cfg.Baseline
		} else {
			*baselinePath = filepath.Join(filepath.Dir(lc.path), cfg.Baseline)
		}
	}
}

// wrapErr annotates an error with the config file path when a config
// file was loaded.
func (lc *loadedConfig) wrapErr(err error) error {
	if err == nil || lc == nil {
		return err
	}
	return fmt.Errorf("%w (config: %s)", err, lc.path)
}
