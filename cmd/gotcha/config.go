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
	"github.com/ryanfowler/gotcha/internal/tty"
)

const defaultConfigName = ".gotcha.json"

// formats lists the values of the -format flag and of the format field
// in the config file.
var formats = []string{"auto", "pretty", "text", "json", "sarif"}

// confidences are the values of the flag -confidence, the smallest first.
var confidences = []string{report.ConfidenceUnsupported, report.ConfidenceLikely, report.ConfidenceProven}

// colors are the values of the flag -color.
var colors = []string{tty.ColorAuto, tty.ColorAlways, tty.ColorNever}

// checkChoice returns an error if value is not one of the choices for the
// option with the given name.
func checkChoice(name, value string, choices []string) error {
	if slices.Contains(choices, value) {
		return nil
	}
	return fmt.Errorf("unknown %s %q; use one of %s", name, value, strings.Join(choices, ", "))
}

// fileConfig is the JSON schema of .gotcha.json.
type fileConfig struct {
	Enable         []string `json:"enable"`
	Disable        []string `json:"disable"`
	IncludeTests   *bool    `json:"include_tests"`
	Tags           []string `json:"tags"`
	MinAccesses    *int     `json:"min_accesses"`
	DominanceRatio *float64 `json:"dominance_ratio"`
	Jobs           *int     `json:"jobs"`
	Baseline       string   `json:"baseline"`
	Format         string   `json:"format"`
	Confidence     string   `json:"confidence"`
	Cache          *bool    `json:"cache"`
	CacheDir       string   `json:"cache_dir"`
	Color          string   `json:"color"`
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

// readConfigFile reads and strictly decodes a .gotcha.json file. It does not
// examine the options that only some commands use; see apply.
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
	if cfg.Color != "" {
		if err := checkChoice("color", cfg.Color, colors); err != nil {
			return nil, fmt.Errorf("config %s: %w", path, err)
		}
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

// outputOptions are the options of a run that writes a report. The web UI
// does not use them.
type outputOptions struct {
	format, baseline, confidence string
}

// apply merges lc into o and out for every option that was not explicitly
// set on the command line. If out is nil, the command does not write a
// report, and the values of its options in the file do not matter.
// Otherwise, a wrong value is an error, also if a flag replaces it.
func (lc *loadedConfig) apply(o *options, out *outputOptions, set map[string]bool) error {
	if lc == nil || lc.cfg == nil {
		return nil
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
	if !set["tags"] && len(cfg.Tags) > 0 {
		o.tags = strings.Join(cfg.Tags, ",")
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
	if !set["color"] && cfg.Color != "" {
		o.color = cfg.Color
	}
	switch {
	case cfg.CacheDir == "":
		o.fileCache = cfg.Cache != nil && *cfg.Cache
	case !cacheDirOff(cfg.CacheDir):
		o.fileCache = cfg.Cache == nil || *cfg.Cache
		o.fileCacheDir = lc.resolve(cfg.CacheDir)
	}
	if out == nil {
		return nil
	}
	if cfg.Format != "" {
		if err := checkChoice("format", cfg.Format, formats); err != nil {
			return lc.wrapErr(err)
		}
		if !set["format"] {
			out.format = cfg.Format
		}
	}
	if cfg.Confidence != "" {
		if err := checkChoice("confidence", cfg.Confidence, confidences); err != nil {
			return lc.wrapErr(err)
		}
		if !set["confidence"] {
			out.confidence = cfg.Confidence
		}
	}
	if !set["baseline"] && cfg.Baseline != "" {
		out.baseline = lc.resolve(cfg.Baseline)
	}
	return nil
}

// resolve returns a path from the config file. A relative path starts at
// the directory of the file.
func (lc *loadedConfig) resolve(path string) string {
	if filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(filepath.Dir(lc.path), path)
}

// wrapErr annotates an error with the config file path when a config
// file was loaded.
func (lc *loadedConfig) wrapErr(err error) error {
	if err == nil || lc == nil {
		return err
	}
	return fmt.Errorf("%w (config: %s)", err, lc.path)
}
