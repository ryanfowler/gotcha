package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/ryanfowler/gotcha/internal/driver"
	"github.com/ryanfowler/gotcha/internal/locks"
	"github.com/ryanfowler/gotcha/internal/measure"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
	"github.com/ryanfowler/gotcha/internal/suite"
	"github.com/ryanfowler/gotcha/internal/tty"
)

// options select and tune the analysis.
type options struct {
	dir           string
	explain       string
	explainRace   string
	trace         *races.Trace
	locks         locks.Config
	includeTests  bool
	tags          string // the build tags, as for the go command
	enable        string
	disable       string
	configPath    string
	cache         bool
	cacheExplicit bool
	cacheDir      string
	fileCacheOff  bool   // the config file turns the cache off
	fileCacheDir  string // the directory that the config file selects, or ""
	jobs          int
	unsupported   bool   // report also the findings with report.ConfidenceUnsupported
	color         string // value of the --color flag
}

// registerColor adds the flag --color to a flag set, and sets mode to its default.
func registerColor(fs *flag.FlagSet, mode *string) {
	*mode = tty.ColorAuto
	fs.Func("color", "color output `mode`: auto, always, or never (default auto; respects NO_COLOR)",
		func(value string) error {
			if !slices.Contains(colors, value) {
				return errors.New("use auto, always, or never")
			}
			*mode = value
			return nil
		})
}

// register adds the analysis flags to a flag set.
func (o *options) register(fs *flag.FlagSet) {
	o.locks = locks.DefaultConfig()
	fs.StringVar(&o.explain, "explain", "", "trace analysis decisions (races, locks, resource-leak) at `file:line` on stderr (disables cache)")
	fs.StringVar(&o.explainRace, "explain-race", "", "trace goroutine-race decisions at `file:line` on stderr (disables cache)")
	registerColor(fs, &o.color)
	fs.StringVar(&o.configPath, "config", "",
		"path to config `file` (default: auto-discover .gotcha.json; \"\" to disable)")
	fs.BoolVar(&o.cache, "cache", true,
		"cache analysis results on disk (--cache=false to disable)")
	fs.StringVar(&o.cacheDir, "cache-dir", "",
		"directory for the analysis cache (\"off\" to disable)")
	fs.IntVar(&o.jobs, "jobs", runtime.GOMAXPROCS(0),
		"maximum number of packages to analyze concurrently")
	fs.IntVar(&o.locks.MinAccesses, "min-accesses", o.locks.MinAccesses,
		"minimum field accesses required to infer a guarding mutex")
	fs.Float64Var(&o.locks.DominanceRatio, "dominance-ratio", o.locks.DominanceRatio,
		"minimum fraction of field accesses under the same lock to infer a guard")
	fs.BoolVar(&o.includeTests, "include-tests", false,
		"include _test.go files in analysis")
	fs.StringVar(&o.tags, "tags", "",
		"comma-separated build `tags` (overrides -tags in GOFLAGS)")
	fs.StringVar(&o.enable, "enable", "",
		"comma-separated modules ("+strings.Join(report.Modules, ", ")+"), rule IDs, or \"all\" (includes opt-in rules); default runs all modules. Run \"gotcha explain\" to list all rules")
	fs.StringVar(&o.disable, "disable", "",
		"comma-separated modules or rule IDs to skip")
}

func resolveTraceAt(dir, at string) string {
	if dir == "" {
		return at
	}
	if i := strings.LastIndexByte(at, ':'); i > 0 {
		return resolvePath(dir, at[:i]) + at[i:]
	}
	return at
}

// suite returns the analyzers and the rules that the options select.
func (o *options) suite() (*suite.Suite, error) {
	explainAll := false
	if o.explain != "" && o.explainRace != "" {
		return nil, errors.New("--explain and --explain-race cannot be combined")
	}
	if o.explain != "" {
		trace, err := races.NewTraceWithFlag("--explain", resolveTraceAt(o.dir, o.explain))
		if err != nil {
			return nil, err
		}
		o.trace = trace
		explainAll = true
	} else if o.explainRace != "" {
		trace, err := races.NewTrace(resolveTraceAt(o.dir, o.explainRace))
		if err != nil {
			return nil, err
		}
		o.trace = trace
	}
	return suite.New(suite.Config{
		RaceTrace:    o.trace,
		ExplainAll:   explainAll,
		Locks:        o.locks,
		IncludeTests: o.includeTests,
		Enable:       strings.Split(o.enable, ","),
		Disable:      strings.Split(o.disable, ","),
	})
}

// errInterrupted is the error of an analysis that did not reach its end.
var errInterrupted = errors.New("the analysis stopped")

// analyze analyzes the packages that the patterns name, and shows the progress on
// the console; see driver.Run. If ctx ends or the user interrupts the
// analysis, err is errInterrupted.
func (o *options) analyze(ctx context.Context, s *suite.Suite, patterns []string, con *console) (rep *report.Report, broken, err error) {
	status := startStatus(con)
	defer status.stop()
	ctx, stop := untilInterrupt(ctx)
	defer stop()
	if err := measure.Start(); err != nil {
		return nil, nil, err
	}
	defer func() {
		if stopErr := measure.Stop(); stopErr != nil {
			con.errorf("cannot write the measurement: %v", stopErr)
		}
	}()
	rep, broken, err = driver.Run(ctx, s, patterns, driver.Options{
		Dir: o.dir, Jobs: o.jobs, Tags: o.tags, CacheDir: o.cachePath(), Progress: status, Unsupported: o.unsupported,
	})
	// The driver does not look at ctx in its last steps. An interrupt there must
	// also stop the command.
	if ctx.Err() != nil {
		return nil, nil, fmt.Errorf("%w: %w", errInterrupted, context.Cause(ctx))
	}
	return rep, broken, err
}

// cacheDirOff reports whether a value of --cache-dir turns the cache off.
func cacheDirOff(dir string) bool { return strings.EqualFold(dir, "off") || dir == "0" }

// cachePath returns the directory of the cache, or "" if the cache is off. The cache
// is on by default. The flags have priority over the environment variable
// GOTCHA_CACHE, which has the name of a directory, or a word that turns the cache on
// or off. The variable has priority over the config file, because the file is the
// same for all users.
func (o *options) cachePath() string {
	off := func(v string) bool { return strings.EqualFold(v, "off") || strings.EqualFold(v, "false") || v == "0" }
	on := func(v string) bool { return strings.EqualFold(v, "on") || strings.EqualFold(v, "true") || v == "1" }

	if o.explain != "" || o.explainRace != "" {
		return "" // a stored result has no decisions to show
	}
	if os.Getenv("GOTCHA_RACES_STATS") != "" {
		return "" // a stored result adds no statistics; see internal/races/silence.go
	}
	if o.cacheExplicit && !o.cache {
		return ""
	}
	if o.cacheDir != "" {
		if cacheDirOff(o.cacheDir) {
			return ""
		}
		return o.cacheDir
	}
	env := os.Getenv("GOTCHA_CACHE")
	if env != "" && !off(env) && !on(env) {
		return env
	}
	if !o.cacheExplicit && (off(env) || env == "" && o.fileCacheOff) {
		return ""
	}
	if o.fileCacheDir != "" {
		return o.fileCacheDir
	}
	base, err := os.UserCacheDir()
	if err != nil || base == "" {
		return ""
	}
	return filepath.Join(base, "gotcha")
}

// repositoryRoot returns the nearest directory at or above dir that is
// the top of a Git repository. If there is none, it returns dir.
func repositoryRoot(dir string) string {
	for top := dir; ; top = filepath.Dir(top) {
		if _, err := os.Lstat(filepath.Join(top, ".git")); err == nil {
			return top
		}
		if filepath.Dir(top) == top {
			return dir
		}
	}
}
