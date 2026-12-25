package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestEarlyUseOfResult tests the use of a result, before the error check, of a function that
// gives nil with its error.
func TestEarlyUseOfResult(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"conf/conf.go": `package conf

import (
	"errors"
	"os"
)

type Config struct {
	Name string
	data []byte
}

func (c *Config) Len() int { return len(c.data) }

// IsSet works for nil.
func (c *Config) IsSet() bool { return c != nil }

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, errors.New("empty")
	}
	return &Config{data: data}, nil
}

// LoadPart can give a part of the data with an error.
func LoadPart(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := &Config{data: data}
	if len(data) < 9 {
		return c, errors.New("short")
	}
	return c, nil
}

// LoadOr gives a default value with an error.
func LoadOr(path string) (c *Config, err error) {
	defer func() {
		if err != nil {
			c = &Config{}
		}
	}()
	if path == "" {
		return nil, errors.New("empty")
	}
	return &Config{}, nil
}

// Parse can give a value and the error of a panic.
func Parse(path string) (c *Config, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = errors.New("panic")
		}
	}()
	if path == "" {
		return nil, errors.New("empty")
	}
	c = &Config{}
	c.data = append(c.data, path[7])
	return c, nil
}

type Source interface{ Next() int }

func Open(path string) (Source, error) { return nil, errors.New(path) }

func Make[T any](path string) (*T, error) {
	if path == "" {
		return nil, errors.New("empty")
	}
	return new(T), nil
}

func New() (*Config, error) { return &Config{}, nil }
`,
		"p/p.go": `package p

import (
	"log"

	"conf"
)

func load(path string) (*conf.Config, error) { return conf.Load(path) }

func BadField(path string) error {
	c, err := conf.Load(path)
	log.Print(c.Name) // want "the value from Load is nil if the call fails, and this code then panics; move it after the error check"
	if err != nil {
		return err
	}
	return nil
}

func BadWrapper(path string) error {
	c, err := load(path)
	c.Name = path // want "the value from load is nil if the call fails"
	if err != nil {
		return err
	}
	return nil
}

func BadInterface(path string) error {
	s, err := conf.Open(path)
	log.Print(s.Next()) // want "the value from Open is nil if the call fails"
	if err != nil {
		return err
	}
	return nil
}

func BadGeneric(path string) error {
	c, err := conf.Make[conf.Config](path)
	c.Name = path // want "the value from Make is nil if the call fails"
	if err != nil {
		return err
	}
	return nil
}

// Correct: a deferred function gives a value with the error.
func GoodDeferred(path string) error {
	c, err := conf.LoadOr(path)
	log.Print(c.Name)
	if err != nil {
		return err
	}
	return nil
}

func GoodRecover(path string) error {
	c, err := conf.Parse(path)
	log.Print(c.Name)
	if err != nil {
		return err
	}
	return nil
}

func GoodOrder(path string) error {
	c, err := load(path)
	if err != nil {
		return err
	}
	c.Name = path
	return nil
}

// Correct: the method works for nil.
func GoodMethod(path string) (bool, error) {
	c, err := conf.Load(path)
	set := c.IsSet()
	if err != nil {
		return false, err
	}
	return set, nil
}

// Correct: the function gives a value with some errors.
func GoodPart(path string) error {
	c, err := conf.LoadPart(path)
	log.Print(c.Name)
	if err != nil {
		return err
	}
	return nil
}

func GoodNew() error {
	c, err := conf.New()
	c.Name = "new"
	if err != nil {
		return err
	}
	return nil
}

// The analysis does not report this: the call possibly cannot fail.
func GoodIgnored() {
	c, _ := conf.Load("/etc/hosts")
	log.Print(c.Name)
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleEarlyUse: true}})
	analyzertest.Run(t, dir, a, "p")
}
