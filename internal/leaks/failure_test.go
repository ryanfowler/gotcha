package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestEarlyUseOfResult tests the use of a result, before the error check, of a function that
// gives nil with its error.
func TestEarlyUseOfResult(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleEarlyUse, map[string]string{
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
	}, "p")
}

// TestUseAfterErrorOfKnownNil tests functions with a return for which an earlier check already shows that the error is nil.
func TestUseAfterErrorOfKnownNil(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleUseAfterError, `package p

import (
	"errors"
	"log"
	"os"
)

type file struct {
	name string
	f    *os.File
}

func bare(path string) (v *file, err error) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	v = &file{f: f}
	return
}

func explicit(path string) (*file, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	return &file{f: f}, err
}

func captured(path string) (v *file, err error) {
	defer func() { log.Print(err) }()
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	return &file{f: f}, err
}

// deferred gives a value and an error if Close fails.
func deferred(path string) (v *file, err error) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer func() { err = f.Close() }()
	v = &file{f: f}
	return
}

// replaced gives a default value with its error.
func replaced(path string) (v *file, err error) {
	defer func() {
		if v == nil {
			v = &file{}
		}
	}()
	f, err := os.Open(path)
	if err != nil {
		return
	}
	v = &file{f: f}
	return
}

// closure sets the error after the check.
func closure(path string) (v *file, err error) {
	set := func() { err = errors.New("late") }
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	set()
	return &file{f: f}, err
}

// before sets the value before the check.
func before(path string) (v *file, err error) {
	v = &file{name: path}
	v.f, err = os.Open(path)
	if err != nil {
		return
	}
	return
}

// shadow gives the outer error, which the check does not examine.
func shadow(path string) (v *file, err error) {
	v = &file{}
	err = os.Remove(path)
	if f, err := os.Open(path); err == nil {
		v.f = f
		return v, outer(err)
	}
	return v, err
}

func outer(err error) error { return errors.New("outer") }

// other examines a different error.
func other(path string) (v *file, err error) {
	err = os.Remove(path)
	f, err2 := os.Open(path)
	if err2 != nil {
		return nil, err2
	}
	return &file{f: f}, err
}

// again replaces the error after the check.
func again(path string) (v *file, err error) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	v = &file{f: f}
	err = f.Sync()
	return
}

// loop replaces the error after the check in a different round.
func loop(paths []string) (v *file, err error) {
	for _, path := range paths {
		if err != nil {
			return nil, err
		}
		v = &file{name: path}
		err = os.Remove(path)
	}
	return v, err
}

// either also comes to the return if the error is not nil.
func either(path string) (v *file, err error) {
	f, err := os.Open(path)
	if err == nil || path == "" {
		return &file{f: f}, err
	}
	return nil, err
}

// inverse gives the value only with an error.
func inverse(path string) (v *file, err error) {
	err = os.Remove(path)
	if err != nil {
		return &file{}, err
	}
	return nil, err
}

func Uses(path string) {
	a, err := bare(path)
	if err != nil {
		log.Print(err)
	}
	log.Print(a.name) // want "the value from bare is nil if the call fails, and this code then panics"
	b, err := explicit(path)
	if err != nil {
		log.Print(err)
	}
	log.Print(b.name) // want "the value from explicit is nil if the call fails, and this code then panics"
	c, err := captured(path)
	if err != nil {
		log.Print(err)
	}
	log.Print(c.name) // want "the value from captured is nil if the call fails, and this code then panics"
}

func Good(path string) {
	a, err := deferred(path)
	if err != nil {
		log.Print(err)
	}
	log.Print(a.name)
	b, err := replaced(path)
	if err != nil {
		log.Print(err)
	}
	log.Print(b.name)
	c, err := closure(path)
	if err != nil {
		log.Print(err)
	}
	log.Print(c.name)
	d, err := before(path)
	if err != nil {
		log.Print(err)
	}
	log.Print(d.name)
	e, err := shadow(path)
	if err != nil {
		log.Print(err)
	}
	log.Print(e.name)
	f, err := other(path)
	if err != nil {
		log.Print(err)
	}
	log.Print(f.name)
	g, err := again(path)
	if err != nil {
		log.Print(err)
	}
	log.Print(g.name)
	h, err := loop([]string{path})
	if err != nil {
		log.Print(err)
	}
	log.Print(h.name)
	i, err := either(path)
	if err != nil {
		log.Print(err)
	}
	log.Print(i.name)
	j, err := inverse(path)
	if err != nil {
		log.Print(err)
	}
	log.Print(j.name)
}
`)
}
