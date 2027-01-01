package leaks_test

import (
	"fmt"
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestClosureGuardOfWalkError checks function literals that examine the error of a walk.
func TestClosureGuardOfWalkError(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleUncheckedWalkError, `package p

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

func Good(dir string) error {
	return filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if func() bool { return err != nil }() {
			return err
		}
		fmt.Println(info.Name())
		return nil
	})
}

func GoodNot(dir string) error {
	return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if !func() bool { return err == nil }() {
			return err
		}
		fmt.Println(d.Name())
		return nil
	})
}

func GoodInfo(dir string) error {
	return filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if func() bool { return info == nil }() {
			return err
		}
		fmt.Println(info.Name())
		return nil
	})
}

func GoodStatements(dir string) error {
	return filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if func() bool {
			if err != nil {
				fmt.Println(path)
				return true
			}
			return false
		}() {
			return err
		}
		fmt.Println(info.Name())
		return nil
	})
}

// The guard also skips other files, but each file with an error.
func GoodEither(dir, skip string) error {
	return filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if func() bool { return err != nil || path == skip }() {
			return err
		}
		fmt.Println(info.Name())
		return nil
	})
}

// The change comes after the guard.
func GoodChangedLater(dir string) error {
	return filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if func() bool { return err != nil }() {
			return err
		}
		err = errors.New(info.Name())
		return err
	})
}

func BadInverted(dir string) error {
	return filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if func() bool { return err == nil }() {
			return nil
		}
		fmt.Println(info.Name()) // want "no file information"
		return nil
	})
}

func BadConditional(dir string, strict bool) error {
	return filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if func() bool { return strict && err != nil }() {
			return err
		}
		fmt.Println(info.Name()) // want "no file information"
		return nil
	})
}

func BadConditionalStatements(dir string, strict bool) error {
	return filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if func() bool {
			if !strict {
				return false
			}
			return err != nil
		}() {
			return err
		}
		fmt.Println(info.Name()) // want "no file information"
		return nil
	})
}

func BadUnrelated(dir string) error {
	_, other := os.Getwd()
	return filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if func() bool { return other != nil }() {
			return err
		}
		fmt.Println(info.Name()) // want "no file information"
		return nil
	})
}

func BadChangedBefore(dir string) error {
	return filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		err = nil
		if func() bool { return err != nil }() {
			return err
		}
		fmt.Println(info.Name()) // want "no file information"
		return nil
	})
}

func BadChangedSometimes(dir string, quiet bool) error {
	return filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if quiet {
			err = nil
		}
		if func() bool { return err != nil }() {
			return err
		}
		fmt.Println(info.Name()) // want "no file information"
		return nil
	})
}

func BadChangedInside(dir string) error {
	return filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if func() bool { err = nil; return err != nil }() {
			return err
		}
		fmt.Println(info.Name()) // want "no file information"
		return nil
	})
}

func BadChangedByOther(dir string) error {
	return filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		clear := func() { err = nil }
		if func() bool { clear(); return err != nil }() {
			return err
		}
		fmt.Println(info.Name()) // want "no file information"
		return nil
	})
}

func BadChangedByGoroutine(dir string) error {
	return filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		go func() { err = nil }()
		if func() bool { return err != nil }() {
			return err
		}
		fmt.Println(info.Name()) // want "no file information"
		return nil
	})
}

// LimitNested is correct, but the rule does not follow a literal in the literal.
func LimitNested(dir string) error {
	return filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if func() bool { return func() bool { return err != nil }() }() {
			return err
		}
		fmt.Println(info.Name()) // want "no file information"
		return nil
	})
}

func BadResultChanged(dir string) error {
	return filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if func() (failed bool) {
			defer func() { failed = false }()
			return err != nil
		}() {
			return err
		}
		fmt.Println(info.Name()) // want "no file information"
		return nil
	})
}

func BadIgnored(dir string) error {
	return filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if func() bool { return err != nil }() {
			fmt.Println(path)
		}
		fmt.Println(info.Name()) // want "no file information"
		return nil
	})
}
`)
}

// TestClosureGuardOfNilResult checks function literals that examine a result that can be nil without an error.
func TestClosureGuardOfNilResult(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleNilResultUse, `package p

import (
	"database/sql"
	"errors"
	"fmt"
)

type user struct{ Name string }

type store struct{ db *sql.DB }

func (s *store) find(id string) (*user, error) {
	var u user
	err := s.db.QueryRow("select", id).Scan(&u.Name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (s *store) Good(id string) {
	u, err := s.find(id)
	if err != nil {
		return
	}
	if func() bool { return u == nil }() {
		return
	}
	fmt.Println(u.Name)
}

func (s *store) GoodBoth(id string) {
	u, err := s.find(id)
	if func() bool { return err != nil || u == nil }() {
		return
	}
	fmt.Println(u.Name)
}

func (s *store) GoodInside(id string) {
	u, err := s.find(id)
	if func() bool { return err == nil && u != nil }() {
		fmt.Println(u.Name)
	}
}

// BadError examines only the error, and the error does not tell that there is no user.
func (s *store) BadError(id string) {
	u, err := s.find(id)
	if func() bool { return err != nil }() {
		return
	}
	fmt.Println(u.Name) // want "find can give nil and no error"
}

func (s *store) BadConditional(id string, strict bool) {
	u, err := s.find(id)
	if err != nil {
		return
	}
	if func() bool { return strict && u == nil }() {
		return
	}
	fmt.Println(u.Name) // want "find can give nil and no error"
}

func (s *store) BadUnrelated(id string, other *user) {
	u, err := s.find(id)
	if err != nil {
		return
	}
	if func() bool { return other == nil }() {
		return
	}
	fmt.Println(u.Name) // want "find can give nil and no error"
}

func (s *store) BadInverted(id string) {
	u, err := s.find(id)
	if err != nil {
		return
	}
	if func() bool { return u != nil }() {
		return
	}
	fmt.Println(u.Name) // want "find can give nil and no error"
}

func (s *store) BadChanged(id string) {
	u, err := s.find(id)
	if err != nil {
		return
	}
	found := u
	found = &user{}
	if func() bool { return found == nil }() {
		return
	}
	fmt.Println(u.Name) // want "find can give nil and no error"
}

// LimitCaptured is correct, but the variable belongs to the function around the one that examines it. Other code can have such a variable,
// so the rule does not follow it.
func (s *store) LimitCaptured(id string) {
	var u *user
	var err error
	func() {
		u, err = s.find(id)
		if err != nil {
			return
		}
		if func() bool { return u == nil }() {
			return
		}
		fmt.Println(u.Name) // want "find can give nil and no error"
	}()
}
`)
}

// TestClosureGuardOfFailure checks that other rules also know the failure after a function literal that examines the error.
func TestClosureGuardOfFailure(t *testing.T) {
	t.Parallel()
	const src = `package p

import (
	"fmt"
	"os"
)

func Good(name string) error {
	f, err := os.Open(name)
	if func() bool { return err != nil }() {
		return err
	}
	return f.Close()
}

func Leak(name string, skip bool) error {
	f, err := os.Open(name)%s
	if func() bool { return err != nil }() {
		return err
	}
	if skip {
		return nil
	}
	return f.Close()
}

type user struct{ Name string }

func find(id string) (*user, error) {
	if _, err := os.Stat(id); err != nil {
		return nil, err
	}
	return &user{id}, nil
}

func UseAfter(id string) {
	u, err := find(id)
	if func() bool { return err != nil }() {
		fmt.Println(u.Name)%s
	}
}

// The literal never gives true. Thus its result shows nothing about the error, and the rule must not report the use in the branch for true.
func NeverRuns(id string) {
	u, err := find(id)
	if func() bool {
		if err != nil {
			return false
		}
		return false
	}() {
		fmt.Println(u.Name)
	}
}
`
	runRule(t, report.RuleResourceLeak, fmt.Sprintf(src, ` // want "the file from Open is not closed"`, ""))
	runRule(t, report.RuleUseAfterError, fmt.Sprintf(src, "", ` // want "the value from find is nil if the call fails"`))
}
