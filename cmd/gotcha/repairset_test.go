package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// repairSample is a paired before/after defect fixture demonstrating that
// gotcha catches the defect before the repair and clears it after the repair.
type repairSample struct {
	name   string
	class  string // "leak", "deadlock", "unsafe", "security"
	rule   string
	file   string
	line   int
	before string
	after  string
	// others are files that both versions have, such as a stub of a dependency.
	others map[string]string
}

var pairedRepairSamples = []repairSample{
	{
		name:  "leak/file-not-closed",
		class: "leak",
		rule:  report.RuleResourceLeak,
		file:  "leak.go",
		line:  6,
		before: `package sample

import "os"

func Read(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	var buf [8]byte
	_, err = f.Read(buf[:])
	return err
}
`,
		after: `package sample

import "os"

func Read(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var buf [8]byte
	_, err = f.Read(buf[:])
	return err
}
`,
	},
	{
		name:  "deadlock/self-lock-reentry",
		class: "deadlock",
		rule:  report.RuleSelfDeadlock,
		file:  "deadlock.go",
		line:  17,
		before: `package sample

import "sync"

type Counter struct {
	mu sync.Mutex
	n  int
}

func (c *Counter) IncTwice() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.inc()
}

func (c *Counter) inc() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n++
}
`,
		after: `package sample

import "sync"

type Counter struct {
	mu sync.Mutex
	n  int
}

func (c *Counter) IncTwice() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.incLocked()
}

func (c *Counter) incLocked() {
	c.n++
}
`,
	},
	{
		name:  "unsafe/uintptr-safepoint",
		class: "unsafe",
		rule:  report.RuleUintptrSafepoint,
		file:  "unsafe_sample.go",
		line:  10,
		before: `package sample

import "unsafe"

func noop() {}

func BadPtr(x *int) *int {
	u := uintptr(unsafe.Pointer(x))
	noop()
	return (*int)(unsafe.Pointer(u))
}
`,
		after: `package sample

import "unsafe"

func noop() {}

func BadPtr(x *int) *int {
	noop()
	return (*int)(unsafe.Pointer(x))
}
`,
	},
	{
		name:  "leak/http-body-not-closed",
		class: "leak",
		rule:  report.RuleHTTPBodyLeak,
		file:  "body.go",
		line:  6,
		before: `package sample

import "net/http"

func Status(url string) (int, error) {
	resp, err := http.Get(url)
	if err != nil {
		return 0, err
	}
	return resp.StatusCode, nil
}
`,
		after: `package sample

import "net/http"

func Status(url string) (int, error) {
	resp, err := http.Get(url)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}
`,
	},
	{
		name:  "leak/goroutine-blocked-on-send",
		class: "leak",
		rule:  report.RuleGoroutineLeak,
		file:  "send.go",
		line:  12,
		before: `package sample

import (
	"context"
	"os"
)

func Read(ctx context.Context, path string) ([]byte, error) {
	ch := make(chan []byte)
	go func() {
		data, _ := os.ReadFile(path)
		ch <- data
	}()
	select {
	case data := <-ch:
		return data, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
`,
		after: `package sample

import (
	"context"
	"os"
)

func Read(ctx context.Context, path string) ([]byte, error) {
	ch := make(chan []byte, 1)
	go func() {
		data, _ := os.ReadFile(path)
		ch <- data
	}()
	select {
	case data := <-ch:
		return data, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
`,
	},
	{
		name:  "leak/iteration-error-not-checked",
		class: "leak",
		rule:  report.RuleIterationError,
		file:  "rows.go",
		line:  15,
		before: `package sample

import (
	"context"
	"database/sql"
)

func Names(ctx context.Context, db *sql.DB) ([]string, error) {
	rows, err := db.QueryContext(ctx, "SELECT name FROM users")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, nil
}
`,
		after: `package sample

import (
	"context"
	"database/sql"
)

func Names(ctx context.Context, db *sql.DB) ([]string, error) {
	rows, err := db.QueryContext(ctx, "SELECT name FROM users")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, rows.Err()
}
`,
	},
	{
		name:  "leak/use-before-error-check",
		class: "leak",
		rule:  report.RuleEarlyUse,
		file:  "early.go",
		line:  10,
		before: `package sample

import (
	"io"
	"net/http"
)

func Fetch(url string) ([]byte, error) {
	resp, err := http.Get(url)
	defer resp.Body.Close()
	if err != nil {
		return nil, err
	}
	return io.ReadAll(resp.Body)
}
`,
		after: `package sample

import (
	"io"
	"net/http"
)

func Fetch(url string) ([]byte, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}
`,
	},
	{
		name:  "security/request-in-sql",
		class: "security",
		rule:  report.RuleRequestInSQL,
		file:  "query.go",
		line:  11,
		before: `package sample

import (
	"database/sql"
	"net/http"
)

func Handler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var id int
		row := db.QueryRowContext(r.Context(), "SELECT id FROM users WHERE name = '"+r.FormValue("name")+"'")
		if err := row.Scan(&id); err != nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
`,
		after: `package sample

import (
	"database/sql"
	"net/http"
)

func Handler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var id int
		row := db.QueryRowContext(r.Context(), "SELECT id FROM users WHERE name = ?", r.FormValue("name"))
		if err := row.Scan(&id); err != nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
`,
	},
	{
		name:  "security/request-in-path",
		class: "security",
		rule:  report.RuleRequestInPath,
		file:  "file.go",
		line:  11,
		before: `package sample

import (
	"net/http"
	"os"
	"path/filepath"
)

func Download(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	data, err := os.ReadFile(filepath.Join("uploads", name))
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Write(data)
}
`,
		after: `package sample

import (
	"net/http"
	"os"
	"path/filepath"
)

func Download(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	if !filepath.IsLocal(name) {
		http.Error(w, "wrong name", http.StatusBadRequest)
		return
	}
	data, err := os.ReadFile(filepath.Join("uploads", name))
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Write(data)
}
`,
	},
	{
		name:  "security/archive-path-escape",
		class: "security",
		rule:  report.RuleArchivePath,
		file:  "unzip.go",
		line:  11,
		before: `package sample

import (
	"archive/zip"
	"os"
	"path/filepath"
)

func MakeFolders(r *zip.Reader, dir string) error {
	for _, f := range r.File {
		if err := os.MkdirAll(filepath.Join(dir, f.Name), 0o755); err != nil {
			return err
		}
	}
	return nil
}
`,
		after: `package sample

import (
	"archive/zip"
	"fmt"
	"os"
	"path/filepath"
)

func MakeFolders(r *zip.Reader, dir string) error {
	for _, f := range r.File {
		if !filepath.IsLocal(f.Name) {
			return fmt.Errorf("wrong name %q in the archive", f.Name)
		}
		if err := os.MkdirAll(filepath.Join(dir, f.Name), 0o755); err != nil {
			return err
		}
	}
	return nil
}
`,
	},
	{
		name:  "security/constant-token-key",
		class: "security",
		rule:  report.RuleConstantTokenKey,
		file:  "token.go",
		line:  12,
		before: `package sample

import (
	"os"

	"github.com/golang-jwt/jwt/v5"
)

func Issuer() string { return os.Getenv("ISSUER") }

func Sign(token *jwt.Token) (string, error) {
	return token.SignedString([]byte("my-secret"))
}
`,
		after: `package sample

import (
	"os"

	"github.com/golang-jwt/jwt/v5"
)

func Issuer() string { return os.Getenv("ISSUER") }

func Sign(token *jwt.Token) (string, error) {
	return token.SignedString([]byte(os.Getenv("TOKEN_KEY")))
}
`,
		others: map[string]string{
			"go.mod":     "module example.com/demo\n\ngo 1.24\n\nrequire github.com/golang-jwt/jwt/v5 v5.0.0\n\nreplace github.com/golang-jwt/jwt/v5 => ./jwt\n",
			"jwt/go.mod": "module github.com/golang-jwt/jwt/v5\n\ngo 1.24\n",
			"jwt/jwt.go": `package jwt

type Token struct{}

func (t *Token) SignedString(key any) (string, error) { return "", nil }
`,
		},
	},
}

// TestPairedRepairSets verifies paired before/after defect samples across
// leaks, deadlocks, unsafe memory, and security rules.
func TestPairedRepairSets(t *testing.T) {
	for _, s := range pairedRepairSamples {
		t.Run(s.name, func(t *testing.T) {
			repo := module(t, map[string]string{s.file: s.before})
			for name, content := range s.others {
				path := filepath.Join(repo, name)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			git(t, repo, "init", "-q")
			commit := func(msg string) {
				git(t, repo, "add", ".")
				git(t, repo, "-c", "user.name=Test", "-c", "user.email=test@example.org", "commit", "--no-gpg-sign", "-qm", msg)
			}
			commit("before")
			if err := os.WriteFile(filepath.Join(repo, s.file), []byte(s.after), 0o644); err != nil {
				t.Fatal(err)
			}
			commit("after")

			beforeFindings, err := findingsAt(t, repo, "HEAD^", []string{s.file}, "", false)
			if err != nil {
				t.Fatalf("before: %v", err)
			}
			afterFindings, err := findingsAt(t, repo, "HEAD", []string{s.file}, "", false)
			if err != nil {
				t.Fatalf("after: %v", err)
			}

			hasRule := func(findings []report.Finding) bool {
				return slices.ContainsFunc(findings, func(f report.Finding) bool {
					return f.Rule == s.rule && f.File == s.file && f.Line == s.line
				})
			}
			if !hasRule(beforeFindings) {
				t.Fatalf("expected %s at %s:%d before fix, got: %+v", s.rule, s.file, s.line, beforeFindings)
			}
			// The repair can move the code, and must not cause a different finding.
			if len(afterFindings) != 0 {
				t.Fatalf("expected no findings after fix of %s, got: %+v", s.rule, afterFindings)
			}
		})
	}
}
