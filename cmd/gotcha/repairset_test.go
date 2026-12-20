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
	class  string // "leak", "deadlock", "unsafe"
	rule   string
	file   string
	line   int
	before string
	after  string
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
}

// TestPairedRepairSets verifies paired before/after defect samples across
// leaks, deadlocks, and unsafe memory rules.
func TestPairedRepairSets(t *testing.T) {
	for _, s := range pairedRepairSamples {
		t.Run(s.name, func(t *testing.T) {
			repo := module(t, map[string]string{s.file: s.before})
			git(t, repo, "init", "-q")
			commit := func(msg string) {
				git(t, repo, "add", "go.mod", s.file)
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
			if hasRule(afterFindings) {
				t.Fatalf("expected %s at %s:%d to clear after fix, got: %+v", s.rule, s.file, s.line, afterFindings)
			}
		})
	}
}
