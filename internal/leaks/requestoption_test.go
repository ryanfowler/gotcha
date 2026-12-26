package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestRequestAsOption(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleRequestAsOption, `package p

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
)

func show(r *http.Request) {
	exec.Command("git", "show", r.FormValue("commit")).Run() // want "git gets the text that FormValue gives as an argument, and with a text such as --output=/home/app/config, git writes to this file"
}

func inFolder(r *http.Request, dir string) {
	ref := r.PathValue("ref")
	if ref == "" {
		ref = "HEAD"
	}
	exec.CommandContext(r.Context(), "/usr/bin/git", "-C", dir, "--no-pager", "log", "--format=%H", "-n", "5", "-U3", ref, "--", "file").Run() // want "git gets the text that"
}

func parts(r *http.Request) {
	exec.Command("git", "diff", r.FormValue("from")+".."+r.FormValue("to")).Run() // want "git gets the text that"
	exec.Command("git", "blame", "HEAD", "--porcelain", strings.TrimSpace(r.FormValue("file"))).Run() // want "git gets the text that"
	exec.Command("git", "archive", "--format=zip", fmt.Sprintf("%s:%s", r.FormValue("tree"), "docs")).Run() // want "git gets the text that"
}

func appended(r *http.Request, all bool) {
	args := []string{"log", "--oneline"}
	if all {
		args = append(args, "--all")
	}
	if branch := r.FormValue("branch"); branch != "" {
		args = append(args, branch)
	}
	log.Println("git", strings.Join(args, " "))
	exec.Command("git", args...).Run() // want "git gets the text that"
}

type input struct{ Host, Commit string }

func fields(r *http.Request) {
	var in input
	json.NewDecoder(r.Body).Decode(&in)
	exec.Command("ssh", "-p", "22", "-tt", in.Host, "uptime").Run() // want "ssh gets the field Host of the request as an argument"
	exec.Command("ssh", in.Host).Run() // ssh has no host then
	exec.Command("ssh", "root@"+in.Host, "uptime").Run()
	exec.Command("ssh", "-i", in.Host, "example.com", "uptime").Run()
	exec.Command("ssh", "--", in.Host, "uptime").Run()
	exec.Command("ssh", "--", "-v", in.Host, "uptime").Run()
	exec.Command("ssh", "-tp", in.Host, "example.com", "uptime").Run()
	exec.Command("ssh", "-oUser=bob", in.Host, "uptime").Run() // want "ssh gets the field Host"
}

func git(ctx context.Context, dir string, args ...string) error {
	command := append([]string{"-C", dir}, args...)
	if err := exec.CommandContext(ctx, "git", command...).Run(); err != nil {
		return fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}
	return nil
}

func run(name string, args ...string) error { return exec.Command(name, args...).Run() }

func careful(args ...string) error {
	for _, arg := range args {
		if strings.HasPrefix(arg, "--output") {
			return errors.New("not permitted")
		}
	}
	return exec.Command("git", args...).Run()
}

func diff(from string) error { return run("git", "diff", from) }

func wrapped(r *http.Request) {
	git(r.Context(), "/srv", "show", "-s", r.FormValue("a")) // want "git gives the text that FormValue gives to git at p.go"
	run("git", "show", r.FormValue("b")) // want "run gives the text that FormValue gives to git at p.go"
	diff(r.FormValue("c")) // want "diff gives the text that FormValue gives to git at p.go"
	run("ls", r.FormValue("d"))
	careful("show", r.FormValue("e"))
	git(r.Context(), "/srv", "checkout", r.FormValue("f"))
	git(r.Context(), r.FormValue("g"), "show", "HEAD")
}

func safe(r *http.Request) {
	exec.Command("git", "show", "--", r.FormValue("a")).Run()
	exec.Command("git", "show", "--end-of-options", r.FormValue("b")).Run()
	exec.Command("git", "log", "--author", r.FormValue("c")).Run()
	exec.Command("git", "log", "--author="+r.FormValue("d")).Run()
	exec.Command("git", "show", "origin/"+r.FormValue("e")).Run()
	exec.Command("git", "clone", r.FormValue("f"), "/srv/new").Run()
	exec.Command("git", "rev-parse", r.FormValue("g")).Run()
	exec.Command("echo", "git", "show", r.FormValue("h")).Run()
}

func examined(r *http.Request) error {
	commit := r.FormValue("commit")
	if strings.HasPrefix(commit, "-") {
		return errors.New("not permitted")
	}
	return exec.Command("git", "show", commit).Run()
}

func number(r *http.Request) error {
	if _, err := strconv.Atoi(r.FormValue("n")); err != nil {
		return err
	}
	return exec.Command("git", "show", r.FormValue("n")).Run()
}

func byGit(r *http.Request) error {
	commit := r.FormValue("commit")
	if err := exec.Command("git", "rev-parse", "--verify", commit).Run(); err != nil {
		return err
	}
	return exec.Command("git", "show", commit).Run()
}

func byList(r *http.Request, known map[string]bool) {
	args := []string{"show", r.FormValue("commit")}
	if !known[args[1]] {
		return
	}
	exec.Command("git", args...).Run()
}

func manyBefore(r *http.Request, options []string) {
	args := append([]string{"show"}, options...)
	exec.Command("git", append(args, r.FormValue("commit"))...).Run()
}

func captured(r *http.Request, all bool) {
	args := []string{"log", r.FormValue("branch")}
	if all {
		args = append(args, "--all")
	}
	run := func() error { return exec.Command("git", args...).Run() }
	run()
	func() {
		exec.Command("git", append(args, "--")...).Run()
	}()
}

func later(r *http.Request) {
	args := []string{"log", r.FormValue("branch")}
	func() {
		exec.Command("git", args...).Run() // want "git gets the text that FormValue gives"
	}()
}

func unknownOption(r *http.Request, all bool, flag string) {
	option := "--"
	if all {
		option = "--all"
	}
	exec.Command("git", "log", option, r.FormValue("a")).Run()
	exec.Command("git", "log", "-"+flag, r.FormValue("b")).Run()
	exec.Command("ssh", "-"+flag, r.FormValue("c"), "uptime").Run()
	exec.Command("git", "log", "-n", flag, r.FormValue("d")).Run() // want "git gets the text that FormValue gives"
	exec.Command("git", "log", flag+"..HEAD", r.FormValue("e")).Run() // want "git gets the text that FormValue gives"
}

func copied(r *http.Request, known map[string]bool) {
	args := []string{"show", r.FormValue("commit")}
	other := make([]string, len(args))
	copy(other, args)
	if !known[other[1]] {
		return
	}
	exec.Command("git", args...).Run()
}

func loop(r *http.Request, names []string) {
	var args []string
	for _, name := range names {
		args = append(args, name)
	}
	exec.Command("git", append(args, r.FormValue("commit"))...).Run()
}
`)
}

func TestRequestAsOptionInOtherPackage(t *testing.T) {
	t.Parallel()
	runTextUse(t, report.RuleRequestAsOption, `package vcs

import "os/exec"

type Repo struct{ Dir string }

func (r *Repo) Git(args ...string) ([]byte, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = r.Dir
	return cmd.Output()
}

func (r *Repo) Show(ref string) ([]byte, error) { return r.Git("show", ref) }

func (r *Repo) Verify(ref string) error {
	_, err := r.Git("rev-parse", "--verify", ref)
	return err
}

func Remote(host string, command ...string) error {
	return exec.Command("ssh", append([]string{host}, command...)...).Run()
}
`, `package p

import (
	"net/http"

	"vcs"
)

func Bad(repo *vcs.Repo, r *http.Request) {
	repo.Git("show", r.FormValue("a")) // want "Git gives the text that FormValue gives to git at vcs.go:8"
	repo.Show(r.FormValue("b"))        // want "Show gives the text that FormValue gives to git at vcs.go:8"
}

func Good(repo *vcs.Repo, r *http.Request) error {
	if err := repo.Verify(r.FormValue("c")); err != nil {
		return err
	}
	_, err := repo.Show(r.FormValue("c"))
	return err
}
`)
}

// A program such as git refuses a text that is not a commit, so the other rules are silent after it.
func TestOptionIsCheckForOtherRules(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleRequestInSQL, `package p

import (
	"database/sql"
	"net/http"
	"os/exec"
)

func show(commit string) error { return exec.Command("git", "show", commit).Run() }

func handler(db *sql.DB, r *http.Request) error {
	commit := r.FormValue("commit")
	if err := show(commit); err != nil {
		return err
	}
	_, err := db.Query("SELECT * FROM commits WHERE id = '" + commit + "'")
	return err
}
`)
}
