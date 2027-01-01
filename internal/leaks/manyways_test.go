package leaks_test

import (
	"strconv"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestManyWays has functions with 28 conditions that change one variable, or that use one value two times in each of 28 lines. A search that
// follows each way to the first value of the variable has no end. In each source, a line with N stands for 28 lines.
func TestManyWays(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ rule, code string }{
		"list": {report.RuleRequestInCommand, `
func Command(r *http.Request, is []bool) {
	args := []string{"-e"}
	if is[N] { args = append(args, "-x") }
	exec.Command("sh", args...).Run()
	exec.Command("sh", "-c", "ping "+r.FormValue("host")).Run() // want "the command for the shell contains the text"
}`},
		"list in a loop": {report.RuleRequestInCommand, `
func Command(r *http.Request, is []bool, names []string) {
	args := []string{"-e"}
	for _, name := range names {
		if is[N] { args = append(args, name) }
		if name == "" { break }
	}
	args = append(args, "-c", "ping "+r.FormValue("host"))
	exec.Command("sh", args...).Run() // want "the command for the shell contains the text"
}`},
		"loop in each condition": {report.RuleRequestInCommand, `
func Command(r *http.Request, is []bool, names []string) {
	args := []string{"-e"}
	if !is[N] { println(N) } else { for _, name := range names { args = append(args, name) } }
	exec.Command("sh", args...).Run()
	exec.Command("sh", "-c", "ping "+r.FormValue("host")).Run() // want "the command for the shell contains the text"
}`},
		"list of the caller": {report.RuleRequestAsOption, `
func git(is []bool, args []string) error {
	for range is {
		if is[N] { args = append(args, "--stat") }
	}
	return exec.Command("git", args...).Run()
}

func Show(r *http.Request, is []bool) error {
	return git(is, []string{"show", r.FormValue("ref")}) // want "git"
}

func Careful(r *http.Request, is []bool) error {
	return git(is, []string{"show", "--", r.FormValue("ref")})
}`},
		"start of a text": {report.RuleRequestAsOption, `
func Show(r *http.Request, is []bool) {
	name := "v"
	if is[N] { name += r.FormValue("part") }
	exec.Command("git", "show", name).Run()
	exec.Command("git", "show", r.FormValue("ref")).Run() // want "git"
}`},
		"time limit": {report.RuleResourceLeak, `
func Limited(is []bool, url string) error {
	limit := time.Second
	if is[N] { limit *= 2 }
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	conn, err := new(net.Dialer).DialContext(ctx, "tcp", url) // want "is not closed"
	if err != nil { return err }
	println(conn.LocalAddr())
	return nil
}

func NoTime(is []bool, url string) error {
	limit := time.Duration(0)
	if is[N] { limit *= 2 }
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	conn, err := new(net.Dialer).DialContext(ctx, "tcp", url)
	if err != nil { return err }
	println(conn.LocalAddr())
	return nil
}`},
		"end of the time": {report.RuleResourceLeak, `
func Limited(is []bool, url string) error {
	end := time.Now().Add(time.Second)
	if is[N] { end = end.Add(time.Second) }
	ctx, cancel := context.WithDeadline(context.Background(), end)
	defer cancel()
	conn, err := new(net.Dialer).DialContext(ctx, "tcp", url) // want "is not closed"
	if err != nil { return err }
	println(conn.LocalAddr())
	return nil
}

func NoTime(is []bool, url string) error {
	end := time.Now()
	if is[N] { end = end.UTC() }
	ctx, cancel := context.WithDeadline(context.Background(), end)
	defer cancel()
	conn, err := new(net.Dialer).DialContext(ctx, "tcp", url)
	if err != nil { return err }
	println(conn.LocalAddr())
	return nil
}`},
		"list that the code adds to itself": {report.RuleRequestInSQL, `
func Find(db *sql.DB, r *http.Request) {
	cols := []string{"id"}
	cols = append(cols, cols...) // [N]
	cols = append(cols, r.FormValue("col"))
	db.Query("SELECT " + cols[0])
	for _, col := range cols {
		db.Query("SELECT " + col) // want "the statement contains the text"
	}
}`},
		"two equal names": {report.RuleRequestInSQL, `
var calls int

func join(a, b string) string { calls++; return a + b }

func Find(db *sql.DB, r *http.Request, name string) {
	a, b := name, name
	a = join(a, a) // [N]
	b = join(b, b) // [N]
	if r.FormValue(b) == "" { return }
	db.Query("SELECT " + r.FormValue(a)) // want "the statement contains the text"
}`},
		"arguments that the code adds to themselves": {report.RuleRequestInCommand, `
func Command(r *http.Request, args []string) {
	args = append(args, args...) // [N]
	exec.Command("sh", args...).Run()
	exec.Command("sh", "-c", "ping "+r.FormValue("host")).Run() // want "the command for the shell contains the text"
}`},
		"seed that the code adds to itself": {report.RulePredictableSecret, `
func newPassword() string {
	seed := time.Now().UnixNano()
	seed += seed // [N]
	return fmt.Sprint(rand.New(rand.NewSource(seed)).Int63()) // want "makes its result with math/rand"
}`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			runRule(t, tc.rule, manyWays(tc.code))
		})
	}
}

// manyWays returns the source of a package with code, in which 28 lines replace each line with N.
func manyWays(code string) string {
	var b strings.Builder
	b.WriteString("package p\n\nimport (\n")
	for _, path := range []string{"context", "database/sql", "fmt", "math/rand", "net", "net/http", "os/exec", "time"} {
		if strings.Contains(code, path[strings.LastIndex(path, "/")+1:]+".") {
			b.WriteString(strconv.Quote(path) + "\n")
		}
	}
	b.WriteString(")\n")
	for line := range strings.Lines(code) {
		if !strings.Contains(line, "[N]") {
			b.WriteString(line)
			continue
		}
		for i := range 28 {
			b.WriteString(strings.ReplaceAll(line, "N", strconv.Itoa(i)))
		}
	}
	return b.String()
}
