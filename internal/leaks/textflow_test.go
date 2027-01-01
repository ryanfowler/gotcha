package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestTextWaysToSQL has the ways that a text of a request can go before it becomes a part of a statement: results, fields,
// lists, maps, loops, builders, and functions that fill a struct.
func TestTextWaysToSQL(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleRequestInSQL, map[string]string{
		"github.com/gin-gonic/gin/gin.go": `package gin

type Context struct{}

func (c *Context) Bind(obj any) error           { return nil }
func (c *Context) Get(key string) (any, bool)   { return nil, false }
func (c *Context) JSON(code int, obj any)       {}
`,
		"store/store.go": `package store

import "database/sql"

type Filter struct{ Name, Order string }

type Store struct{ DB *sql.DB }

func (s *Store) ByName(name string) { s.DB.Query("SELECT * FROM a WHERE n = '" + name + "'") }
func (s *Store) ByFilter(f Filter)   { s.DB.Query("SELECT * FROM a WHERE n = '" + f.Name + "'") }
func (s *Store) ByFilterP(f *Filter) { s.DB.Query("SELECT * FROM a WHERE n = '" + f.Name + "'") }
func Where(name string) string       { return "n = '" + name + "'" }

type Finder interface{ ByName(name string) }
`,
		"p/p.go": `package p

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
	"store"
)

var db *sql.DB
var st = &store.Store{}
var finder store.Finder = st

type server struct {
	db   *sql.DB
	find store.Finder
}

func q(s string) { db.Query("SELECT * FROM a WHERE " + s) }

func BadDirect(w http.ResponseWriter, r *http.Request)  { db.Query("SELECT " + r.FormValue("n")) } // want "the statement contains the text that FormValue gives"
func BadParam(w http.ResponseWriter, r *http.Request)   { q(r.FormValue("n")) } // want "q puts the text that FormValue gives into the statement at p.go:26"
func BadPkg(w http.ResponseWriter, r *http.Request)     { st.ByName(r.FormValue("n")) } // want "ByName puts the text that FormValue gives into the statement at store.go:9"
func BadIface(w http.ResponseWriter, r *http.Request)   { finder.ByName(r.FormValue("n")) } // want "ByName puts the text that FormValue gives into the statement at store.go:9"

func name(r *http.Request) string { return r.FormValue("n") }
func BadResult(w http.ResponseWriter, r *http.Request) { db.Query("SELECT " + name(r)) } // want "the statement contains the text of the request that name reads at p.go:33"
func name2(r *http.Request) (string, error) {
	n := r.URL.Query().Get("n")
	if n == "" {
		return "", fmt.Errorf("no name")
	}
	return n, nil
}
func BadResult2(w http.ResponseWriter, r *http.Request) {
	n, err := name2(r)
	if err != nil {
		return
	}
	db.Query("SELECT " + n) // want "the statement contains the text of the request that name2 reads at p.go:36"
}
func BadBuild(w http.ResponseWriter, r *http.Request) {
	db.Query("SELECT * FROM a WHERE " + store.Where(r.FormValue("n"))) // want "the statement contains the text that FormValue gives"
}
func BadIndex(w http.ResponseWriter, r *http.Request) { db.Query("SELECT " + r.URL.Query()["n"][0]) } // want "the statement contains the text that Query gives"
func BadRange(w http.ResponseWriter, r *http.Request) {
	for k := range r.URL.Query() {
		db.Query("SELECT " + k) // want "the statement contains the text that Query gives"
	}
}
func BadRangeval(w http.ResponseWriter, r *http.Request) {
	for _, vs := range r.URL.Query() {
		for _, v := range vs {
			db.Query("SELECT " + v) // want "the statement contains the text that Query gives"
		}
	}
}
func BadAppendjoin(w http.ResponseWriter, r *http.Request) {
	var parts []string
	for k, v := range r.URL.Query() {
		parts = append(parts, k+"='"+v[0]+"'")
	}
	db.Query("SELECT * FROM a WHERE " + strings.Join(parts, " AND ")) // want "the statement contains the text that Query gives"
}
func where(r *http.Request) (string, error) {
	var parts []string
	for k, v := range r.URL.Query() {
		parts = append(parts, fmt.Sprintf("%s='%s'", k, v[0]))
	}
	return strings.Join(parts, " AND "), nil
}
func BadPrest(w http.ResponseWriter, r *http.Request) {
	s, err := where(r)
	if err != nil {
		return
	}
	db.Query("SELECT * FROM a WHERE " + s) // want "the statement contains the text of the request that where reads at p.go:74"
}
func BadBuilder(w http.ResponseWriter, r *http.Request) {
	var b strings.Builder
	b.WriteString("SELECT * FROM a WHERE n='")
	b.WriteString(r.FormValue("n"))
	b.WriteString("'")
	db.Query(b.String()) // want "the statement contains the text that FormValue gives"
}
func BadBuffer(w http.ResponseWriter, r *http.Request) {
	b := new(bytes.Buffer)
	fmt.Fprintf(b, "SELECT * FROM a WHERE n='%s'", r.FormValue("n"))
	db.Query(b.String()) // want "the statement contains the text that FormValue gives"
}

type body struct {
	Name string
	Cols []string
	In   struct{ X string }
}

func BadJson(w http.ResponseWriter, r *http.Request) {
	var b body
	if json.NewDecoder(r.Body).Decode(&b) != nil {
		return
	}
	db.Query("SELECT " + b.Name) // want "the statement contains the field Name of the request"
}
func BadJsonslice(w http.ResponseWriter, r *http.Request) {
	var b body
	if json.NewDecoder(r.Body).Decode(&b) != nil {
		return
	}
	db.Query("SELECT " + strings.Join(b.Cols, ",")) // want "the statement contains the field Cols of the request"
}
func BadJsonelem(w http.ResponseWriter, r *http.Request) {
	var b body
	if json.NewDecoder(r.Body).Decode(&b) != nil {
		return
	}
	for _, c := range b.Cols {
		db.Query("SELECT " + c) // want "the statement contains the field Cols of the request"
	}
}
func use(b body)   { db.Query("SELECT " + b.Name) }
func useP(b *body) { db.Query("SELECT " + b.Name) }
func BadStructarg(w http.ResponseWriter, r *http.Request) {
	var b body
	if json.NewDecoder(r.Body).Decode(&b) != nil {
		return
	}
	use(b) // want "use puts the field Name of the request into the statement at p.go:128"
}
func BadStructptr(w http.ResponseWriter, r *http.Request) {
	var b body
	if json.NewDecoder(r.Body).Decode(&b) != nil {
		return
	}
	useP(&b) // want "useP puts the field Name of the request into the statement at p.go:129"
}
func BadFilter(w http.ResponseWriter, r *http.Request) {
	st.ByFilter(store.Filter{Name: r.FormValue("n")}) // want "ByFilter puts the text that FormValue gives into the statement at store.go:10"
}
func BadFilterP(w http.ResponseWriter, r *http.Request) {
	st.ByFilterP(&store.Filter{Name: r.FormValue("n")}) // want "ByFilterP puts the text that FormValue gives into the statement at store.go:11"
}
func decode(r *http.Request, v any) error { return json.NewDecoder(r.Body).Decode(v) }
func BadDecodehelper(w http.ResponseWriter, r *http.Request) {
	var b body
	if decode(r, &b) != nil {
		return
	}
	db.Query("SELECT " + b.Name) // want "the statement contains the field Name of the request"
}
func BadReadall(w http.ResponseWriter, r *http.Request) {
	data, _ := io.ReadAll(r.Body)
	db.Query(fmt.Sprintf("SELECT '%s'", string(data))) // want "the statement contains the text that ReadAll gives"
}
func BadHeader(w http.ResponseWriter, r *http.Request) { db.Query("SELECT " + r.Header.Get("X-Name")) } // want "the statement contains the text that Get gives"
func BadPath(w http.ResponseWriter, r *http.Request)   { db.Query("SELECT '" + r.URL.Path + "'") } // want "the statement contains the text in URL of the request"
func BadTrimpath(w http.ResponseWriter, r *http.Request) {
	db.Query("SELECT '" + strings.TrimPrefix(r.URL.Path, "/a/") + "'") // want "the statement contains the text in URL of the request"
}
func BadCookie(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie("n")
	if err != nil {
		return
	}
	db.Query("SELECT '" + c.Value + "'") // want "the statement contains the text that Cookie gives"
}
func BadClosure(w http.ResponseWriter, r *http.Request) {
	n := r.FormValue("n")
	func() { db.Query("SELECT '" + n + "'") }() // want "the statement contains the text that FormValue gives"
}
func BadAddassign(w http.ResponseWriter, r *http.Request) {
	s := "SELECT * FROM a WHERE 1=1"
	if n := r.FormValue("n"); n != "" {
		s += " AND n='" + n + "'"
	}
	if n := r.FormValue("m"); n != "" {
		s += fmt.Sprintf(" AND m='%s'", n)
	}
	db.Query(s) // want "the statement contains the text that FormValue gives"
}
func BadMap(w http.ResponseWriter, r *http.Request) {
	m := map[string]string{"n": r.FormValue("n")}
	for k, v := range m {
		db.Query("SELECT " + k + v) // want "the statement contains the text that FormValue gives"
	}
}
func BadSplit(w http.ResponseWriter, r *http.Request) {
	for _, p := range strings.Split(r.FormValue("n"), ",") {
		db.Query("SELECT '" + p + "'") // want "the statement contains the text that FormValue gives"
	}
}
func BadValues(w http.ResponseWriter, r *http.Request) { byValues(r.URL.Query()) }
func byValues(v url.Values)                             { db.Query("SELECT '" + v.Get("n") + "'") } // want "the statement contains the text that Get gives"
func BadVariadic(w http.ResponseWriter, r *http.Request) {
	run("SELECT", r.FormValue("n")) // want "run puts the text that FormValue gives into the statement at p.go:204"
}
func run(parts ...string) { db.Query(strings.Join(parts, " ")) }
func (s *server) BadField(w http.ResponseWriter, r *http.Request) {
	s.find.ByName(r.FormValue("n")) // want "ByName puts the text that FormValue gives into the statement at store.go:9"
}
// SilentReplace: a replacement is possibly a correction.
func SilentReplace(w http.ResponseWriter, r *http.Request) {
	db.Query("SELECT '" + strings.ReplaceAll(r.FormValue("n"), "\n", "") + "'")
}
func BadForm(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	db.Query("SELECT '" + r.Form["n"][0] + "'") // want "the statement contains the text in Form of the request"
}
func BadStmt(w http.ResponseWriter, r *http.Request) {
	stmt, _ := db.Prepare("SELECT '" + r.FormValue("n") + "'") // want "the statement contains the text that FormValue gives"
	_ = stmt
}
func BadLength(w http.ResponseWriter, r *http.Request) {
	n := r.FormValue("n")
	if len(n) > 20 {
		return
	}
	db.Query("SELECT '" + n + "'") // want "the statement contains the text that FormValue gives"
}
func BadLog(w http.ResponseWriter, r *http.Request) {
	n := r.FormValue("n")
	fmt.Println("find", n)
	db.Query("SELECT '" + n + "'") // want "the statement contains the text that FormValue gives"
	json.NewEncoder(w).Encode(map[string]string{"n": n})
}

// BadFilters reads the names of columns and their operators from the names of the parameters.
func BadFilters(w http.ResponseWriter, r *http.Request) {
	where, err := filters(r)
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	db.Query("SELECT * FROM a WHERE " + where) // want "the statement contains the text of the request that filters reads"
}

func filters(r *http.Request) (where string, err error) {
	var all []string
	for key, values := range r.URL.Query() {
		if strings.HasPrefix(key, "_") {
			continue
		}
		parts := strings.Split(key, ":")
		for _, value := range values {
			if value == "" {
				continue
			}
			if len(parts) > 1 && parts[1] != "text" {
				return "", fmt.Errorf("unknown type %s", parts[1])
			}
			all = append(all, fmt.Sprintf("%s = '%d'", parts[0], len(value)))
		}
	}
	for i, one := range all {
		if i > 0 {
			where += " AND "
		}
		where += one
	}
	return where, nil
}

// BadContext reads a different value from the request after the body.
func BadContext(c *gin.Context) {
	var b struct{ Name string }
	if err := c.Bind(&b); err != nil {
		return
	}
	if _, ok := c.Get("user"); !ok {
		c.JSON(401, nil)
		return
	}
	db.Query("SELECT * FROM a WHERE n = '" + b.Name + "'") // want "the statement contains the field Name of the request"
}

// BadRunPart gives a statement with a text of the client to a function that runs a full statement.
func BadRunPart(w http.ResponseWriter, r *http.Request) {
	runSQL("SELECT * FROM a WHERE n = " + r.FormValue("n")) // want "runSQL puts the text that FormValue gives into the statement"
}
func runSQL(sql string) { db.Query(sql) }

// BadReply writes the text into the reply after the statement. This changes nothing for the statement.
func BadReply(w http.ResponseWriter, r *http.Request) {
	n := r.FormValue("n")
	reply := map[string]string{}
	if err := r.Context().Err(); err != nil {
		return
	}
	if len(reply) > 0 {
		return
	}
	db.Query("SELECT '" + n + "'") // want "the statement contains the text that FormValue gives"
	reply["n"] = n
	json.NewEncoder(w).Encode(reply)
}
`,
	}, "store", "p")
}

// TestExaminedTextInSQL has the ways to examine or replace a text before it becomes a part of a statement.
func TestExaminedTextInSQL(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleRequestInSQL, `package p

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var db *sql.DB
var word = regexp.MustCompile("^[a-z]+$")
var allowed = map[string]bool{"a": true}
var list = []string{"a", "b"}

func q(s string) { db.Query("SELECT " + s) }

func GoodFound(w http.ResponseWriter, r *http.Request) {
	n, found := r.FormValue("n"), false
	for _, a := range list {
		if a == n {
			found = true
		}
	}
	if !found {
		return
	}
	db.Query("SELECT " + n)
}
func GoodIndex(w http.ResponseWriter, r *http.Request) {
	n, at := r.FormValue("n"), -1
	for i, a := range list {
		if a == n {
			at = i
			break
		}
	}
	if at < 0 {
		return
	}
	db.Query("SELECT " + n)
}
func GoodValid(w http.ResponseWriter, r *http.Request) {
	n := r.FormValue("n")
	valid := false
	if n == "a" || n == "b" {
		valid = true
	}
	if !valid {
		return
	}
	db.Query("SELECT " + n)
}
func GoodDefault(w http.ResponseWriter, r *http.Request) {
	n := r.FormValue("n")
	if !allowed[n] {
		n = "id"
	}
	db.Query("SELECT " + n)
}
func GoodHelperdefault(w http.ResponseWriter, r *http.Request) { db.Query("SELECT " + order(r)) }
func order(r *http.Request) string {
	switch o := r.FormValue("o"); o {
	case "asc", "desc":
		return o
	}
	return "asc"
}
func GoodChars(w http.ResponseWriter, r *http.Request) {
	n := r.FormValue("n")
	for _, c := range n {
		if c < 'a' || c > 'z' {
			return
		}
	}
	db.Query("SELECT " + n)
}

type body struct {
	Name string
	Cols []string
}

func (b *body) check() error {
	if !word.MatchString(b.Name) {
		return errors.New("name")
	}
	return nil
}
func GoodMethod(w http.ResponseWriter, r *http.Request) {
	var b body
	if json.NewDecoder(r.Body).Decode(&b) != nil || b.check() != nil {
		return
	}
	db.Query("SELECT " + b.Name)
}
func GoodCols(w http.ResponseWriter, r *http.Request) {
	var b body
	json.NewDecoder(r.Body).Decode(&b)
	for _, c := range b.Cols {
		if !slices.Contains(list, c) {
			return
		}
	}
	db.Query("SELECT " + strings.Join(b.Cols, ","))
}
func GoodSkip(w http.ResponseWriter, r *http.Request) {
	var cols []string
	for k := range r.URL.Query() {
		if !allowed[k] {
			continue
		}
		cols = append(cols, k)
	}
	db.Query("SELECT " + strings.Join(cols, ","))
}
func decode(r *http.Request) (*body, error) {
	b := new(body)
	if err := json.NewDecoder(r.Body).Decode(b); err != nil {
		return nil, err
	}
	if err := b.check(); err != nil {
		return nil, err
	}
	return b, nil
}
func GoodDecode(w http.ResponseWriter, r *http.Request) {
	b, err := decode(r)
	if err != nil {
		return
	}
	db.Query("SELECT " + b.Name)
}
func GoodNormalize(w http.ResponseWriter, r *http.Request) {
	var b body
	json.NewDecoder(r.Body).Decode(&b)
	b.normalize()
	db.Query("SELECT " + b.Name)
}
func (b *body) normalize() {
	if !word.MatchString(b.Name) {
		b.Name = "x"
	}
}
func GoodAtoi(w http.ResponseWriter, r *http.Request) {
	n := r.FormValue("n")
	id, err := strconv.Atoi(n)
	if err != nil || id == 0 {
		http.Error(w, "bad", 400)
		return
	}
	db.Query("SELECT " + n)
}
func GoodReset(w http.ResponseWriter, r *http.Request) {
	n := r.FormValue("n")
	n = strconv.Quote("x")
	db.Query("SELECT " + n)
}
func GoodQuote(w http.ResponseWriter, r *http.Request) {
	db.Query("SELECT '" + esc(r.FormValue("n")) + "'")
}
func esc(s string) string { return strings.NewReplacer("'", "''").Replace(s) }
func GoodCaller(w http.ResponseWriter, r *http.Request) {
	n := r.FormValue("n")
	if err := name(n); err != nil {
		return
	}
	q(n)
}
func name(n string) error {
	if !word.MatchString(n) {
		return errors.New("bad")
	}
	return nil
}
func GoodContains(w http.ResponseWriter, r *http.Request) {
	n := r.FormValue("n")
	if strings.Contains(n, "'") {
		return
	}
	db.Query("SELECT '" + n + "'")
}
func GoodClient(w http.ResponseWriter, r *http.Request) {
	resp, err := http.Get("http://known/x")
	if err != nil {
		return
	}
	var b body
	json.NewDecoder(resp.Body).Decode(&b)
	db.Query("SELECT '" + b.Name + "' " + resp.Header.Get("X"))
}
func GoodField(w http.ResponseWriter, r *http.Request) {
	b := body{Name: r.FormValue("n")}
	if err := b.check(); err != nil {
		return
	}
	db.Query("SELECT '" + b.Name + "'")
}
func GoodCtx(w http.ResponseWriter, r *http.Request) {
	cols := map[string]string{"a": "x"}
	col, ok := cols[r.FormValue("n")]
	if !ok {
		return
	}
	db.Query("SELECT '" + col + "'")
}
func GoodCount(w http.ResponseWriter, r *http.Request) {
	n := r.FormValue("n")
	var count int
	db.QueryRow("SELECT count(*) FROM cols WHERE name = ?", n).Scan(&count)
	if count == 0 {
		return
	}
	db.Query("SELECT " + n)
}
func GoodArgs(w http.ResponseWriter, r *http.Request) {
	var where []string
	var args []any
	if n := r.FormValue("n"); n != "" {
		args = append(args, n)
		where = append(where, fmt.Sprintf("n = $%d", len(args)))
	}
	db.Query("SELECT * FROM a WHERE "+strings.Join(where, " AND "), args...)
}
func GoodFields(w http.ResponseWriter, r *http.Request) {
	b := body{Name: "id", Cols: []string{r.FormValue("n")}}
	db.Query("SELECT "+b.Name, b.Cols[0])
}
func check2(w http.ResponseWriter, n string) bool {
	if !word.MatchString(n) {
		http.Error(w, "bad", 400)
		return false
	}
	return true
}
func GoodBool(w http.ResponseWriter, r *http.Request) {
	n := r.FormValue("n")
	if !check2(w, n) {
		return
	}
	db.Query("SELECT " + n)
}
func GoodErrs(w http.ResponseWriter, r *http.Request) {
	n := r.FormValue("n")
	errs := map[string]string{}
	if !word.MatchString(n) {
		errs["n"] = "bad"
	}
	if len(errs) > 0 {
		return
	}
	db.Query("SELECT " + n)
}
func GoodErrlist(w http.ResponseWriter, r *http.Request) {
	n := r.FormValue("n")
	var errs []string
	if !word.MatchString(n) {
		errs = append(errs, "bad")
	}
	if len(errs) > 0 {
		return
	}
	db.Query("SELECT " + n)
}
func GoodErr(w http.ResponseWriter, r *http.Request) {
	n := r.FormValue("n")
	var err error
	if !word.MatchString(n) {
		err = errors.New("bad")
	}
	if err != nil {
		return
	}
	db.Query("SELECT " + n)
}
func GoodLength(w http.ResponseWriter, r *http.Request) {
	n := r.FormValue("n")
	if len(word.FindString(n)) != len(n) {
		return
	}
	db.Query("SELECT " + n)
}
func GoodLookup(w http.ResponseWriter, r *http.Request) {
	n := r.FormValue("n")
	if _, ok := allowed[strings.ToLower(n)]; !ok {
		return
	}
	db.Query("SELECT " + n)
}
func GoodCleaned(w http.ResponseWriter, r *http.Request) {
	n := r.FormValue("n")
	if c := strings.Trim(n, "0123456789"); c != "" {
		return
	}
	db.Query("SELECT " + n)
}
// GoodConsole and GoodRun run the statement of the client on purpose.
func GoodConsole(w http.ResponseWriter, r *http.Request) {
	db.Query(strings.TrimSpace(r.FormValue("sql")))
}
func GoodRun(w http.ResponseWriter, r *http.Request) { runSQL(statement(r)) }
func runSQL(sql string)                              { db.Query(sql) }
func statement(r *http.Request) string               { return r.FormValue("sql") }
func GoodShort(w http.ResponseWriter, r *http.Request) {
	n := r.FormValue("n")
	if len(n) != 1 {
		return
	}
	db.Query("SELECT '" + n + "'")
}
`)
}

// TestChangedTextInSQL has functions that replace a text or a part of it, or select a known one.
func TestChangedTextInSQL(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleRequestInSQL, `package p

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode"
)

var db *sql.DB

func GoodSplitjoin(w http.ResponseWriter, r *http.Request) {
	db.Query("SELECT '" + strings.Join(strings.Split(r.FormValue("n"), "'"), "''") + "'")
}
func escape(s string) string {
	var b strings.Builder
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\'' {
			b.WriteString(s[start:i])
			b.WriteString("''")
			start = i + 1
		}
	}
	b.WriteString(s[start:])
	return b.String()
}
func GoodEscape(w http.ResponseWriter, r *http.Request) {
	db.Query("SELECT '" + escape(r.FormValue("n")) + "'")
}
func clean(s string) string {
	if !strings.ContainsAny(s, "';") {
		return s
	}
	return ""
}
func GoodClean(w http.ResponseWriter, r *http.Request) { db.Query("SELECT '" + clean(r.FormValue("n")) + "'") }

type req struct{ Sort, Dir string }

func (q *req) fix() {
	switch q.Sort {
	case "a", "b":
	default:
		q.Sort = "a"
	}
	if q.Dir != "asc" {
		q.Dir = "desc"
	}
}
func GoodFix(w http.ResponseWriter, r *http.Request) {
	q := &req{Sort: r.FormValue("s"), Dir: r.FormValue("d")}
	q.fix()
	db.Query("SELECT * FROM a ORDER BY " + q.Sort + " " + q.Dir)
}
func parse(r *http.Request) (*req, error) {
	q := &req{Sort: r.FormValue("s"), Dir: r.FormValue("d")}
	q.fix()
	return q, nil
}
func GoodParse(w http.ResponseWriter, r *http.Request) {
	q, err := parse(r)
	if err != nil {
		return
	}
	db.Query("SELECT * FROM a ORDER BY " + q.Sort + " " + q.Dir)
}
func GoodMap(w http.ResponseWriter, r *http.Request) {
	f := strings.Map(func(c rune) rune {
		if unicode.IsLetter(c) {
			return c
		}
		return -1
	}, r.FormValue("n"))
	db.Query("SELECT " + f)
}
func GoodFilter(w http.ResponseWriter, r *http.Request) {
	var out []string
	for _, f := range strings.Split(r.FormValue("n"), ",") {
		switch f {
		case "a", "b":
			out = append(out, f)
		}
	}
	db.Query("SELECT " + strings.Join(out, ","))
}
func GoodSeen(w http.ResponseWriter, r *http.Request) {
	f := strings.FieldsFunc(r.FormValue("n"), func(c rune) bool { return !unicode.IsLetter(c) })
	db.Query("SELECT " + strings.Join(f, ","))
}

type kind string

func (k kind) ok() bool { return k == "a" || k == "b" }
func GoodKind(w http.ResponseWriter, r *http.Request) {
	k := kind(r.FormValue("n"))
	if !k.ok() {
		return
	}
	db.Query("SELECT " + string(k))
}
func (k *kind) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	if s != "a" {
		return errors.New("bad")
	}
	*k = kind(s)
	return nil
}
func GoodUnmarshal(w http.ResponseWriter, r *http.Request) {
	var b struct{ K kind }
	if json.NewDecoder(r.Body).Decode(&b) != nil {
		return
	}
	db.Query("SELECT " + string(b.K))
}
func GoodWhere(w http.ResponseWriter, r *http.Request) {
	where, args := "1=1", []any{}
	for k, v := range map[string]string{"name": r.FormValue("n"), "x": r.FormValue("x")} {
		if v != "" {
			args = append(args, v)
			where += fmt.Sprintf(" AND %s = $%d", k, len(args))
		}
	}
	db.Query("SELECT * FROM a WHERE "+where, args...)
}
func GoodIn(w http.ResponseWriter, r *http.Request) {
	ids := strings.Split(r.FormValue("ids"), ",")
	marks, args := make([]string, len(ids)), make([]any, len(ids))
	for i, id := range ids {
		marks[i], args[i] = "?", id
	}
	db.Query("SELECT * FROM a WHERE id IN ("+strings.Join(marks, ",")+")", args...)
}
func GoodUpdate(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	json.NewDecoder(r.Body).Decode(&body)
	var set []string
	var args []any
	for _, f := range []string{"a", "b"} {
		if v, ok := body[f]; ok {
			set = append(set, f+"=?")
			args = append(args, v)
		}
	}
	db.Query("UPDATE a SET "+strings.Join(set, ","), args...)
}
func order(sort string) string {
	col, desc := sort, false
	if strings.HasPrefix(sort, "-") {
		col, desc = sort[1:], true
	}
	known := map[string]string{"n": "name"}
	c, ok := known[col]
	if !ok {
		c = "id"
	}
	if desc {
		c += " DESC"
	}
	return c
}
func GoodOrder(w http.ResponseWriter, r *http.Request) { db.Query("SELECT * FROM a ORDER BY " + order(r.FormValue("s"))) }
func strip(s string) string {
	for _, c := range []string{"'", "\""} {
		s = strings.ReplaceAll(s, c, "")
	}
	return s
}
func GoodStrip(w http.ResponseWriter, r *http.Request) {
	db.Query("SELECT '" + strip(r.FormValue("n")) + "'")
}
func GoodUser(w http.ResponseWriter, r *http.Request) {
	var table string
	db.QueryRow("SELECT t FROM users WHERE name = ?", r.FormValue("n")).Scan(&table)
	db.Query("SELECT * FROM " + table)
}
`)
}

// TestElementsInSQL has lists and maps with a text of a request at only one of the constant indexes and keys.
func TestElementsInSQL(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleRequestInSQL, `package p

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
)

var db *sql.DB
var word = regexp.MustCompile("^[a-z]+$")

func q(col string, args ...any) { db.Query("SELECT "+col+" FROM t WHERE v = ?", args...) }

func GoodOtherKey(w http.ResponseWriter, r *http.Request) {
	m := map[string]string{}
	m["safe"] = "id"
	m["unsafe"] = r.FormValue("v")
	db.Query("SELECT "+m["safe"]+" FROM t WHERE v = ?", m["unsafe"])
}
func GoodSecondStore(w http.ResponseWriter, r *http.Request) {
	m := map[string]string{"col": r.FormValue("col")}
	m["col"] = "id"
	db.Query("SELECT " + m["col"] + " FROM t")
}
func column(m map[string]string) string { return m["col"] }
func GoodHelper(w http.ResponseWriter, r *http.Request) {
	m := map[string]string{"col": r.FormValue("col")}
	m["col"] = "id"
	db.Query("SELECT " + column(m) + " FROM t")
}
func GoodHelperOtherKey(w http.ResponseWriter, r *http.Request) {
	db.Query("SELECT " + column(map[string]string{"col": "id", "v": r.FormValue("v")}) + " FROM t")
}
func byColumn(m map[string]string) { db.Query("SELECT "+m["col"]+" FROM t WHERE v = ?", m["v"]) }
func GoodSinkOtherKey(w http.ResponseWriter, r *http.Request) {
	byColumn(map[string]string{"col": "id", "v": r.FormValue("v")})
}
func GoodSlashInKey(w http.ResponseWriter, r *http.Request) {
	m := map[string]string{"a/b": "id", "a/c": r.FormValue("v")}
	db.Query("SELECT " + m["a/b"])
}
func GoodIndex(w http.ResponseWriter, r *http.Request) {
	s := []string{"id", r.FormValue("v")}
	db.Query("SELECT "+s[0]+" FROM t WHERE v = ?", s[1])
}
func GoodArray(w http.ResponseWriter, r *http.Request) {
	s := [2]string{"id", r.FormValue("v")}
	db.Query("SELECT "+s[0]+" FROM t WHERE v = ?", s[1])
}
func GoodIndexStore(w http.ResponseWriter, r *http.Request) {
	s := []string{r.FormValue("v")}
	s[0] = "id"
	db.Query("SELECT " + s[0] + " FROM t")
}
func GoodIndexOfSplit(w http.ResponseWriter, r *http.Request) {
	s := strings.Split(r.FormValue("v"), ",")
	s[0] = "id"
	db.Query("SELECT " + s[0] + " FROM t")
}
func first(s []string) string { return s[0] }
func GoodFirst(w http.ResponseWriter, r *http.Request) {
	db.Query("SELECT " + first([]string{"id", r.FormValue("v")}) + " FROM t")
}
func pair(r *http.Request) []string { return []string{"id", r.FormValue("v")} }
func GoodPair(w http.ResponseWriter, r *http.Request) { db.Query("SELECT " + pair(r)[0]) }
func GoodPart(w http.ResponseWriter, r *http.Request) {
	s := []string{r.FormValue("v"), "id", "name"}
	s = s[1:]
	db.Query("SELECT " + s[0])
}
func GoodAppend(w http.ResponseWriter, r *http.Request) {
	s := append([]string{"id"}, r.FormValue("v"))
	db.Query("SELECT " + s[0])
	s = append(s, "name")
	db.Query("SELECT " + s[2])
}
func GoodAppendInLoop(w http.ResponseWriter, r *http.Request) {
	s := []string{"id"}
	for _, v := range r.URL.Query()["v"] {
		s = append(s, v)
	}
	db.Query("SELECT " + s[0])
}
func GoodFieldKey(w http.ResponseWriter, r *http.Request) {
	var b struct{ Filters map[string]string }
	if json.NewDecoder(r.Body).Decode(&b) != nil {
		return
	}
	b.Filters["col"] = "id"
	db.Query("SELECT " + b.Filters["col"])
}

func BadKey(w http.ResponseWriter, r *http.Request) {
	m := map[string]string{"safe": "id", "unsafe": r.FormValue("v")}
	db.Query("SELECT " + m["unsafe"]) // want "the statement contains the text that FormValue gives"
}
func BadUnknownKey(w http.ResponseWriter, r *http.Request, key string) {
	m := map[string]string{"safe": "id", "unsafe": r.FormValue("v")}
	db.Query("SELECT " + m[key]) // want "the statement contains the text that FormValue gives"
}
func BadUnknownStore(w http.ResponseWriter, r *http.Request, key string) {
	m := map[string]string{"col": r.FormValue("col")}
	m[key] = "id"
	db.Query("SELECT " + m["col"]) // want "the statement contains the text that FormValue gives"
}
func fill(m map[string]string, key string) {
	m[key] = "id"
	db.Query("SELECT " + m["col"])
}
func BadFill(w http.ResponseWriter, r *http.Request) {
	fill(map[string]string{"col": r.FormValue("col")}, "id") // want "fill puts the text that FormValue gives into the statement"
}
func BadHelperKey(w http.ResponseWriter, r *http.Request) {
	db.Query("SELECT " + column(map[string]string{"col": r.FormValue("v")})) // want "the statement contains the text that FormValue gives"
}
func BadSinkKey(w http.ResponseWriter, r *http.Request) {
	byColumn(map[string]string{"col": r.FormValue("col"), "v": "1"}) // want "byColumn puts the text that FormValue gives into the statement"
}
func BadBodyKey(w http.ResponseWriter, r *http.Request) {
	var b map[string]string
	if json.NewDecoder(r.Body).Decode(&b) != nil {
		return
	}
	if !word.MatchString(b["name"]) {
		return
	}
	db.Query("SELECT '" + b["mail"] + "'") // want "the statement contains a text of the request"
}
func GoodBodyKey(w http.ResponseWriter, r *http.Request) {
	var b map[string]string
	if json.NewDecoder(r.Body).Decode(&b) != nil {
		return
	}
	if !word.MatchString(b["mail"]) {
		return
	}
	db.Query("SELECT '" + b["mail"] + "'")
}
func BadIndex(w http.ResponseWriter, r *http.Request) {
	s := []string{"id", r.FormValue("v")}
	db.Query("SELECT " + s[1]) // want "the statement contains the text that FormValue gives"
}
func BadIndexStore(w http.ResponseWriter, r *http.Request) {
	s := make([]string, 2)
	s[0] = "id"
	s[1] = r.FormValue("v")
	db.Query("SELECT " + strings.Join(s, ",")) // want "the statement contains the text that FormValue gives"
}
func BadPair(w http.ResponseWriter, r *http.Request) { db.Query("SELECT " + pair(r)[1]) } // want "the statement contains the text of the request that pair reads"
func BadPairs(w http.ResponseWriter, r *http.Request) {
	db.Query("SELECT " + strings.Join(pair(r), ",")) // want "the statement contains the text of the request that pair reads"
}
func BadPart(w http.ResponseWriter, r *http.Request) {
	s := []string{"id", "name", r.FormValue("v")}
	db.Query("SELECT " + s[1:][1]) // want "the statement contains the text that FormValue gives"
}
func BadAppend(w http.ResponseWriter, r *http.Request) {
	s := append([]string{"id"}, "name", r.FormValue("v"))
	db.Query("SELECT " + s[2]) // want "the statement contains the text that FormValue gives"
}
func BadAppendInLoop(w http.ResponseWriter, r *http.Request) {
	var s []string
	for _, v := range r.URL.Query()["v"] {
		s = append(s, v)
	}
	db.Query("SELECT " + s[0]) // want "the statement contains the text that Query gives"
}
func BadLaterStore(w http.ResponseWriter, r *http.Request) {
	m := map[string]string{"col": r.FormValue("col")}
	db.Query("SELECT " + m["col"]) // want "the statement contains the text that FormValue gives"
	m["col"] = "id"
}
func BadSplitPart(w http.ResponseWriter, r *http.Request) {
	s := strings.Split(r.FormValue("v"), ":")
	if len(s) != 2 || s[0] != "name" {
		return
	}
	db.Query("SELECT '" + s[1] + "'") // want "the statement contains the text that FormValue gives"
}
func GoodSplitPart(w http.ResponseWriter, r *http.Request) {
	s := strings.Split(r.FormValue("v"), ":")
	if len(s) != 2 || !word.MatchString(s[1]) {
		return
	}
	db.Query("SELECT '" + s[1] + "'")
}

func GoodReset(w http.ResponseWriter, r *http.Request) {
	var b strings.Builder
	b.WriteString(r.FormValue("v"))
	w.Write([]byte(b.String()))
	b.Reset()
	b.WriteString("SELECT 1")
	db.Query("" + b.String())
}
func GoodBufferReset(w http.ResponseWriter, r *http.Request) {
	b := new(bytes.Buffer)
	b.WriteString(r.FormValue("v"))
	b.Reset()
	db.Query("SELECT 1" + b.String())
}
func GoodTruncate(w http.ResponseWriter, r *http.Request) {
	var b bytes.Buffer
	b.WriteString(r.FormValue("v"))
	b.Truncate(0)
	db.Query("SELECT 1" + b.String())
}
func BadTruncate(w http.ResponseWriter, r *http.Request) {
	var b bytes.Buffer
	b.WriteString(r.FormValue("v"))
	b.WriteString(",")
	b.Truncate(b.Len() - 1)
	db.Query("SELECT " + b.String()) // want "the statement contains the text that FormValue gives"
}
func BadReset(w http.ResponseWriter, r *http.Request) {
	var b strings.Builder
	b.Reset()
	b.WriteString(r.FormValue("v"))
	db.Query("SELECT " + b.String()) // want "the statement contains the text that FormValue gives"
	b.Reset()
}

func logReset(s *string) { *s = "id" }
func GoodLogReset(w http.ResponseWriter, r *http.Request) {
	s := r.FormValue("v")
	logReset(&s)
	db.Query("SELECT " + s)
}

type input struct{ Name string }

func (i *input) logReset() { i.Name = "id" }
func (i *input) set(s string) { i.Name = s }
func GoodLogMethod(w http.ResponseWriter, r *http.Request) {
	i := input{r.FormValue("v")}
	i.logReset()
	db.Query("SELECT " + i.Name)
}
func show(s *string) { println(*s) }
func BadShow(w http.ResponseWriter, r *http.Request) {
	s := r.FormValue("v")
	show(&s)
	db.Query("SELECT " + s) // want "the statement contains the text that FormValue gives"
}

func check(s string) error {
	if !word.MatchString(s) {
		return errors.New("bad")
	}
	return nil
}
func BadOtherName(w http.ResponseWriter, r *http.Request, k1, k2 string) {
	if check(r.FormValue(k1)) != nil || check(r.FormValue("a long name of a column")) != nil {
		return
	}
	db.Query("SELECT " + r.FormValue("a long name of a table")) // want "the statement contains the text that FormValue gives"
	db.Query("SELECT " + r.FormValue(k2)) // want "the statement contains the text that FormValue gives"
}
func BadOtherRequest(r1, r2 *http.Request) {
	if check(r1.FormValue("col")) != nil {
		return
	}
	db.Query("SELECT " + r2.FormValue("col")) // want "the statement contains the text that FormValue gives"
}
func GoodSameName(w http.ResponseWriter, r *http.Request, k string) {
	if check(r.FormValue(k)) != nil || check(r.FormValue("col_"+k)) != nil || check(r.URL.Query().Get(k)) != nil {
		return
	}
	db.Query("SELECT " + r.FormValue(k) + r.FormValue("col_"+k) + r.URL.Query().Get(k))
}
func GoodNames(w http.ResponseWriter, r *http.Request, keys []string) {
	for _, k := range keys {
		if check(r.FormValue(k)) != nil {
			return
		}
	}
	for _, k := range keys {
		db.Query("SELECT " + r.FormValue(k))
	}
	db.Query("SELECT " + r.FormValue("col"))
}

type server struct{ key string }

func (s *server) GoodSameField(w http.ResponseWriter, r *http.Request) {
	if check(r.FormValue(s.key)) != nil {
		return
	}
	db.Query("SELECT " + r.FormValue(s.key))
}
`)
}

// TestPlaceOfRequestText has a function with two places that read the request. The message always tells the first one.
func TestPlaceOfRequestText(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleRequestInSQL, `package p

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func name(r *http.Request) string {
	if r.Method == "POST" {
		return r.PostFormValue("n")
	}
	return r.FormValue("n")
}
func Bad(w http.ResponseWriter, r *http.Request) { db.Query("SELECT " + name(r)) } // want "that name reads at p.go:12"
`)
}

// TestReplacedFieldInSQL has functions that store a value in a field of the struct with the request, also in a field of a field, and through a
// different function.
func TestReplacedFieldInSQL(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleRequestInSQL, `package p

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"regexp"
)

var db *sql.DB
var word = regexp.MustCompile("^[a-z]+$")

type filter struct{ Sort, Dir string }
type req struct {
	Name, Raw string
	Debug     bool
	Filter    filter
}

func (q *req) setNested()         { q.Filter.Sort = "created_at" }
func (q *req) setStruct()         { q.Filter = filter{Sort: "created_at", Dir: q.Filter.Dir} }
func (q *req) setAll()            { *q = req{Name: q.Name} }
func (q *req) setName()           { q.Name = "safe" }
func (q *req) setByHelper()       { q.setName() }
func (q *req) setByTwoHelpers()   { q.setByHelper() }
func (q *req) setTo(sort string)  { q.Filter.Sort = sort }
func (f *filter) set()            { f.Sort = "created_at" }
func (q *req) setByField()        { q.Filter.set() }
func (q *req) setInBranches(n int) {
	if n > 0 {
		q.Filter.Sort = "id"
	} else {
		q.setNested()
	}
}
func (q *req) setIfWrong() {
	if !word.MatchString(q.Filter.Sort) {
		q.Filter.Sort = "id"
	}
}
func (q *req) setAgain(n int) {
	if n > 0 {
		q.setAgain(n - 1)
	}
	q.Filter.Sort = "id"
}
func (q *req) setKnown() {
	switch q.Filter.Sort {
	case "id", "name":
	default:
		q.Filter.Sort = "id"
	}
}

func (q *req) setOther()    { q.Filter.Dir = "asc" }
func (q *req) setRaw()      { q.Filter.Sort = q.Raw }
func (q *req) setForm(r *http.Request) { q.Filter.Sort = r.FormValue("sort") }
func (q *req) setDefault() {
	if q.Filter.Sort == "" {
		q.Filter.Sort = "id"
	}
}
func (q *req) setOneBranch() {
	if q.Debug {
		q.Filter.Sort = "id"
	}
}
func (q *req) nameOneBranch() {
	if q.Debug {
		q.Name = "safe"
	}
}
func (q *req) nameOneBranchByHelper() { q.nameOneBranch() }
func (q *req) setOnlyOnce(n int) {
	if n > 0 {
		q.setOnlyOnce(n - 1)
	}
}
func (q *req) setInTurns(n int) {
	if n > 0 {
		q.otherTurn(n - 1)
	}
	q.Filter.Sort = "id"
}
func (q *req) otherTurn(n int) { q.setInTurns(n) }
func nameSecond(_, b *req)     { b.Name = "safe" }
func nameTwoTimes(q *req)      { nameSecond(q, q) }
func copyOf(q *req) { c := *q; c.Filter.Sort = "id" }
func setSecond(_, b *req) { b.Filter.Sort = "id" }

func Good(w http.ResponseWriter, r *http.Request, n int) {
	var a req
	json.NewDecoder(r.Body).Decode(&a)
	a.setNested()
	db.Query("SELECT " + a.Filter.Sort)
	var b req
	json.NewDecoder(r.Body).Decode(&b)
	b.setStruct()
	db.Query("SELECT " + b.Filter.Sort)
	var c req
	json.NewDecoder(r.Body).Decode(&c)
	c.setAll()
	db.Query("SELECT " + c.Filter.Sort)
	var d req
	json.NewDecoder(r.Body).Decode(&d)
	d.setByHelper()
	db.Query("SELECT " + d.Name)
	var e req
	json.NewDecoder(r.Body).Decode(&e)
	e.setByTwoHelpers()
	db.Query("SELECT " + e.Name)
	var f req
	json.NewDecoder(r.Body).Decode(&f)
	f.setTo("created_at")
	db.Query("SELECT " + f.Filter.Sort)
	var g req
	json.NewDecoder(r.Body).Decode(&g)
	g.setByField()
	db.Query("SELECT " + g.Filter.Sort)
	var h req
	json.NewDecoder(r.Body).Decode(&h)
	h.setInBranches(n)
	db.Query("SELECT " + h.Filter.Sort)
	var i req
	json.NewDecoder(r.Body).Decode(&i)
	i.setIfWrong()
	db.Query("SELECT " + i.Filter.Sort)
	var j req
	json.NewDecoder(r.Body).Decode(&j)
	j.setAgain(n)
	db.Query("SELECT " + j.Filter.Sort)
	var k req
	json.NewDecoder(r.Body).Decode(&k)
	k.setKnown()
	db.Query("SELECT " + k.Filter.Sort)
	var l req
	json.NewDecoder(r.Body).Decode(&l)
	setSecond(&req{}, &l)
	db.Query("SELECT " + l.Filter.Sort)
	var m req
	json.NewDecoder(r.Body).Decode(&m)
	m.setInTurns(n)
	db.Query("SELECT " + m.Filter.Sort)
	var o req
	json.NewDecoder(r.Body).Decode(&o)
	o.otherTurn(n)
	db.Query("SELECT " + o.Filter.Sort)
	var p req
	json.NewDecoder(r.Body).Decode(&p)
	nameTwoTimes(&p)
	db.Query("SELECT " + p.Name)
}

func Bad(w http.ResponseWriter, r *http.Request, n int) {
	var a req
	json.NewDecoder(r.Body).Decode(&a)
	a.setOther()
	db.Query("SELECT " + a.Filter.Sort) // want "the statement contains"
	var b req
	json.NewDecoder(r.Body).Decode(&b)
	b.setRaw()
	db.Query("SELECT " + b.Filter.Sort) // want "the statement contains"
	var c req
	json.NewDecoder(r.Body).Decode(&c)
	c.setForm(r)
	db.Query("SELECT " + c.Filter.Sort) // want "the statement contains"
	var d req
	json.NewDecoder(r.Body).Decode(&d)
	d.setDefault()
	db.Query("SELECT " + d.Filter.Sort) // want "the statement contains"
	var e req
	json.NewDecoder(r.Body).Decode(&e)
	e.setOneBranch()
	db.Query("SELECT " + e.Filter.Sort) // want "the statement contains"
	var f req
	json.NewDecoder(r.Body).Decode(&f)
	f.nameOneBranchByHelper()
	db.Query("SELECT " + f.Name) // want "the statement contains"
	var g req
	json.NewDecoder(r.Body).Decode(&g)
	g.setOnlyOnce(n)
	db.Query("SELECT " + g.Filter.Sort) // want "the statement contains"
	var h req
	json.NewDecoder(r.Body).Decode(&h)
	copyOf(&h)
	db.Query("SELECT " + h.Filter.Sort) // want "the statement contains"
	var i req
	json.NewDecoder(r.Body).Decode(&i)
	setSecond(&i, &req{})
	db.Query("SELECT " + i.Filter.Sort) // want "the statement contains"
	var j req
	json.NewDecoder(r.Body).Decode(&j)
	j.setTo(r.FormValue("sort"))
	db.Query("SELECT " + j.Filter.Sort) // want "the statement contains"
	var k req
	json.NewDecoder(r.Body).Decode(&k)
	if n > 0 {
		k.setNested()
	}
	db.Query("SELECT " + k.Filter.Sort) // want "the statement contains"
	var l req
	json.NewDecoder(r.Body).Decode(&l)
	db.Query("SELECT " + l.Filter.Sort) // want "the statement contains"
	l.setNested()
}
`)
}

// TestCutTextInSQL has the functions that cut a constant part from a text. The result contains the other part of the text.
func TestCutTextInSQL(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleRequestInSQL, `package p

import (
	"database/sql"
	"net/http"
	"regexp"
	"strings"
)

var db *sql.DB
var word = regexp.MustCompile("^[a-z]+$")

func BadPrefix(w http.ResponseWriter, r *http.Request) {
	if name, ok := strings.CutPrefix(r.FormValue("name"), "user:"); ok {
		db.Query("SELECT '" + name + "'") // want "the statement contains the text that FormValue gives"
	}
}
func BadSuffix(w http.ResponseWriter, r *http.Request) {
	name, _ := strings.CutSuffix(r.FormValue("name"), ".json")
	db.Query("SELECT '" + name + "'") // want "the statement contains the text that FormValue gives"
}
func BadFullText(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	if _, ok := strings.CutPrefix(name, "user:"); !ok {
		return
	}
	db.Query("SELECT '" + name + "'") // want "the statement contains the text that FormValue gives"
}
func cut(s string) string { s, _ = strings.CutPrefix(s, "user:"); return s }
func BadHelper(w http.ResponseWriter, r *http.Request) {
	db.Query("SELECT '" + cut(r.FormValue("name")) + "'") // want "the statement contains the text that FormValue gives"
}

func GoodChecked(w http.ResponseWriter, r *http.Request) {
	name, ok := strings.CutPrefix(r.FormValue("name"), "user:")
	if !ok || !word.MatchString(name) {
		return
	}
	db.Query("SELECT '" + name + "'")
}
func GoodKnown(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	if rest, _ := strings.CutPrefix(name, "-"); rest != "id" {
		return
	}
	db.Query("SELECT " + name)
}
func GoodBool(w http.ResponseWriter, r *http.Request) {
	_, ok := strings.CutPrefix(r.FormValue("sort"), "-")
	order := "ASC"
	if ok {
		order = "DESC"
	}
	db.Query("SELECT * FROM a ORDER BY id " + order)
}
func GoodConstant(w http.ResponseWriter, r *http.Request) {
	name, _ := strings.CutPrefix("user:a", r.FormValue("name"))
	db.Query("SELECT '" + name + "'")
}
`)
}
