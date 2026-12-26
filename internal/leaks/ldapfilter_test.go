package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestRequestInLDAPFilter(t *testing.T) {
	runFiles(t, report.RuleRequestInLDAP, map[string]string{
		"github.com/go-ldap/ldap/v3/ldap.go": `package ldap

type Control interface{ String() string }
type SearchRequest struct{ Filter string }
type Conn struct{}

func (c *Conn) Bind(name, password string) error        { return nil }
func (c *Conn) Search(r *SearchRequest) ([]string, error) { return nil, nil }
func EscapeFilter(filter string) string                  { return filter }
func NewSearchRequest(base string, scope, deref, size, time int, typesOnly bool, filter string, attributes []string, controls []Control) *SearchRequest {
	return nil
}
`,
		"dir/dir.go": `package dir

import (
	"fmt"

	"github.com/go-ldap/ldap/v3"
)

func Login(c *ldap.Conn, username, password string) error {
	if username == "" {
		return fmt.Errorf("no name")
	}
	req := ldap.NewSearchRequest("dc=x", 2, 0, 0, 0, false, fmt.Sprintf("(&(objectClass=person)(uid=%s))", username), nil, nil)
	if _, err := c.Search(req); err != nil {
		return fmt.Errorf("search %s: %w", username, err)
	}
	return c.Bind("uid="+username, password)
}

func Safe(c *ldap.Conn, username string) {
	c.Search(ldap.NewSearchRequest("dc=x", 2, 0, 0, 0, false, "(uid="+ldap.EscapeFilter(username)+")", nil, nil))
}
`,
		"p/p.go": `package p

import (
	"encoding/json"
	"net/http"
	"strings"

	"dir"

	"github.com/go-ldap/ldap/v3"
)

var conn *ldap.Conn
var userFilter = "(uid=%s)"

func search(filter string) {
	conn.Search(ldap.NewSearchRequest("dc=x", 2, 0, 0, 0, false, filter, nil, nil))
}

func direct(w http.ResponseWriter, r *http.Request) {
	ldap.NewSearchRequest("dc=x", 2, 0, 0, 0, false, "(uid="+r.FormValue("name")+")", nil, nil) // want "the filter contains the text that FormValue gives"
	search("(cn=" + r.FormValue("cn") + ")") // want "search puts the text that FormValue gives into the filter"
	dir.Login(conn, r.FormValue("user"), r.FormValue("password")) // want "Login puts the text that FormValue gives into the filter at dir.go:"
	dir.Safe(conn, r.FormValue("other"))
}

func replaced(w http.ResponseWriter, r *http.Request) {
	search(strings.ReplaceAll(userFilter, "%s", r.FormValue("name"))) // want "search puts"
	search("(uid=" + strings.ReplaceAll(r.FormValue("name"), "*", "") + ")")
}

func body(w http.ResponseWriter, r *http.Request) {
	var in struct{ Username, Password string }
	json.NewDecoder(r.Body).Decode(&in)
	dir.Login(conn, in.Username, in.Password) // want "Login puts the field Username of the request into the filter"
}

func examined(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	if strings.ContainsAny(name, "*()|&") {
		return
	}
	search("(uid=" + name + ")")
}

func find(name string) (id int, err error) { return 0, nil }

func laterUse(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("later")
	search("(uid=" + name + ")") // want "search puts"
	if _, err := find(name); err != nil {
		return
	}
}

func earlierUse(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("earlier")
	if _, err := find(name); err != nil {
		return
	}
	search("(uid=" + name + ")")
}

func otherArgument(w http.ResponseWriter, r *http.Request) {
	ldap.NewSearchRequest(r.FormValue("base"), 2, 0, 0, 0, false, "(uid=a)", nil, nil)
}
`,
	}, "p")
}
