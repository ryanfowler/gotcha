package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestUnescapedLDAPFilter(t *testing.T) {
	runFiles(t, report.RuleUnescapedLDAP, map[string]string{
		"github.com/go-ldap/ldap/v3/ldap.go": `package ldap

type Control interface{ String() string }
type SearchRequest struct{ Filter string }
type Conn struct{}

func (c *Conn) Bind(name, password string) error          { return nil }
func (c *Conn) Search(r *SearchRequest) ([]string, error) { return nil, nil }
func EscapeFilter(filter string) string                   { return filter }
func NewSearchRequest(base string, scope, deref, size, time int, typesOnly bool, filter string, attributes []string, controls []Control) *SearchRequest {
	return nil
}
`,
		"p/p.go": `package p

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

type person struct{ Username, Password string }
type config struct{ UserFilter, UserAttr, Username string }

var conn *ldap.Conn

func search(filter string) {
	conn.Search(ldap.NewSearchRequest("dc=x", 2, 0, 0, 0, false, filter, nil, nil))
}

func find(name string) (id int, err error) { return 0, nil }

func Login(username, password string) error {
	if username == "" {
		return errors.New("no name")
	}
	username = strings.TrimSpace(username)
	req := ldap.NewSearchRequest("dc=x", 2, 0, 0, 0, false, fmt.Sprintf("(&(objectClass=person)(uid=%s))", username), nil, nil) // want "the filter contains the parameter username without ldap.EscapeFilter"
	if _, err := conn.Search(req); err != nil {
		return fmt.Errorf("search %s: %w", username, err)
	}
	if _, err := find(username); err != nil { // the search is before this
		return err
	}
	return conn.Bind("uid="+username, password)
}

func (c config) byField(p *person) {
	ldap.NewSearchRequest("dc=x", 2, 0, 0, 0, false, "("+c.UserAttr+"="+p.Username+")", nil, nil) // want "the filter contains the field Username"
}

func (c config) byTemplate(user string) {
	ldap.NewSearchRequest("dc=x", 2, 0, 0, 0, false, strings.ReplaceAll(c.UserFilter, "%s", user), nil, nil) // want "the parameter user"
	ldap.NewSearchRequest("dc=x", 2, 0, 0, 0, false, fmt.Sprintf(c.UserFilter, user), nil, nil) // want "the parameter user"
}

func byRequest(w http.ResponseWriter, r *http.Request) {
	ldap.NewSearchRequest("dc=x", 2, 0, 0, 0, false, "(cn=*"+r.FormValue("q")+"*)", nil, nil) // want "the filter contains the text that FormValue gives"
}

func Escaped(username string) {
	username = ldap.EscapeFilter(username)
	ldap.NewSearchRequest("dc=x", 2, 0, 0, 0, false, "(uid="+username+")", nil, nil)
	ldap.NewSearchRequest("dc=x", 2, 0, 0, 0, false, "(uid="+strings.ReplaceAll(username, "*", "")+")", nil, nil)
}

var names = regexp.MustCompile("^[a-z]+$")

func Examined(username string) error {
	if !names.MatchString(username) {
		return errors.New("wrong name")
	}
	ldap.NewSearchRequest("dc=x", 2, 0, 0, 0, false, "(uid="+username+")", nil, nil)
	return nil
}

func Known(username string) error {
	if _, err := find(username); err != nil {
		return err
	}
	ldap.NewSearchRequest("dc=x", 2, 0, 0, 0, false, "(uid="+username+")", nil, nil)
	return nil
}

func Caller(name string) { byUser(ldap.EscapeFilter(name)) }

func byUser(user string) {
	ldap.NewSearchRequest("dc=x", 2, 0, 0, 0, false, "(uid="+user+")", nil, nil)
}

func isValid(name string) bool { return name != "*" }

func FieldExamined(p *person) {
	if isValid(p.Username) {
		ldap.NewSearchRequest("dc=x", 2, 0, 0, 0, false, "(uid="+p.Username+")", nil, nil)
	}
}

func requestExamined(w http.ResponseWriter, r *http.Request) {
	if isValid(r.FormValue("name")) {
		ldap.NewSearchRequest("dc=x", 2, 0, 0, 0, false, "(uid="+r.FormValue("name")+")", nil, nil)
	}
}

func (p *person) ofReceiver() {
	ldap.NewSearchRequest("dc=x", 2, 0, 0, 0, false, "(uid="+p.Username+")", nil, nil)
}

func AfterLogin(username, password string) error {
	if err := conn.Bind("uid="+username+",dc=x", password); err != nil {
		return err
	}
	ldap.NewSearchRequest("dc=x", 2, 0, 0, 0, false, "(uid="+username+")", nil, nil)
	return nil
}

func GetGroups(username string) {
	ldap.NewSearchRequest("dc=x", 2, 0, 0, 0, false, "(memberUid="+username+")", nil, nil)
}

type account struct{ UID string }

func reload(a *account) {
	ldap.NewSearchRequest("dc=x", 2, 0, 0, 0, false, "(uid="+a.UID+")", nil, nil)
}

func Attribute(login string, c config) {
	ldap.NewSearchRequest("uid="+login, 2, 0, 0, 0, false, "("+login+"=a)", nil, nil)
	ldap.NewSearchRequest("dc=x", 2, 0, 0, 0, false, "(uid="+c.Username+")", nil, nil)
}
`,
	}, "p")
}
