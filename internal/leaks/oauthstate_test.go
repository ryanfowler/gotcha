package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

const oauth2Source = `package oauth2

type AuthCodeOption interface{ set() }

type option struct{}

func (option) set() {}

var AccessTypeOffline AuthCodeOption = option{}

func SetAuthURLParam(key, value string) AuthCodeOption   { return option{} }
func S256ChallengeOption(verifier string) AuthCodeOption { return option{} }

type Config struct{ ClientID, RedirectURL string }

func (c *Config) AuthCodeURL(state string, opts ...AuthCodeOption) string { return state }
`

func TestConstantOAuthState(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleConstantOAuthState, map[string]string{
		"golang.org/x/oauth2/oauth2.go": oauth2Source,
		"p/p.go": `package p

import (
	"crypto/rand"
	"fmt"
	"net/http"
	"net/url"

	"golang.org/x/oauth2"
)

var conf = &oauth2.Config{}

const stateName = "pseudo-random"

var oauthState = "random"

var madeState = rand.Text()

func direct(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, conf.AuthCodeURL("state"), http.StatusFound) // want "the login starts with the constant state .state., so the callback cannot know"
	http.Redirect(w, r, conf.AuthCodeURL(stateName, oauth2.AccessTypeOffline), 302) // want "the constant state .pseudo-random."
	http.Redirect(w, r, conf.AuthCodeURL(oauthState, oauth2.SetAuthURLParam("prompt", "consent")), 302) // want "the constant state .random."
	http.Redirect(w, r, conf.AuthCodeURL(""), 302) // want "the login starts with an empty state"
}

func otherHost(w http.ResponseWriter, r *http.Request) {
	if "localhost:8080" == r.Host {
		return
	}
	http.ListenAndServe(":8080", nil)
}

func addsState(w http.ResponseWriter, r *http.Request) {
	u, _ := url.Parse(conf.AuthCodeURL(""))
	q := u.Query()
	q.Set("state", rand.Text())
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), 302)
	http.Redirect(w, r, conf.AuthCodeURL("")+"&state="+rand.Text(), 302)
}

func routes(mux *http.ServeMux) {
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		url := conf.AuthCodeURL("state") // want "the constant state"
		http.Redirect(w, r, url, 302)
	})
}

func correct(w http.ResponseWriter, r *http.Request, verifier string, options []oauth2.AuthCodeOption) {
	state := rand.Text()
	http.SetCookie(w, &http.Cookie{Name: "state", Value: state})
	http.Redirect(w, r, conf.AuthCodeURL(state), 302)
	http.Redirect(w, r, conf.AuthCodeURL(madeState), 302)
	http.Redirect(w, r, conf.AuthCodeURL("state", oauth2.S256ChallengeOption(verifier)), 302)
	http.Redirect(w, r, conf.AuthCodeURL("state", oauth2.SetAuthURLParam("nonce", rand.Text())), 302)
	http.Redirect(w, r, conf.AuthCodeURL("state", options...), 302)
}

func main() {
	fmt.Println("open this page:", conf.AuthCodeURL("state", oauth2.AccessTypeOffline))
}
`,
	}, "p")
}

func TestConstantOAuthStateOnThisComputer(t *testing.T) {
	t.Parallel()
	for _, address := range []string{
		`conf.RedirectURL = "http://localhost:" + port + "/callback"`,
		`conf.RedirectURL = fmt.Sprintf("http://127.0.0.1:%s/callback", port)`,
		`net.Listen("tcp", "localhost:0")`,
		`http.ListenAndServe("127.0.0.1:8080", nil)`,
		`http.ListenAndServe(address, nil)`,
		`net.Listen("tcp", "[::1]:0")`,
		`net.Listen("tcp", ":0")`,
		`new(net.ListenConfig).Listen(nil, "tcp", "127.0.0.1:0")`,
		`conf.RedirectURL = "https://localhost:" + port`,
		`conf.RedirectURL = "http://" + net.JoinHostPort("127.0.0.1", port)`,
		`server := &http.Server{Addr: "127.0.0.1:8080"}; server.ListenAndServe()`,
	} {
		runFiles(t, report.RuleConstantOAuthState, map[string]string{
			"golang.org/x/oauth2/oauth2.go": oauth2Source,
			"p/p.go": `package p

import (
	"fmt"
	"net"
	"net/http"

	"golang.org/x/oauth2"
)

var conf = &oauth2.Config{}

func login(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, conf.AuthCodeURL("state"), http.StatusFound)
}

func start(port string) {
	` + address + `
	http.HandleFunc("/login", login)
	fmt.Println("open the page", port)
}

var address = "127.0.0.1:8080"

var _ = net.Listen
`,
		}, "p")
	}
}
