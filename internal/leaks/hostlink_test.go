package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestHostLink checks the links with a secret whose host comes from a request.
func TestHostLink(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/gofiber/fiber/v2/fiber.go": `package fiber

type Ctx struct{}

func (c *Ctx) BaseURL() string            { return "" }
func (c *Ctx) SendString(s string) error  { return nil }
`,
		"p/p.go": `package p

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/gofiber/fiber/v2"
)

func sendMail(to, text string) {}

func newToken() string { return "" }

var siteURL string

func Reset(w http.ResponseWriter, r *http.Request) {
	link := "https://" + r.Host + "/reset-password?token=" + newToken() // want "the host of this link comes from the request"
	sendMail(r.FormValue("email"), link)
}

func Format(w http.ResponseWriter, r *http.Request) {
	scheme := "https"
	if r.TLS == nil || strings.HasPrefix(r.Host, "localhost") {
		scheme = "http"
	}
	link := fmt.Sprintf("%s://%s/verify/%s", scheme, r.Host, newToken()) // want "the host of this link comes from the request"
	go sendMail(r.FormValue("email"), "Open "+link)
}

func baseURL(r *http.Request) string {
	if r.TLS == nil {
		return "http://" + r.Host
	}
	return "https://" + r.Host
}

func Helper(w http.ResponseWriter, r *http.Request) {
	link := baseURL(r) + "/reset?token=" + newToken() // want "the host of this link comes from the request"
	sendMail(r.FormValue("email"), link)
}

func Origin(w http.ResponseWriter, r *http.Request) {
	link := r.Header.Get("Origin") + "/confirm?code=" + newToken() // want "the host of this link comes from the request"
	sendMail(r.FormValue("email"), link)
}

func Fiber(c *fiber.Ctx) error {
	link := c.BaseURL() + "/reset/" + newToken() // want "the host of this link comes from the request"
	sendMail("", link)
	return nil
}

func GoodConfig(w http.ResponseWriter, r *http.Request) {
	sendMail(r.FormValue("email"), siteURL+"/reset?token="+newToken())
}

func siteOf(r *http.Request) string {
	if siteURL != "" {
		return siteURL
	}
	return "https://" + r.Host
}

func GoodFallback(w http.ResponseWriter, r *http.Request) {
	sendMail(r.FormValue("email"), siteOf(r)+"/reset?token="+newToken())
}

func GoodList(w http.ResponseWriter, r *http.Request) {
	if r.Host != siteURL {
		return
	}
	sendMail(r.FormValue("email"), "https://"+r.Host+"/reset?token="+newToken())
}

func GoodSuffix(w http.ResponseWriter, r *http.Request) {
	if !strings.HasSuffix(r.Host, ".example.com") {
		return
	}
	sendMail(r.FormValue("email"), "https://"+r.Host+"/reset?token="+newToken())
}

func GoodNoMail(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintln(w, "https://"+r.Host+"/reset?token="+newToken())
}

func GoodReply(c *fiber.Ctx) error {
	return c.SendString(c.BaseURL() + "/reset/" + newToken())
}

func GoodNoSecret(w http.ResponseWriter, r *http.Request) {
	sendMail(r.FormValue("email"), "https://"+r.Host+"/reset?lang="+newToken())
}

func GoodOther(w http.ResponseWriter, r *http.Request) {
	sendMail(r.FormValue("email"), "https://"+r.Host+"/orders/"+newToken())
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleHostInLink: true}}), "p")
}
