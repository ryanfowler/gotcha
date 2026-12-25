package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestWildcardCredentials checks the CORS answers that a browser refuses for a request with cookies.
func TestWildcardCredentials(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/gin-contrib/cors/cors.go": `package cors

type Config struct {
	AllowAllOrigins  bool
	AllowOrigins     []string
	AllowOriginFunc  func(origin string) bool
	AllowCredentials bool
}

func New(Config) {}

func DefaultConfig() Config { return Config{} }
`,
		"github.com/rs/cors/cors.go": `package cors

type Options struct {
	AllowedOrigins   []string
	AllowOriginFunc  func(origin string) bool
	AllowCredentials bool
}

func New(Options) {}
`,
		"github.com/gin-gonic/gin/gin.go": `package gin

import "net/http"

type Context struct {
	Request *http.Request
	Writer  http.ResponseWriter
}

func (c *Context) Header(name, value string) { c.Writer.Header().Set(name, value) }
`,
		"p/p.go": `package p

import (
	"net/http"

	gincors "github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/rs/cors"
)

func BadHeaders(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Credentials", "true") // want "a browser refuses this answer to a request with cookies"
}

func BadGin(c *gin.Context) {
	c.Header("Access-Control-Allow-Origin", "*")
	c.Writer.Header().Set("Access-Control-Allow-Credentials", "true") // want "a browser refuses this answer"
}

func GoodGin(c *gin.Context) {
	c.Request.Header.Set("Access-Control-Allow-Origin", "*")
	c.Header("Access-Control-Allow-Credentials", "true")
}

func BadConfig() {
	gincors.New(gincors.Config{
		AllowOrigins:     []string{"*"},
		AllowCredentials: true, // want "permits credentials, but it also allows each origin"
	})
	config := gincors.DefaultConfig()
	config.AllowAllOrigins = true
	config.AllowCredentials = true // want "permits credentials, but it also allows each origin"
	gincors.New(config)
	cors.New(cors.Options{AllowedOrigins: []string{"https://a.example", "*"}, AllowCredentials: true}) // want "permits credentials"
}

var config = gincors.Config{
	AllowAllOrigins:  true,
	AllowCredentials: true, // want "permits credentials, but it also allows each origin"
}

func BadBranch(w http.ResponseWriter, public bool) {
	if public {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Credentials", "true") // want "a browser refuses this answer"
	} else {
		w.Header().Set("Access-Control-Allow-Credentials", "true")
	}
}

type recorder struct{ w http.ResponseWriter }

func (r recorder) BadField() {
	r.w.Header().Set("Access-Control-Allow-Origin", "*")
	r.w.Header().Set("Access-Control-Allow-Credentials", "true") // want "a browser refuses this answer"
}

type pair struct{ a, b http.ResponseWriter }

func (p *pair) GoodFields() {
	p.a.Header().Set("Access-Control-Allow-Origin", "*")
	p.b.Header().Set("Access-Control-Allow-Credentials", "true")
}

type store interface{ Set(name, value string) }

func GoodTargets(w, other http.ResponseWriter, r *http.Request, s store) {
	other.Header().Set("Access-Control-Allow-Origin", "*")
	r.Header.Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Credentials", "true")
	r.Header.Set("Access-Control-Allow-Credentials", "true")
	s.Set("Access-Control-Allow-Origin", "*")
	s.Set("Access-Control-Allow-Credentials", "true")
}

func GoodChanged(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Credentials", "true")
	w.Header().Set("Access-Control-Allow-Credentials", "false")
}

func GoodLoop(all []http.ResponseWriter, public []bool) {
	for i, w := range all {
		if public[i] {
			w.Header().Set("Access-Control-Allow-Origin", "*")
		} else {
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
	}
}

func GoodConfigBranch(dev bool) {
	config := gincors.DefaultConfig()
	if dev {
		config.AllowAllOrigins = true
	} else {
		config.AllowCredentials = true
	}
	gincors.New(config)
}

func GoodHeaders(w http.ResponseWriter, r *http.Request) {
	if origin := r.Header.Get("Origin"); origin != "" {
		w.Header().Set("Access-Control-Allow-Origin", origin)
	} else {
		w.Header().Set("Access-Control-Allow-Origin", "*")
	}
	w.Header().Set("Access-Control-Allow-Credentials", "true")
}

func GoodBranch(w http.ResponseWriter, public bool) {
	if public {
		w.Header().Set("Access-Control-Allow-Origin", "*")
	} else {
		w.Header().Set("Access-Control-Allow-Credentials", "true")
	}
}

func GoodFalse(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Credentials", "false")
}

func GoodConfig(origins []string, all bool) {
	gincors.New(gincors.Config{AllowOrigins: origins, AllowCredentials: true})
	gincors.New(gincors.Config{AllowAllOrigins: true})
	gincors.New(gincors.Config{AllowAllOrigins: all, AllowCredentials: true})
	cors.New(cors.Options{
		AllowedOrigins:   []string{"*"},
		AllowOriginFunc:  func(string) bool { return true },
		AllowCredentials: true,
	})
	config := gincors.DefaultConfig()
	config.AllowCredentials = true
	if all {
		config.AllowAllOrigins = true
	} else {
		config.AllowOrigins = origins
	}
	gincors.New(config)
}

func wrapHeader(h http.Header) http.Header { return h }

func GoodCapturedHeaderCycle() {
	var h http.Header
	_ = func() { _ = h }
	h = wrapHeader(h)
	h.Set("Access-Control-Allow-Origin", "*")
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleWildcardCredentials: true}})
	analyzertest.Run(t, dir, a, "p")
}
