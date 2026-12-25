package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestRequestField(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/gin-gonic/gin/gin.go": `package gin

type Context struct{}

func (c *Context) ShouldBindJSON(obj any) error { return nil }
func (c *Context) JSON(code int, obj any)       {}
`,
		"p/p.go": `package p

import (
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/gin-gonic/gin"
)

type Inner struct {
	Name string
	Kind string ` + "`binding:\"required,oneof=a b\"`" + `
}

type Body struct {
	Host  string ` + "`json:\"host\" binding:\"required,max=20\"`" + `
	Local string ` + "`json:\"-\"`" + `
	Form  string ` + "`form:\"-\"`" + `
	Port  int
	Inner Inner
}

func (b *Body) Validate() error { return nil }

func Bad(c *gin.Context, db *sql.DB, dir string) error {
	var body Body
	if err := c.ShouldBindJSON(&body); err != nil {
		return err
	}
	if body.Host == "" {
		return errors.New("no host")
	}
	log.Println(body.Host, &body)
	exec.Command("sh", "-c", "ping "+body.Host).Run()                 // want "the command for the shell contains the field Host of the request"
	db.Exec("DELETE FROM t WHERE name = '" + body.Inner.Name + "'") // want "the statement contains the field Name of the request"
	return nil
}

func BadBody(w http.ResponseWriter, r *http.Request, dir string) {
	body := &Body{Host: os.Getenv("HOST")} // a default value
	if err := json.NewDecoder(r.Body).Decode(body); err != nil {
		return
	}
	os.Open(filepath.Join(dir, body.Host)) // want "the path contains the field Host of the request"
}

func BadUnmarshal(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	var body Body
	if err := json.Unmarshal(data, &body); err != nil {
		return
	}
	if body.Host == "" {
		body.Host = "localhost"
	}
	exec.Command("sh", "-c", "ping "+body.Host).Run() // want "the command for the shell contains the field Host of the request"
}

func Good(c *gin.Context, db *sql.DB, answer *http.Response, dir string) error {
	var body Body
	exec.Command("sh", "-c", "ping "+body.Host).Run() // before the request fills it
	if err := c.ShouldBindJSON(&body); err != nil {
		return err
	}
	exec.Command("sh", "-c", "ping "+body.Local).Run()
	exec.Command("sh", "-c", "ping "+body.Inner.Kind).Run()
	exec.Command("sh", "-c", body.Inner.Name).Run() // the client selects the command

	exec.Command("sh", "-c", "ping "+body.Form).Run()
	body.Host = "127.0.0.1"
	exec.Command("sh", "-c", "ping "+body.Host).Run()

	var known Body
	if err := c.ShouldBindJSON(&known); err != nil {
		return err
	}
	var id int
	if err := db.QueryRow("SELECT id FROM hosts WHERE name = ?", known.Host).Scan(&id); err != nil {
		return err
	}
	exec.Command("sh", "-c", "ping "+known.Host).Run()

	var checked Body
	if err := c.ShouldBindJSON(&checked); err != nil {
		return err
	}
	if err := checked.Validate(); err != nil {
		return err
	}
	exec.Command("sh", "-c", "ping "+checked.Host).Run()

	var compared Body
	if err := c.ShouldBindJSON(&compared); err != nil {
		return err
	}
	if compared.Host != "a" && compared.Host != "b" {
		return errors.New("wrong host")
	}
	exec.Command("sh", "-c", "ping "+compared.Host).Run()

	var other Body
	if err := json.NewDecoder(answer.Body).Decode(&other); err != nil {
		return err
	}
	exec.Command("sh", "-c", "ping "+other.Host).Run()

	var replaced Body
	if err := c.ShouldBindJSON(&replaced); err != nil {
		return err
	}
	replaced.Host = filepath.Base(replaced.Host)
	os.Open(filepath.Join(dir, replaced.Host))

	var passed Body
	if err := c.ShouldBindJSON(&passed); err != nil {
		return err
	}
	if !allowed(passed) {
		return errors.New("not allowed")
	}
	os.Open(filepath.Join(dir, passed.Host))
	return nil
}

func allowed(b Body) bool { return b.Host == "a" }
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{
		report.RuleRequestInSQL: true, report.RuleRequestInPath: true, report.RuleRequestInCommand: true,
	}})
	analyzertest.Run(t, dir, a, "p")
}
