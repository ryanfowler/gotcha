package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestRequestInCommand(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleRequestInCommand, `package p

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
)

func Bad(ctx context.Context, r *http.Request, dir string) {
	exec.Command("sh", "-c", "ping -c 1 "+r.FormValue("host")).Run() // want "the command for the shell contains the text that FormValue gives"

	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" {
		return
	}
	script := fmt.Sprintf("cd %s && tar xf '%s.tar'", dir, name)
	log.Println("run", script)
	exec.CommandContext(ctx, "/bin/bash", "-lc", script).Run() // want "the command for the shell contains the text that Get gives"

	exec.Command("cmd", "/C", "start", r.FormValue("url")).Run()                                // want "the command for the shell contains the text that FormValue gives"
	exec.Command("C:\\Windows\\System32\\cmd.exe", "/c", "start", r.FormValue("page")).Run() // want "the command for the shell contains the text that FormValue gives"
	exec.Command("bash", "-e", "-c", dir+"/run.sh "+r.FormValue("first")+" | tail -n 5").Run() // want "the command for the shell contains the text that FormValue gives"
	exec.Command("bash", "-eo", "pipefail", "-c", "cat "+r.FormValue("file")+" | wc").Run() // want "the command for the shell contains the text that FormValue gives"
	exec.Command("sh", "-c", fmt.Sprintf("ping -c 1 "+r.FormValue("fmthost"))).Run() // want "the command for the shell contains the text that FormValue gives"
}

func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }

func Good(ctx context.Context, r *http.Request, dir string) {
	exec.Command("sh", "-c", r.FormValue("cmd")).Run() // the client selects the program
	exec.Command("bash", "-c", "cd "+r.FormValue("dir")+" && "+r.FormValue("command")).Run()
	exec.Command("bash", "-c", fmt.Sprintf("cd %s; %s", dir, r.FormValue("command2"))).Run()
	exec.Command("sh", "-c", "exec "+r.FormValue("line")).Run()
	exec.Command("sh", "-c", "timeout 30 "+r.FormValue("line2")).Run()
	exec.Command("sh", "-c", "bash -c '"+r.FormValue("line3")+"'").Run()
	exec.Command("ping", "-c", "1", r.FormValue("host1")).Run()
	exec.Command("sh", "-c", "ping -c 1 \"$1\"", "sh", r.FormValue("host2")).Run()
	exec.Command("sh", "-c", "ping -c 1 "+quote(r.FormValue("host3"))).Run()
	exec.Command("sh", "-c", fmt.Sprintf("echo %x", r.FormValue("hex1"))).Run()
	exec.Command("sh", "-c", fmt.Sprintf("echo %X", r.FormValue("hex2"))).Run()
	exec.Command("sh", "run.sh", "-c", "x "+r.FormValue("host8")).Run()

	host := r.FormValue("host4")
	if net.ParseIP(host) == nil {
		return
	}
	exec.Command("sh", "-c", "ping -c 1 "+host).Run()

	n, err := strconv.Atoi(r.FormValue("n"))
	if err != nil {
		return
	}
	exec.Command("sh", "-c", fmt.Sprintf("tail -n %d log", n)).Run()

	action := r.FormValue("action")
	switch action {
	case "start", "stop":
		exec.Command("sh", "-c", "systemctl "+action+" nginx").Run()
	}
}
`)
}
