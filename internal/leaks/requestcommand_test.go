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

func TestRequestInRemoteCommand(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleRequestInCommand, map[string]string{
		"golang.org/x/crypto/ssh/ssh.go": `package ssh

type Session struct{}

func (s *Session) Run(cmd string) error                      { return nil }
func (s *Session) Start(cmd string) error                    { return nil }
func (s *Session) Output(cmd string) ([]byte, error)         { return nil, nil }
func (s *Session) CombinedOutput(cmd string) ([]byte, error) { return nil, nil }
`,
		"p/p.go": `package p

import (
	"fmt"
	"net/http"
	"os/exec"
	"strings"

	"golang.org/x/crypto/ssh"
)

func session(s *ssh.Session, r *http.Request) {
	s.Run("systemctl restart " + r.FormValue("a"))                      // want "the command for the shell contains the text that FormValue gives"
	s.CombinedOutput(fmt.Sprintf("docker logs %s", r.FormValue("b")))   // want "the command for the shell contains the text that FormValue gives"
	s.Run(r.FormValue("c")) // a web shell
}

func remote(s *ssh.Session, command string) error { return s.Run(command) }

func run(name string, args ...string) error { return exec.Command(name, args...).Run() }

func byFunction(s *ssh.Session, r *http.Request) {
	remote(s, "rm "+r.FormValue("a"))           // want "remote puts the text that FormValue gives into the command for a shell at p.go:18"
	remote(s, r.FormValue("b"))
	run("sh", "-c", "ping -c 1 "+r.FormValue("c")) // want "run puts the text that FormValue gives into the command for a shell at p.go:20"
	run("ping", "-c", "1", r.FormValue("d"))
	run("sh", "-c", r.FormValue("e"))
}

func program(r *http.Request, ip string) {
	exec.Command("ssh", "-i", "key", "root@"+ip, "ls "+r.FormValue("a")).Run()             // want "the command for the shell contains"
	exec.Command("ssh", "--", ip, "docker", "restart", r.FormValue("b")).Run()             // want "the command for the shell contains"
	exec.Command("ssh", ip, r.FormValue("c")).Run()
	exec.Command("ssh", "-p", r.FormValue("d"), ip, "uptime").Run()
	exec.Command("ssh", r.FormValue("e"), "uptime").Run()
	exec.Command("docker", "exec", "web", "sh", "-c", "cat "+r.FormValue("f")).Run()       // want "the command for the shell contains"
	exec.Command("docker", "exec", "web", "cat", r.FormValue("g")).Run()
	exec.Command("sudo", "bash", "-c", "useradd "+r.FormValue("h")).Run()                  // want "the command for the shell contains"
	exec.Command("docker", "exec", "web", "sh", "-c", r.FormValue("i")).Run()
	exec.Command("echo", "sh", "-c", "cat "+r.FormValue("j")).Run()
	exec.Command("kubectl", "logs", "sh", "-c", "app-"+r.FormValue("l")).Run()
	exec.Command("env", "SHELL=/bin/sh", "-c", "app-"+r.FormValue("m")).Run()
	exec.Command("kubectl", "exec", "-it", "pod", "--", "/bin/sh", "-c", "cat "+r.FormValue("n")).Run() // want "the command for the shell contains"
	exec.Command("docker", "exec", r.FormValue("k"), "sh", "-c", "ls").Run()
}

func list(r *http.Request, all bool) {
	args := []string{"-c", "du " + r.FormValue("a")}
	if all {
		args = append(args, "sh")
	}
	exec.Command("sh", args...).Run() // want "the command for the shell contains"
}

func examined(s *ssh.Session, r *http.Request) {
	name := r.FormValue("name")
	if strings.ContainsAny(name, ";&|$") {
		return
	}
	s.Run("systemctl restart " + name)
}
`}, "p")
}
