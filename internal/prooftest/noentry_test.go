package prooftest

import (
	"maps"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// noEntryCases use the nil result for a value that a server does not have. The program does not control the server.
var noEntryCases = []pathCase{
	{name: "noentrystatus", rule: report.RuleNilResultUse, shows: "panic", code: `
func demo() {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer l.Close()
	go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	text("http://"+l.Addr().String())
}

func raw(address string) (io.ReadCloser, error) {
	resp, err := http.Get(address)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNoContent {
		resp.Body.Close()
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, errors.New("wrong status")
	}
	return resp.Body, nil
}

func text(address string) (string, error) {
	body, err := raw(address)
	if err != nil {
		return "", err
	}
	defer body.Close()
	data, err := io.ReadAll(body)
	return string(data), err
}
`},
	// Each call gives a constant for empty. It decides if the function asks for the status.
	{name: "noentryconstant", rule: report.RuleNilResultUse, shows: "panic", code: `
func demo() {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer l.Close()
	go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	text("http://"+l.Addr().String())
	send("http://"+l.Addr().String())
}

func raw(address string, empty bool) (io.ReadCloser, error) {
	resp, err := http.Get(address)
	if err != nil {
		return nil, err
	}
	if refused(resp.StatusCode) {
		resp.Body.Close()
		return nil, errors.New("wrong status")
	}
	if empty || resp.StatusCode == http.StatusNoContent {
		resp.Body.Close()
		return nil, nil
	}
	return resp.Body, nil
}

func refused(status int) bool {
	switch status {
	case http.StatusOK, http.StatusCreated, http.StatusNoContent:
		return false
	default:
		return true
	}
}

func open(address string) (io.ReadCloser, error) { return raw(address, false) }

func send(address string) error {
	_, err := raw(address, true)
	return err
}

func text(address string) string {
	body, err := open(address)
	if err != nil {
		panic(err)
	}
	defer body.Close()
	data, _ := io.ReadAll(body)
	return string(data)
}
`},
	{name: "noentryexcluded", rule: report.RuleNilResultUse, code: `
func demo() {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })}
	defer http.DefaultClient.CloseIdleConnections()
	defer server.Close()
	go server.Serve(l)
	text("http://"+l.Addr().String())
	send("http://"+l.Addr().String())
}

func raw(address string, empty bool) (io.ReadCloser, error) {
	resp, err := http.Get(address)
	if err != nil {
		return nil, err
	}
	if refused(resp.StatusCode) {
		resp.Body.Close()
		return nil, errors.New("wrong status")
	}
	if empty && resp.StatusCode == http.StatusNoContent {
		resp.Body.Close()
		return nil, nil
	}
	return resp.Body, nil
}

func refused(status int) bool {
	switch status {
	case http.StatusOK, http.StatusCreated, http.StatusNoContent:
		return false
	default:
		return true
	}
}

func open(address string) (io.ReadCloser, error) { return raw(address, false) }

func send(address string) error {
	_, err := raw(address, true)
	return err
}

func text(address string) string {
	body, err := open(address)
	if err != nil {
		panic(err)
	}
	defer body.Close()
	data, _ := io.ReadAll(body)
	return string(data)
}
`},
	// The client can have a transport that ends the program. But the nil result shows a run in which it returns.
	{name: "noentryrequest", rule: report.RuleNilResultUse, shows: "panic", code: `
func demo() {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer l.Close()
	go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) }))
	text("http://"+l.Addr().String())
}

func do(req *http.Request) (io.ReadCloser, error) {
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		resp.Body.Close()
		return nil, nil
	}
	return resp.Body, nil
}

func open(address string) (io.ReadCloser, error) {
	req, err := http.NewRequest("GET", address, nil)
	if err != nil {
		return nil, err
	}
	return do(req)
}

func text(address string) string {
	body, err := open(address)
	if err != nil {
		panic(err)
	}
	defer body.Close()
	data, _ := io.ReadAll(body)
	return string(data)
}
`},
	// The server is a part of the program, and it always has the value.
	{name: "noentryownserver", rule: report.RuleNilResultUse, code: `
func demo() {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "a") }))
	defer server.Close()
	if text(server.Client(), server.URL) != "a" {
		panic("wrong text")
	}
}

func raw(client *http.Client, address string) (io.ReadCloser, error) {
	resp, err := client.Get(address)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		resp.Body.Close()
		return nil, nil
	}
	return resp.Body, nil
}

func text(client *http.Client, address string) string {
	body, err := raw(client, address)
	if err != nil {
		panic(err)
	}
	defer body.Close()
	data, _ := io.ReadAll(body)
	return string(data)
}
`},
	{name: "noentryowntransport", rule: report.RuleNilResultUse, code: `
type constant struct{}

func (constant) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("a")), Request: req}, nil
}

func demo() {
	if text(&http.Client{Transport: constant{}}, "http://example.com") != "a" {
		panic("wrong text")
	}
}

func raw(client *http.Client, address string) (io.ReadCloser, error) {
	resp, err := client.Get(address)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		resp.Body.Close()
		return nil, nil
	}
	return resp.Body, nil
}

func text(client *http.Client, address string) string {
	body, err := raw(client, address)
	if err != nil {
		panic(err)
	}
	defer body.Close()
	data, _ := io.ReadAll(body)
	return string(data)
}
`},
	{name: "noentrygeneric", rule: report.RuleNilResultUse, shows: "panic", code: `
func demo() {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer l.Close()
	go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	text("http://" + l.Addr().String())
}

type flag bool

func raw[T ~bool](address string, empty T) (io.ReadCloser, error) {
	resp, err := http.Get(address)
	if err != nil {
		return nil, err
	}
	if bool(empty) || resp.StatusCode == http.StatusNoContent {
		resp.Body.Close()
		return nil, nil
	}
	return resp.Body, nil
}

func text(address string) string {
	body, err := raw(address, flag(false))
	if err != nil {
		panic(err)
	}
	defer body.Close()
	data, _ := io.ReadAll(body)
	return string(data)
}
`},
	// gotcha does not know these functions. The arguments do not agree with the parameters.
	{name: "noentrymethodvalue", code: `
func demo() {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "a") })}
	defer http.DefaultClient.CloseIdleConnections()
	defer server.Close()
	go server.Serve(l)
	text("http://" + l.Addr().String())
}

type client struct{ name string }

func (c *client) raw(address string, empty bool) (io.ReadCloser, error) {
	resp, err := http.Get(address)
	if err != nil {
		return nil, err
	}
	if empty || resp.StatusCode == http.StatusNoContent {
		resp.Body.Close()
		return nil, nil
	}
	return resp.Body, nil
}

func text(address string) string {
	read := (&client{}).raw
	body, err := read(address, false)
	if err != nil {
		panic(err)
	}
	defer body.Close()
	data, _ := io.ReadAll(body)
	return string(data)
}
`},
	{name: "noentrycaptured", code: `
func demo() {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "a") })}
	defer http.DefaultClient.CloseIdleConnections()
	defer server.Close()
	go server.Serve(l)
	text("http://" + l.Addr().String())
}

func reader(empty bool) func(address string) (io.ReadCloser, error) {
	return func(address string) (io.ReadCloser, error) {
		resp, err := http.Get(address)
		if err != nil {
			return nil, err
		}
		if empty || resp.StatusCode == http.StatusNoContent {
			resp.Body.Close()
			return nil, nil
		}
		return resp.Body, nil
	}
}

func text(address string) string {
	read := reader(false)
	body, err := read(address)
	if err != nil {
		panic(err)
	}
	defer body.Close()
	data, _ := io.ReadAll(body)
	return string(data)
}
`},
	// The code does not show that the server says that it has no value.
	{name: "noentryother", rule: report.RuleNilResultUse, code: `
func demo() {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "a") })}
	defer http.DefaultClient.CloseIdleConnections()
	defer server.Close()
	go server.Serve(l)
	if text("http://"+l.Addr().String()) != "a" {
		panic("wrong text")
	}
}

func raw(address string) (io.ReadCloser, error) {
	resp, err := http.Get(address)
	if err != nil {
		return nil, err
	}
	if resp.ContentLength == 0 {
		resp.Body.Close()
		return nil, nil
	}
	return resp.Body, nil
}

func text(address string) string {
	body, err := raw(address)
	if err != nil {
		panic(err)
	}
	defer body.Close()
	data, _ := io.ReadAll(body)
	return string(data)
}
`},
}

func TestNoEntries(t *testing.T) {
	t.Parallel()
	checkPaths(t, noEntryCases)
}

// TestNoVaultEntry checks a client that gives nil without an error for a path that the server does not have.
func TestNoVaultEntry(t *testing.T) {
	t.Parallel()
	dir := clitest.WriteModule(t, map[string]string{
		"go.mod":     "module example.com/demo\n\ngo 1.25\n\nrequire github.com/hashicorp/vault/api v1.23.0\n\nreplace github.com/hashicorp/vault/api => ./api\n",
		"api/go.mod": "module github.com/hashicorp/vault/api\n\ngo 1.25\n",
		"api/api.go": `package api

import (
	"encoding/json"
	"net/http"
)

type Secret struct{ Data map[string]any }

type Logical struct{ Address string }

func (c *Logical) Read(path string) (*Secret, error) {
	resp, err := http.Get(c.Address + path)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var s Secret
	if json.NewDecoder(resp.Body).Decode(&s) != nil || s.Data == nil {
		return nil, nil
	}
	return &s, nil
}
`,
		"case.go": `package demo

import "github.com/hashicorp/vault/api"

func Team(c *api.Logical, id string) (any, error) {
	s, err := c.Read("auth/github/map/teams/" + id)
	if err != nil {
		return nil, err
	}
	return s.Data["key"], nil
}

// Each server has this path.
func Mounts(c *api.Logical) (any, error) {
	s, err := c.Read("sys/mounts")
	if err != nil {
		return nil, err
	}
	return s.Data["secret/"], nil
}
`,
	})
	proven := make(map[string]bool)
	for _, f := range clitest.JSONReportIn(t, dir, "--enable=leaks,nil-result-use", ".").Findings {
		if f.Rule == report.RuleNilResultUse {
			proven[f.Symbol] = len(f.Assumptions) == 0
		}
	}
	if want := map[string]bool{"Team": true, "Mounts": false}; !maps.Equal(proven, want) {
		t.Errorf("the findings and their proofs are %v, want %v", proven, want)
	}
}
