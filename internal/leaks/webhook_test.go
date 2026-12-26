package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

const githubStub = `package github

import "net/http"

type PushEvent struct{ Ref string }

func (e *PushEvent) GetRef() string { return e.Ref }

func WebHookType(r *http.Request) string                            { return r.Header.Get("X-GitHub-Event") }
func ParseWebHook(kind string, payload []byte) (any, error)          { return nil, nil }
func ValidatePayload(r *http.Request, secret []byte) ([]byte, error) { return nil, nil }
`

const slackStub = `package slackevents

import "encoding/json"

type Option func()
type Event struct{ Type string }

func OptionNoVerifyToken() Option                                { return nil }
func OptionVerifyToken(token string) Option                      { return nil }
func ParseEvent(data json.RawMessage, opts ...Option) (Event, error) { return Event{}, nil }
`

func runWebhooks(t *testing.T, src string) {
	t.Helper()
	runFiles(t, report.RuleUnverifiedWebhook, map[string]string{
		"github.com/google/go-github/v50/github/github.go": githubStub,
		"github.com/slack-go/slack/slackevents/events.go":  slackStub,
		"p/p.go": src,
	}, "p")
}

func TestUnverifiedWebhook(t *testing.T) {
	runWebhooks(t, `package p

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"

	"github.com/google/go-github/v50/github"
	"github.com/slack-go/slack/slackevents"
)

func build(ref string) {}

func handle(w http.ResponseWriter, r *http.Request) {
	payload, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	event, err := github.ParseWebHook(github.WebHookType(r), payload) // want "each client can send an event"
	if err != nil {
		return
	}
	if push, ok := event.(*github.PushEvent); ok {
		build(push.GetRef())
	}
}

func empty(w http.ResponseWriter, r *http.Request) {
	payload, _ := github.ValidatePayload(r, nil) // want "who sent the GitHub webhook"
	event, _ := github.ParseWebHook(github.WebHookType(r), payload)
	build(event.(*github.PushEvent).GetRef())
}

func emptyText(w http.ResponseWriter, r *http.Request) {
	payload, _ := github.ValidatePayload(r, []byte("")) // want "who sent the GitHub webhook"
	build(string(payload))
}

func inHelper(w http.ResponseWriter, r *http.Request) {
	event, _ := parse(r)
	build(event.(*github.PushEvent).GetRef())
}

func parse(r *http.Request) (any, error) {
	payload, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	return github.ParseWebHook(github.WebHookType(r), payload) // want "who sent the GitHub webhook"
}

func dataInHelper(w http.ResponseWriter, r *http.Request) {
	payload, _ := io.ReadAll(r.Body)
	parseData("push", payload)
}

func parseData(kind string, payload []byte) {
	event, _ := github.ParseWebHook(kind, payload) // want "who sent the GitHub webhook"
	build(event.(*github.PushEvent).GetRef())
}

func slack(w http.ResponseWriter, r *http.Request) {
	var buf bytes.Buffer
	buf.ReadFrom(r.Body)
	event, _ := slackevents.ParseEvent(json.RawMessage(buf.Bytes()), slackevents.OptionNoVerifyToken()) // want "who sent the Slack webhook"
	build(event.Type)
}
`)
}

func TestUnverifiedWebhookSilent(t *testing.T) {
	const head = `package p

import (
	"io"
	"net/http"
	"os"
	"log"

	"github.com/google/go-github/v50/github"
	"github.com/slack-go/slack/slackevents"
)

var _, _, _, _, _, _ = http.Get, io.ReadAll, os.ReadFile, log.Println, github.WebHookType, slackevents.ParseEvent

func build(ref string) {}

`
	const handler = `
func handle(w http.ResponseWriter, r *http.Request) {
	payload, _ := io.ReadAll(r.Body)
	event, _ := github.ParseWebHook(github.WebHookType(r), payload)
	build(event.(*github.PushEvent).GetRef())
}
`
	for name, src := range map[string]string{
		"file of an action": `
func action() {
	payload, _ := os.ReadFile("event.json")
	event, _ := github.ParseWebHook("push", payload)
	build(event.(*github.PushEvent).GetRef())
}
`,
		"secret in the package": handler + `
func checkSignature(next http.Handler) http.Handler { return next }
`,
		"signature header": handler + `
func check(r *http.Request) bool { return r.Header.Get("X-Hub-Signature-256") == "" }
`,
		"unknown caller": `
func Parse(r *http.Request) (any, error) {
	payload, _ := io.ReadAll(r.Body)
	return github.ParseWebHook(github.WebHookType(r), payload)
}
`,
		"only a log message": `
func handle(w http.ResponseWriter, r *http.Request) {
	payload, _ := io.ReadAll(r.Body)
	event, err := github.ParseWebHook(github.WebHookType(r), payload)
	log.Println(event, err)
}
`,
		"known secret": `
func handle(w http.ResponseWriter, r *http.Request) {
	payload, _ := github.ValidatePayload(r, []byte(os.Getenv("KEY")))
	event, _ := github.ParseWebHook(github.WebHookType(r), payload)
	build(event.(*github.PushEvent).GetRef())
}
`,
		"token of Slack": `
func handle(w http.ResponseWriter, r *http.Request) {
	payload, _ := io.ReadAll(r.Body)
	event, _ := slackevents.ParseEvent(payload, slackevents.OptionVerifyToken("x"))
	build(event.Type)
}
`,
	} {
		t.Run(name, func(t *testing.T) { runWebhooks(t, head+src) })
	}
}
