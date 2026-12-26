package security

import (
	"slices"
	"strings"
	"sync"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

const (
	githubPackage = "github.com/google/go-github/v*/github"
	gitlabPackage = "github.com/xanzy/go-gitlab gitlab.com/gitlab-org/api/client-go/v*"
	slackEvents   = "github.com/slack-go/slack/slackevents github.com/nlopes/slack/slackevents"
)

var (
	parsesGitHub  = engine.NewFuncSet(map[string]string{githubPackage: "ParseWebHook"})
	checksGitHub  = engine.NewFuncSet(map[string]string{githubPackage: "ValidatePayload"})
	parsesGitLab  = engine.NewFuncSet(map[string]string{gitlabPackage: "ParseWebhook ParseHook"})
	parsesSlack   = engine.NewFuncSet(map[string]string{slackEvents: "ParseEvent"})
	acceptsAnyone = engine.NewFuncSet(map[string]string{slackEvents: "OptionNoVerifyToken"})
	// namesWebhookCheck matches the names of functions, fields, and variables, and the texts, for an examination of the
	// sender of a webhook.
	namesWebhookCheck = inspect.NameWords{
		Contains: inspect.Words("signature signing hmac sha1 sha256 secret verif validat checksum authoriz authentic basicauth checkauth requireauth " +
			"whitelist allowlist allowedip remoteaddr clientip webhooktoken hooktoken gitlab-token gitlabtoken constanttime"),
		Is: inspect.Words("token access_token key apikey api_key auth"),
	}
	// namesEvent matches the names that contain a word of namesWebhookCheck, but are only the type of an event.
	namesEvent = inspect.NameWords{Contains: inspect.Words("urlverif url_verif")}
)

// webhook is a call that gets the event of a webhook from data.
type webhook struct {
	call   *ssa.Call
	sender string    // the service that sends the webhook
	data   ssa.Value // the data of the webhook, or its http.Request
	fix    string
}

// webhookOf returns the webhook that call gets without an examination of the sender.
func webhookOf(call *ssa.Call) (webhook, bool) {
	callee, args := engine.CalleeOf(&call.Call), call.Call.Args
	const useGitHub = "get the data from github.ValidatePayload with the secret of the webhook"
	switch {
	case parsesGitHub.HasFunc(callee):
		return webhook{call, "GitHub", args[1], useGitHub}, true
	case checksGitHub.HasFunc(callee):
		// ValidatePayload does not examine the signature if the secret is empty.
		return webhook{call, "GitHub", args[0], useGitHub}, isEmptySecret(args[1])
	case parsesGitLab.HasFunc(callee):
		return webhook{call, "GitLab", args[1], "compare the header X-Gitlab-Token with the secret of the webhook"}, true
	case parsesSlack.HasFunc(callee):
		options, _ := inspect.VariadicArgs(&call.Call)
		return webhook{call, "Slack", args[0], "examine the signature with slack.NewSecretsVerifier"}, slices.ContainsFunc(options, func(option ssa.Value) bool {
			made, ok := inspect.MadeFrom(option).(*ssa.Call)
			return ok && acceptsAnyone.HasFunc(engine.CalleeOf(&made.Call))
		})
	}
	return webhook{}, false
}

// isEmptySecret reports whether secret is always nil or empty.
func isEmptySecret(secret ssa.Value) bool {
	secret = inspect.MadeFrom(secret)
	if converted, ok := secret.(*ssa.Convert); ok { // []byte("")
		text, ok := inspect.StringConst(converted.X)
		return ok && text == ""
	}
	constant, ok := secret.(*ssa.Const)
	return ok && constant.Value == nil
}

// CheckWebhooks reports a handler that believes a webhook without an examination of the sender:
//
//	payload, err := io.ReadAll(r.Body)
//	event, err := github.ParseWebHook(github.WebHookType(r), payload)
//
// The rule is silent if a name or a text in the package tells about such an examination, and if the code only writes a log
// message for the event.
func CheckWebhooks(c *inspect.Checker) {
	examines := sync.OnceValue(func() bool { return slices.ContainsFunc(c.FuncsAndInit(), examinesWebhooks) })
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) || isForTests(c, fn, fn.Pos()) {
			continue
		}
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			call, ok := instr.(*ssa.Call)
			if !ok {
				return false
			}
			hook, ok := webhookOf(call)
			if !ok || !fromClient(c, hook.data, call, 0) || !usesEvent(c, call) || examines() {
				return false
			}
			c.Emit(fn, report.RuleUnverifiedWebhook, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
				"the handler believes each message that looks like a webhook",
				"the handler does not examine who sent the "+hook.sender+" webhook, so each client can send an event that it made itself; "+hook.fix,
				[]report.Evidence{{Pos: call.Pos(), Label: "the handler gets the event here", Kind: report.StepConflict}})
			return false
		})
	}
}

// fromClient reports whether data is a request, or the body of a request, that a handler of the package gets. depth is the
// number of calls between data and the webhook.
func fromClient(c *inspect.Checker, data ssa.Value, at *ssa.Call, depth int) bool {
	data = filledBuffer(data)
	isSource := func(v ssa.Value) bool {
		_, isParam := v.(*ssa.Parameter)
		return isParam || isRequestBody(v) || isServerRequest(v)
	}
	source := dataIn(memoryUse{value: data, at: at}, isSource)
	if source == nil {
		return false
	}
	if inHandler(source.Parent()) {
		return isRequestBody(source) || isServerRequest(source)
	}
	param, ok := source.(*ssa.Parameter)
	if !ok && isRequestBody(source) {
		param, ok = engine.Origin(requestOf(source, "Body")).(*ssa.Parameter)
	}
	if !ok || depth == 3 {
		return false
	}
	index := slices.Index(param.Parent().Params, param)
	return slices.ContainsFunc(c.Prog.Funcs, func(fn *ssa.Function) bool {
		return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			call, ok := instr.(*ssa.Call)
			return ok && call.Call.StaticCallee() == param.Parent() && fromClient(c, call.Call.Args[index], call, depth+1)
		})
	})
}

// isServerRequest reports whether v is an http.Request that the code did not make.
func isServerRequest(v ssa.Value) bool {
	switch v.(type) {
	case *ssa.Parameter, *ssa.UnOp:
		return engine.TypeIs(v.Type(), "*net/http.Request")
	}
	return false
}

// filledBuffer returns the reader that fills the buffer whose content data is, as in buf.ReadFrom(r.Body), or data.
func filledBuffer(data ssa.Value) ssa.Value {
	content, ok := inspect.MadeFrom(data).(*ssa.Call)
	if !ok || !engine.FuncIs(engine.CalleeOf(&content.Call), "(*bytes.Buffer).Bytes") {
		return data
	}
	buffer := inspect.MadeFrom(content.Call.Args[0])
	if buffer.Referrers() == nil {
		return data
	}
	for _, ref := range *buffer.Referrers() {
		if fill, ok := ref.(*ssa.Call); ok && engine.FuncIs(engine.CalleeOf(&fill.Call), "(*bytes.Buffer).ReadFrom") {
			return fill.Call.Args[1]
		}
	}
	return data
}

// usesEvent reports whether the code possibly does work, or returns a value, after the call that gets the event.
func usesEvent(c *inspect.Checker, event *ssa.Call) bool {
	return engine.AnyInstr(event.Parent(), func(instr ssa.Instruction) bool {
		if instr == event || !inspect.CanFollow(event, instr) {
			return false
		}
		switch x := instr.(type) {
		case *ssa.Send, *ssa.Go:
			return true
		case *ssa.Return:
			return len(x.Results) > 1
		case ssa.CallInstruction:
			callee := engine.CalleeOf(x.Common())
			if call, ok := instr.(*ssa.Call); ok {
				if _, isWebhook := webhookOf(call); isWebhook {
					return false
				}
			}
			return changesData(c, x.Common()) && (callee == nil || inspect.InModule(c.Pass, callee.Pkg()) || !strings.HasPrefix(callee.Name(), "Get"))
		}
		return false
	})
}

// examinesWebhooks reports whether a name or a text in fn tells that the program examines the sender of a webhook.
func examinesWebhooks(fn *ssa.Function) bool {
	tells := func(name string) bool { return namesWebhookCheck.Matches(name) && !namesEvent.Matches(name) }
	return tells(fn.Name()) || engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.FieldAddr:
			field, ok := engine.FieldVar(x)
			return ok && tells(field.Name())
		case *ssa.UnOp:
			global, ok := x.X.(*ssa.Global)
			return ok && tells(global.Name())
		case ssa.CallInstruction:
			callee := engine.CalleeOf(x.Common())
			if callee != nil && !checksGitHub.HasFunc(callee) && !acceptsAnyone.HasFunc(callee) && tells(callee.Name()) {
				return true
			}
			return (callee == nil || !inspect.WritesLog(callee.Name())) && slices.ContainsFunc(inspect.ArgsOf(x.Common()), func(arg ssa.Value) bool {
				text, ok := inspect.StringConst(arg)
				return ok && tells(text)
			})
		}
		return false
	})
}
