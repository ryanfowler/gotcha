package security

import (
	"go/types"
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
	checksGitHub  = engine.NewFuncSet(map[string]string{githubPackage: "ValidatePayload ValidatePayloadFromBody"})
	parsesGitLab  = engine.NewFuncSet(map[string]string{gitlabPackage: "ParseWebhook ParseHook"})
	parsesSlack   = engine.NewFuncSet(map[string]string{slackEvents: "ParseEvent"})
	acceptsAnyone = engine.NewFuncSet(map[string]string{slackEvents: "OptionNoVerifyToken"})
	// namesWebhookCheck matches the names of functions, parameters, fields, and global variables, and the texts, for an
	// examination of the sender of a webhook. A program that forwards the message lets a different server examine it.
	namesWebhookCheck = inspect.NameWords{Contains: inspect.Words("signature signing hmac sha1 sha256 secret verif checksum authentic " +
		"basicauth checkauth requireauth validatepayload validatesig validaterequest validatewebhook validatehook validatetoken validateevent validategit " +
		"whitelist allowlist allowedip remoteaddr clientip webhooktoken webhook_token hooktoken gitlab-token gitlabtoken gitlab_token constanttime " +
		"forward reverseproxy")}
	// namesOtherCheck matches the names that contain a word of namesWebhookCheck, but do not tell about a webhook: the type
	// of an event of Slack, the login of a person, and TLS.
	namesOtherCheck = inspect.NameWords{Contains: inspect.Words("urlverif url_verif verifyurl skipverif clientsecret client_secret consumersecret")}
	// namesHookToken matches the names of the headers and the parameters of a request that can contain a secret.
	namesHookToken = inspect.NameWords{Contains: inspect.Words("token auth key secret signature password")}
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
		// These functions do not examine the signature if the secret is empty.
		data, secret := args[0], args[1]
		if callee.Name() == "ValidatePayloadFromBody" {
			data, secret = args[1], args[3]
		}
		return webhook{call, "GitHub", data, useGitHub}, isEmptySecret(secret)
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
	switch x := secret.(type) {
	case *ssa.Convert: // []byte("")
		text, ok := inspect.StringConst(x.X)
		return ok && text == ""
	case *ssa.Slice: // []byte{}
		array, ok := x.X.Type().Underlying().(*types.Pointer)
		if !ok {
			return false
		}
		of, ok := array.Elem().Underlying().(*types.Array)
		return ok && of.Len() == 0
	case *ssa.Const:
		return x.Value == nil
	}
	return false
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
			if !ok || !fromClient(c, hook.data, call, make(map[*ssa.Parameter]bool)) || !usesEvent(c, call) || examines() {
				return false
			}
			c.Emit(fn, report.RuleUnverifiedWebhook, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
				"the handler believes each message that looks like a webhook",
				"the handler does not examine who sent the "+hook.sender+" webhook, so each client can send an event that it made itself; "+hook.fix,
				[]report.Evidence{{Pos: call.Pos(), Label: "the handler gets the webhook here", Kind: report.StepConflict}})
			return false
		})
	}
}

// fromClient reports whether data is a request, or the body of a request, that a handler of the package gets. seen has the
// parameters that the search already followed to the callers.
func fromClient(c *inspect.Checker, data ssa.Value, at *ssa.Call, seen map[*ssa.Parameter]bool) bool {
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
	if !ok || seen[param] {
		return false
	}
	seen[param] = true
	index := slices.Index(param.Parent().Params, param)
	return slices.ContainsFunc(c.Prog.Funcs, func(fn *ssa.Function) bool {
		return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			call, ok := instr.(*ssa.Call)
			return ok && call.Call.StaticCallee() == param.Parent() && fromClient(c, call.Call.Args[index], call, seen)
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
			return slices.ContainsFunc(x.Results, func(result ssa.Value) bool { return !engine.TypeIs(result.Type(), "error") })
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
	tells := func(name string) bool { return namesWebhookCheck.Matches(name) && !namesOtherCheck.Matches(name) }
	if tells(fn.Name()) || slices.ContainsFunc(fn.Params, func(p *ssa.Parameter) bool { return tells(p.Name()) }) {
		return true
	}
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.FieldAddr:
			field, ok := engine.FieldVar(x)
			return ok && tells(field.Name())
		case *ssa.Field:
			return tells(x.X.Type().Underlying().(*types.Struct).Field(x.Field).Name())
		case *ssa.Range: // the code copies the headers, with the signature, to a request for a different server
			return requestOf(inspect.MadeFrom(x.X), "Header") != nil
		case *ssa.UnOp:
			global, ok := x.X.(*ssa.Global)
			return ok && tells(global.Name())
		case ssa.CallInstruction:
			callee := engine.CalleeOf(x.Common())
			if engine.FuncIs(callee, "crypto/hmac.Equal") || callee != nil && !checksGitHub.HasFunc(callee) && !acceptsAnyone.HasFunc(callee) && tells(callee.Name()) {
				return true
			}
			if call, ok := instr.(*ssa.Call); ok && (readsHeader.HasFunc(callee) && !isOfResponse(call) || givesRequestText.HasFunc(callee)) {
				return namesHookToken.Matches(inspect.ConstantKey(call))
			}
			return (callee == nil || !inspect.WritesLog(callee.Name())) && slices.ContainsFunc(inspect.ArgsOf(x.Common()), func(arg ssa.Value) bool {
				text, ok := inspect.StringConst(arg)
				return ok && tells(text)
			})
		}
		return false
	})
}

// namesAnswer matches the names of functions that send a reply or a chat message, or make an error.
var namesAnswer = inspect.NameWords{Contains: inspect.Words("respon reply json error sendmessage sendtochannel slack discord telegram"), Is: inspect.Words("Error String Write Success OK")}

// namesFramework matches the paths of web frameworks and of libraries that write a log.
var namesFramework = inspect.NameWords{Contains: inspect.Words("/gin /echo /fiber /fasthttp /zap /zerolog /logrus")}

// changesData reports whether call possibly changes the data of the program. A function of the standard library or of a web
// framework does not, but a database does.
func changesData(c *inspect.Checker, call *ssa.CallCommon) bool {
	callee := engine.CalleeOf(call)
	if callee == nil {
		_, isBuiltin := call.Value.(*ssa.Builtin)
		return !isBuiltin
	}
	if callee.Pkg() == nil || inspect.WritesLog(callee.Name()) || namesAnswer.Matches(callee.Name()) {
		return false
	}
	path := callee.Pkg().Path()
	first, _, _ := strings.Cut(path, "/")
	return !namesFramework.Matches(path) && (strings.Contains(first, ".") || path == "database/sql" || inspect.InModule(c.Pass, callee.Pkg()))
}
