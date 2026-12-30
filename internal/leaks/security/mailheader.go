package security

import (
	"fmt"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

const sendMail = "net/smtp.SendMail"

// mailFlow follows a text of a request into an email.
var mailFlow = requestFlow{
	gives: givesRequestText,
	builds: engine.NewFuncSet(map[string]string{
		"strings": "TrimSpace TrimPrefix TrimSuffix ToLower ToUpper Join",
		"fmt":     "Sprintf",
	}),
	// smtp.SendMail refuses a line break in the addresses, but not in the email.
	uses: func(call *ssa.Call, name string, arg ssa.Value) bool {
		return name == sendMail && arg != nil && arg == call.Call.Args[4] || name == "errors.New"
	},
}

// mailHeaderSink finds the texts in a header line of an email, and mailSink the functions that send each email, such as
// func send(to, message string).
var (
	mailHeaderSink = textSink{
		place:    facts.InMailHeader,
		flow:     mailFlow,
		packages: []string{"net/smtp"},
		full:     []facts.TextPlace{facts.AsMail},
		inCall: func(t *textUses, flow requestFlow, call *ssa.Call, name string) (found []ssa.Value) {
			for _, message := range t.mails(call, name) {
				var sources []ssa.Value
				text := flow.render(message, &sources)
				for _, i := range headerTexts(text) {
					found = append(found, sources[i])
				}
			}
			return found
		},
		inArgument: func(flow requestFlow, call *ssa.Call, param int) (sources []ssa.Value) {
			flow.render(inspect.ArgumentOf(call, param), &sources)
			return sources
		},
	}
	mailSink = textSink{
		place:    facts.AsMail,
		flow:     mailFlow,
		packages: mailHeaderSink.packages,
		full:     []facts.TextPlace{facts.AsMail},
		inCall: func(t *textUses, flow requestFlow, call *ssa.Call, name string) []ssa.Value {
			for _, message := range t.mails(call, name) {
				var sources []ssa.Value
				if flow.render(message, &sources) == clientText {
					return sources
				}
			}
			return nil
		},
	}
)

// mails returns the emails that call sends.
func (t *textUses) mails(call *ssa.Call, name string) (messages []ssa.Value) {
	if name == sendMail {
		return call.Call.Args[4:]
	}
	if fact := t.of(engine.CalleeOf(&call.Call)); fact != nil {
		for _, use := range fact.Uses {
			if arg := inspect.ArgumentOf(call, use.Param); arg != nil && use.Place == facts.AsMail {
				messages = append(messages, arg)
			}
		}
	}
	return messages
}

// headerTexts returns the indices of the texts of a request in the header lines of message, which is the result of
// render. The header ends at an empty line. It also ends at a line that does not start with a constant name, because the
// text at its start can contain an empty line.
func headerTexts(message string) (found []int) {
	index := 0 // of the next text
	for line := range strings.SplitSeq(message, "\n") {
		name, _, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok || !inspect.MadeOf(name, inspect.Letters+"-") {
			break
		}
		for range strings.Count(line, clientText) {
			found = append(found, index)
			index++
		}
	}
	return found
}

// CheckMailHeaders reports the header lines of an email that contain a text of a request:
//
//	smtp.SendMail(addr, auth, from, to, []byte("Subject: "+r.FormValue("subject")+"\r\n\r\n"+body))
//
// A line break in the text ends the header line. The rule is silent if the code possibly examines the text.
func CheckMailHeaders(c *inspect.Checker) {
	eachPlaced(c, &mailHeaderSink, func(fn *ssa.Function, call *ssa.Call, text placedText) {
		why, label := "a header line of the email contains "+requestTextName(text.source), "the code sends the email here"
		if text.inside {
			callee := engine.CalleeOf(&call.Call).Name()
			why = fmt.Sprintf("%s puts %s into a header line of an email at %s", callee, requestTextName(text.source), text.at)
			label = callee + " sends the email"
		}
		c.Emit(fn, report.RuleRequestInMailHeader, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"a client can add header lines to this email",
			why+", and a line break in it starts a new header line or the text of the email; remove the line breaks, or use mime.QEncoding.Encode",
			[]report.Evidence{
				{Pos: text.source.Pos(), Label: "the text of the request comes from here"},
				{Pos: call.Pos(), Label: label, Kind: report.StepConflict},
			})
	})
}
