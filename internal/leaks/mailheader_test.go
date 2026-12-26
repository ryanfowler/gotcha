package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestRequestInMailHeader(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleRequestInMailHeader, `package p

import (
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/smtp"
	"strings"
)

func plus(r *http.Request, auth smtp.Auth, to []string) {
	subject := r.FormValue("subject")
	message := "From: shop@example.com\r\n" +
		"Subject: " + subject + "\r\n\r\n" +
		r.FormValue("body")
	smtp.SendMail("mail:25", auth, "shop@example.com", to, []byte(message)) // want "a header line of the email contains the text that FormValue gives, and a line break in it starts a new header line or the text of the email"
}

func format(r *http.Request, to []string) {
	message := fmt.Sprintf("To: %s\r\nSubject: Message from %s\r\n\r\n%s", strings.Join(to, ","), r.FormValue("name"), r.FormValue("body"))
	smtp.SendMail("mail:25", nil, "shop@example.com", to, []byte(message)) // want "a header line of the email"
}

func join(r *http.Request, to []string) {
	message := strings.Join([]string{"Reply-To: " + r.FormValue("email"), "Subject: Contact", "", r.FormValue("body")}, "\r\n")
	smtp.SendMail("mail:25", nil, "shop@example.com", to, []byte(message)) // want "a header line of the email"
}

type contact struct{ Name, Email, Subject, Body string }

func send(to, subject, body string) error {
	if to == "" || subject == "" {
		return errors.New("no address")
	}
	message := "To: " + to + "\r\nSubject: " + subject + "\r\n\r\n" + body
	return smtp.SendMail("mail:25", nil, "shop@example.com", []string{to}, []byte(message))
}

func deliver(to, message string) error {
	return smtp.SendMail("mail:25", nil, "shop@example.com", []string{to}, []byte(message))
}

func byFunction(r *http.Request) {
	var c contact
	json.NewDecoder(r.Body).Decode(&c)
	send("shop@example.com", "Message from "+c.Name, c.Body)     // want "send puts the field Name of the request into a header line of an email at p.go:38"
	deliver("shop@example.com", "Subject: "+c.Subject+"\r\n\r\n") // want "deliver puts the field Subject of the request into a header line of an email at p.go:42"
}

func good(r *http.Request, to []string, head string) {
	smtp.SendMail("mail:25", nil, "shop@example.com", to, []byte("Subject: Contact\r\n\r\nFrom: "+r.FormValue("a")))
	smtp.SendMail("mail:25", nil, "shop@example.com", to, []byte("Subject: Contact\n\nName: "+r.FormValue("b")))
	smtp.SendMail("mail:25", nil, "shop@example.com", to, []byte("Subject: "+mime.QEncoding.Encode("utf-8", r.FormValue("c"))+"\r\n\r\n"))
	smtp.SendMail("mail:25", nil, "shop@example.com", to, []byte(head+"\r\n\r\nName: "+r.FormValue("d")))
	smtp.SendMail("mail:25", nil, "shop@example.com", to, []byte(head+"Name: "+r.FormValue("e")))
	smtp.SendMail("mail:25", nil, "shop@example.com", to, []byte("Subject: "+strings.ReplaceAll(r.FormValue("f"), "\n", "")+"\r\n\r\n"))
	smtp.SendMail("mail:25", nil, "shop@example.com", to, []byte(r.FormValue("g")))
	send(r.FormValue("to"), "Welcome", r.FormValue("h"))
}

func recipient(r *http.Request) {
	to := r.FormValue("to")
	smtp.SendMail("mail:25", nil, "shop@example.com", []string{to}, []byte("To: "+to+"\r\nSubject: Welcome\r\n\r\n"))
}

func sender(r *http.Request, to []string) {
	from := r.FormValue("from")
	smtp.SendMail("mail:25", nil, from, to, []byte("From: "+from+"\r\nSubject: Contact\r\n\r\n"))
}

func examined(r *http.Request, to []string) {
	subject := r.FormValue("subject")
	if strings.ContainsAny(subject, "\r\n") {
		return
	}
	smtp.SendMail("mail:25", nil, "shop@example.com", to, []byte("Subject: "+subject+"\r\n\r\n"))
}
`)
}
