package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestPasswordInLog(t *testing.T) {
	t.Parallel()
	runRule(t, report.RulePasswordInLog, `package p

import (
	"encoding/json"
	"fmt"
	"log"
	"log/slog"
	"net/http"
)

type login struct {
	Email    string
	Password string
}

type hidden struct {
	Password string
}

func (hidden) String() string { return "hidden" }

type reset struct {
	Email         string
	PasswordToken string
}

func hash(text string) string { return "" }

func Field(w http.ResponseWriter, r *http.Request) {
	var req login
	json.NewDecoder(r.Body).Decode(&req)
	log.Println(req.Email, req.Password) // want "the message contains the field Password of the request"
}

func Form(w http.ResponseWriter, r *http.Request) {
	password := r.FormValue("password")
	fmt.Println(password) // want "the message contains the text that FormValue gives"
}

func Text(w http.ResponseWriter, r *http.Request) {
	password := r.FormValue("user_pwd")
	log.Print("wrong password: " + password)            // want "each person who can read the log knows the password"
	slog.Info(fmt.Sprintf("wrong password %s", password)) // want "each person who can read the log knows the password"
}

func Struct(w http.ResponseWriter, r *http.Request) {
	var req login
	json.NewDecoder(r.Body).Decode(&req)
	log.Printf("%+v", req) // want "the message contains the field Password of the request"
	fmt.Println(&req)      // want "the message contains the field Password of the request"
}

func Good(w http.ResponseWriter, r *http.Request) {
	var req login
	fmt.Println(req)
	json.NewDecoder(r.Body).Decode(&req)
	log.Printf("%T %s", req, req.Email)
	log.Println(len(req.Password), req.Password == "", hash(req.Password))
	fmt.Fprintln(w, req.Password)
	log.Println(r.FormValue("name"), r.FormValue("password_token"))
}

func GoodChanged(w http.ResponseWriter, r *http.Request) {
	var req login
	json.NewDecoder(r.Body).Decode(&req)
	req.Password = hash(req.Password)
	log.Println(req.Password)
	log.Println(req)
}

func GoodMethod(w http.ResponseWriter, r *http.Request) {
	var req hidden
	json.NewDecoder(r.Body).Decode(&req)
	log.Println(req)
}

func GoodReset(w http.ResponseWriter, r *http.Request) {
	var req reset
	json.NewDecoder(r.Body).Decode(&req)
	log.Println(req)
}
`)
}
