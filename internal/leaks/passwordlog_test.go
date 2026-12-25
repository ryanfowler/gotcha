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

type byPointer struct{ Password string }

func (*byPointer) String() string { return "hidden" }

func Value(w http.ResponseWriter, r *http.Request) {
	var req byPointer
	json.NewDecoder(r.Body).Decode(&req)
	log.Println(&req)
	log.Println(req) // want "the message contains the field Password of the request"
}

func Later(logger *log.Logger, r *http.Request) {
	var req login
	json.NewDecoder(r.Body).Decode(&req)
	logger.Printf("%s: %v", req.Email, req)               // want "the message contains the field Password of the request"
	slog.Info("login", slog.String("pwd", req.Password))  // want "the message contains the field Password of the request"
	log.Println("%T", req.Password)                       // want "the message contains the field Password of the request"
	logger.Printf("%s: %T", req.Email, req)
	req.Password = hash(req.Password)
}

type stored struct {
	Password          string `+"`json:\"-\"`"+`
	EncryptedPassword string
	PasswordSalt      string
}

func GoodStored(w http.ResponseWriter, r *http.Request) {
	var req stored
	json.NewDecoder(r.Body).Decode(&req)
	log.Println(req)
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
