package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestTokenInLog(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/golang-jwt/jwt/v5/jwt.go": fakeJWT,
		"p/p.go": `package p

import (
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/golang-jwt/jwt/v5"
)

func Generate(token *jwt.Token, key []byte) (string, error) {
	text, err := token.SignedString(key)
	fmt.Println(text) // want "the message contains the signed token"
	return text, err
}

func Login(w http.ResponseWriter, token *jwt.Token, key []byte) {
	text, err := token.SignedString(key)
	if err != nil {
		log.Println(text, err)
		return
	}
	log.Printf("token: %s", text) // want "the message contains the signed token"
	log.Print("token: " + text)   // want "the message contains the signed token"
	http.SetCookie(w, &http.Cookie{Name: "token", Value: text})
}

func Header(w http.ResponseWriter, token *jwt.Token, key []byte) {
	text, _ := token.SignedString(key)
	log.Println(text) // want "the message contains the signed token"
	w.Header().Set("Authorization", "Bearer "+text)
}

func GoodFailure(token *jwt.Token, key []byte) (string, error) {
	text, err := token.SignedString(key)
	if nil != err {
		log.Println(text, err)
	}
	return text, err
}

func GoodFile(token *jwt.Token, key []byte) {
	text, _ := token.SignedString(key)
	if len(text) == 0 {
		return
	}
	os.Stdout.WriteString(text + "\n")
	fmt.Println(text)
}

func GoodWriteFile(token *jwt.Token, key []byte) {
	text, _ := token.SignedString(key)
	_ = os.WriteFile("token.txt", []byte(text), 0o600)
	fmt.Println(text)
}

func GoodStdoutWrite(token *jwt.Token, key []byte) {
	text, _ := token.SignedString(key)
	_, _ = os.Stdout.Write([]byte(text))
	fmt.Println(text)
}

func BadResponseWrite(w http.ResponseWriter, token *jwt.Token, key []byte) {
	text, _ := token.SignedString(key)
	fmt.Println(text) // want "the message contains the signed token"
	_, _ = w.Write([]byte(text))
}

func BadResponseFprintf(w http.ResponseWriter, token *jwt.Token, key []byte) {
	text, _ := token.SignedString(key)
	fmt.Println(text) // want "the message contains the signed token"
	_, _ = fmt.Fprintf(w, "{\"token\":%q}", text)
}

func BadResponseFprint(w http.ResponseWriter, token *jwt.Token, key []byte) {
	text, _ := token.SignedString(key)
	fmt.Println(text) // want "the message contains the signed token"
	_, _ = fmt.Fprint(w, text)
}

func BadReturnSprintf(token *jwt.Token, key []byte) string {
	text, _ := token.SignedString(key)
	fmt.Println(text) // want "the message contains the signed token"
	return fmt.Sprintf("Bearer %s", text)
}

func GoodStderrFprintf(token *jwt.Token, key []byte) {
	text, _ := token.SignedString(key)
	fmt.Println(text)
	_, _ = fmt.Fprintf(os.Stderr, "token=%s\n", text)
}

func GoodLoggedSprintf(token *jwt.Token, key []byte) {
	text, _ := token.SignedString(key)
	fmt.Println(fmt.Sprintf("token=%s", text))
}

func GoodCommand(token *jwt.Token, key []byte) {
	text, err := token.SignedString(key)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(text)
	fmt.Println("https://example.com/?token=" + text)
}

func GoodLength(token *jwt.Token, key []byte) (string, error) {
	text, err := token.SignedString(key)
	log.Println(len(text), err)
	log.Printf("%T", text)
	return text, err
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleTokenInLog: true}}), "p")
}
