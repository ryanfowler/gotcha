package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestRequestPartPanic(t *testing.T) {
	runRule(t, report.RuleRequestPartPanic, `package p

import (
	"errors"
	"net/http"
	"regexp"
	"strings"
)

func auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("Authorization")
		if header == "" {
			http.Error(w, "no login", http.StatusUnauthorized)
			return
		}
		token := strings.Split(header, " ")[1] // want "the code uses part 2 of the text that Get gives for \"Authorization\", and panics"
		if token == "secret" {
			next.ServeHTTP(w, r)
		}
	})
}

func checked(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := checkLogin(w, r); err != nil {
			return
		}
		if strings.Split(r.Header.Get("Authorization"), " ")[1] != "" {
			next.ServeHTTP(w, r)
		}
	})
}

func long(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Get("Authorization")) > 7 {
			_ = r.Header["Authorization"][0][7:]
			next.ServeHTTP(w, r)
		}
	})
}

func author(w http.ResponseWriter, r *http.Request) {
	_ = strings.Split(r.Header.Get("Authorization"), " ")[1]
}

func invalidateCache(w http.ResponseWriter, r *http.Request) {
	_ = strings.Split(r.Header.Get("Authorization"), " ")[1]
}

func firstByte(w http.ResponseWriter, r *http.Request) {
	if header := r.Header.Get("X-Token"); header != "" {
		_ = header[1:]
	}
}

func helperExamines(w http.ResponseWriter, r *http.Request) {
	if !hasOneID(r) {
		return
	}
	_ = r.URL.Query()["id"][0]
}

func hasOneID(r *http.Request) bool { return len(r.URL.Query()["id"]) == 1 }

func setsDefault(w http.ResponseWriter, r *http.Request) {
	r.Header["X-Id"] = []string{"default"}
	_ = r.Header["X-Id"][0]
}

func checkLogin(w http.ResponseWriter, r *http.Request) error { return errors.New("no login") }

func verifyToken(r *http.Request) error {
	parts := strings.SplitN(strings.TrimSpace(r.Header.Get("Authorization")), "Bearer ", 2)
	if parts[1] != "secret" { // want "the code uses part 2"
		return errors.New("wrong token")
	}
	return nil
}

func stream(w http.ResponseWriter, r *http.Request) {
	_ = strings.Split(r.Header.Get("Range"), "=")[1] // want "for \"Range\""
	_ = r.URL.Query()["id"][0] // want "the code uses value 1 for \"id\""
	_ = r.Header["X-Id"][0]    // want "the code uses value 1 for \"X-Id\""
}

// The middleware examines the header first.
func user(w http.ResponseWriter, r *http.Request) {
	_ = strings.Split(r.Header.Get("Authorization"), " ")[1]
}

func counted(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(r.Header.Get("Range"), "=")
	if len(parts) != 2 {
		return
	}
	_ = parts[1]
}

func examined(w http.ResponseWriter, r *http.Request) {
	header := r.Header.Get("X-Key")
	if !strings.HasPrefix(header, "Bearer ") {
		return
	}
	_ = strings.Split(header, " ")[1]
}

var form = regexp.MustCompile("a=b")

func matched(w http.ResponseWriter, r *http.Request) {
	if form.MatchString(r.Header.Get("X-Key")) {
		_ = strings.Split(r.Header.Get("X-Key"), "=")[1]
	}
}

func hasValue(w http.ResponseWriter, r *http.Request) {
	if ids, ok := r.URL.Query()["id"]; ok {
		_ = ids[0]
	}
	if len(r.Header["X-Id"]) > 0 {
		_ = r.Header["X-Id"][0]
	}
	if r.Header.Get("X-Other") != "" {
		_ = r.Header["X-Other"][0]
	}
	_ = strings.Split(r.Header.Get("X-First"), ",")[0]
}

func response(r *http.Response) string { return strings.Split(r.Header.Get("Location"), "/")[3] }

func recovered(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if recover() != nil {
			http.Error(w, "wrong request", http.StatusBadRequest)
		}
	}()
	_ = strings.Split(r.Header.Get("Range"), "=")[1]
}


func cut(w http.ResponseWriter, r *http.Request) {
	header := r.Header.Get("X-Token")
	if len(header) == 0 {
		return
	}
	_ = header[len("Bearer "):] // want "the code uses 7 bytes of the text that Get gives for \"X-Token\""
}

func cutStart(w http.ResponseWriter, r *http.Request) {
	header := r.Header.Get("X-Token")
	if header[:7] != "Bearer " { // want "the code uses 7 bytes"
		return
	}
	_ = header[7:]
}

func measured(w http.ResponseWriter, r *http.Request) {
	header := r.Header.Get("X-Token")
	if len(header) > 7 && strings.ToUpper(header[:6]) == "BEARER" {
		_ = header[7:]
	}
	_ = header[:]
}

func filled(w http.ResponseWriter, r *http.Request) {
	_ = strings.Split(r.Header.Get("X-Token")+"  ", " ")[1]
}

func prefix(w http.ResponseWriter, r *http.Request) {
	if header := r.Header.Get("X-Token"); strings.HasPrefix(header, "Bearer ") {
		_ = header[7:]
	}
}

func clientAddress(r *http.Request) string { return r.RemoteAddr }

func recorded(w http.ResponseWriter, r *http.Request) {
	address := clientAddress(r) // refuses nothing
	_ = strings.Split(r.Header.Get("X-Token"), " ")[1] // want "the code uses part 2"
	_ = address
}

func userOf(r *http.Request) string { return r.Header.Get("X-Token") }

func refused(w http.ResponseWriter, r *http.Request) {
	if userOf(r) == "" {
		return
	}
	_ = strings.Split(r.Header.Get("X-Token"), " ")[1]
}
`)
}

func TestRequestValuePanic(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleRequestPartPanic, map[string]string{
		"github.com/gin-gonic/gin/gin.go": `package gin

type Context struct{}

func (c *Context) ShouldBindJSON(obj any) error { return nil }
`,
		"p/p.go": `package p

import (
	"encoding/json"
	"net/http"

	"github.com/gin-gonic/gin"
)

func values(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if json.NewDecoder(r.Body).Decode(&body) != nil {
		return
	}
	name := body["name"].(string) // want "the code uses the value of the message for \"name\", and panics if the message has no value with the type string"
	count := body["count"].(float64)
	_, _ = name, count
}

func examinedValues(c *gin.Context) {
	var body map[string]any
	if c.ShouldBindJSON(&body) != nil {
		return
	}
	if name, ok := body["name"].(string); ok {
		_ = name
	}
	if body["count"] != nil {
		_ = body["count"].(float64)
	}
}

func answer(resp *http.Response) string {
	var body map[string]any
	json.NewDecoder(resp.Body).Decode(&body)
	return body["name"].(string)
}
`,
	}, "p")
}

func TestRequestZeroDivisor(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleRequestPartPanic, `package p

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
)

func list(limit int) ([]string, int, error) { return nil, 0, nil }

func validate(limit int) error {
	if limit < 1 {
		return errors.New("wrong limit")
	}
	return nil
}

func pages(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	_, total, err := list(limit)
	if err != nil {
		return
	}
	fmt.Fprintln(w, (total+limit-1)/limit) // want "the code uses the number of the request for \"limit\", and panics if the number is 0"
}

func withDefault(w http.ResponseWriter, r *http.Request) {
	size := int64(10)
	if text := r.FormValue("size"); text != "" {
		number, err := strconv.ParseInt(text, 10, 64)
		if err != nil {
			return
		}
		size = number
	}
	fmt.Fprintln(w, 100/size) // want "for \"size\", and panics if the number is 0"
}

func floating(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	fmt.Fprintln(w, 100/float64(limit))
}

func compared(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 10
	}
	fmt.Fprintln(w, 100/limit)
}

func validated(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if err := validate(limit); err != nil {
		return
	}
	fmt.Fprintln(w, 100/limit)
}

type page struct{ limit int }

func (p *page) fill() {
	if p.limit == 0 {
		p.limit = 10
	}
}

func filled(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	p := page{limit}
	p.fill()
	fmt.Fprintln(w, 100/p.limit)
}

func permitted(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if !map[int]bool{10: true, 25: true}[limit] {
		return
	}
	fmt.Fprintln(w, 100/limit)
}

func largest(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	fmt.Fprintln(w, 100/max(limit, 1))
}
`)
}
