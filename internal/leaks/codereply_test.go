package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestCodeInReply checks handlers that send a one-time code or a reset token to the client.
func TestCodeInReply(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/gin-gonic/gin/gin.go": `package gin

type H map[string]any

type Context struct{}

func (c *Context) JSON(code int, obj any)       {}
func (c *Context) ShouldBindJSON(obj any) error { return nil }
func (c *Context) Query(name string) string     { return "" }
`,
		"p/p.go": `package p

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	mrand "math/rand"
	"net/http"
	"os"

	"github.com/gin-gonic/gin"
)

type request struct{ Email, OTP string }

type reply struct {
	Message string
	OTP     string
}

var (
	cfg   struct{ Env string }
	debug bool
)

func generateOTP() string               { return fmt.Sprint(mrand.Intn(1000000)) }
func hashOTP(otp string) string         { return otp }
func save(email, otp string) error      { return nil }
func parseToken(text string) string     { return "" }
func newResetToken(email string) (string, error) { return "", nil }

func SendOTP(c *gin.Context) {
	var req request
	c.ShouldBindJSON(&req)
	otp := generateOTP()
	save(req.Email, otp)
	c.JSON(200, gin.H{"message": "sent", "otp": otp}) // want "the reply contains the new code otp"
}

func RequestOTP(c *gin.Context) {
	c.JSON(200, gin.H{"email": c.Query("email"), "otp": generateOTP()}) // want "the reply contains the new code otp"
}

func SendTOTPGood(c *gin.Context) {
	c.JSON(200, gin.H{"email": c.Query("email"), "otp": generateOTP()})
}

func Register(c *gin.Context) {
	var req request
	c.ShouldBindJSON(&req)
	otp := fmt.Sprintf("%06d", mrand.Intn(1000000))
	save(req.Email, otp)
	c.JSON(200, reply{Message: "sent", OTP: otp}) // want "the reply contains the new code OTP"
}

func ForgotPassword(w http.ResponseWriter, r *http.Request) {
	b := make([]byte, 16)
	rand.Read(b)
	token := hex.EncodeToString(b)
	save(r.FormValue("email"), token)
	json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"reset_token": token}}) // want "the reply contains the new code reset_token"
}

func SendVerificationCode(c *gin.Context) {
	n, _ := rand.Int(rand.Reader, big.NewInt(1000000))
	code := fmt.Sprintf("%06d", n.Int64())
	save(c.Query("email"), code)
	c.JSON(200, gin.H{"code": code}) // want "the reply contains the new code code"
}

func RequestReset(c *gin.Context) {
	token, err := newResetToken(c.Query("email"))
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(200, gin.H{"resetToken": token}) // want "the reply contains the new code resetToken"
}

func roleOf(c *gin.Context) string { return "" }
func newCSRFToken() string           { return "" }
func sendResult(err error) string { return "" }
func newErrorCode() string           { return "" }
func encodeOTP(otp string) string    { return otp }
func redactOTP(otp string) string    { return otp }

func ForgotGoodOther(c *gin.Context) {
	c.JSON(400, gin.H{"email": c.Query("email"), "token": newCSRFToken()})
	c.JSON(400, gin.H{"error": "invalid email", "code": newErrorCode()})
	c.JSON(400, gin.H{"email": c.Query("email"), "code": sendResult(nil)})
	c.JSON(200, gin.H{"otp": encodeOTP(c.Query("otp"))})
	c.JSON(200, gin.H{"otp": redactOTP(generateOTP())})
}

func ForgotGoodAdministrator(c *gin.Context) {
	if roleOf(c) == "ADMIN" {
		token, _ := newResetToken(c.Query("email"))
		c.JSON(200, gin.H{"reset_token": token})
	}
}

type account struct{ Email, VerificationCode string }

func RegisterGoodRemoved(c *gin.Context) {
	a := account{Email: c.Query("email"), VerificationCode: generateOTP()}
	save(a.Email, a.VerificationCode)
	a.VerificationCode = ""
	c.JSON(200, gin.H{"account": a})
}

// The message is not the address of a person.
func SendGoodCode(c *gin.Context) {
	c.JSON(200, gin.H{"message": "no email", "otp": generateOTP()})
}

func GoodVerifyOTP(c *gin.Context) {
	token, _ := newResetToken(c.Query("email"))
	c.JSON(200, gin.H{"reset_token": token})
}

func ForgotGoodSelectAccount(c *gin.Context) {
	if email := parseToken(c.Query("token")); email != "" {
		token, _ := newResetToken(email)
		c.JSON(200, gin.H{"reset_token": token})
	}
}

func ForgotGoodDevelopment(c *gin.Context) {
	otp := generateOTP()
	save(c.Query("email"), otp)
	data := gin.H{"message": "sent"}
	if cfg.Env == "development" {
		data["otp"] = otp
	}
	c.JSON(200, data)
	if debug {
		c.JSON(200, gin.H{"otp": otp})
	}
	if os.Getenv("APP_ENV") != "prod" {
		c.JSON(200, gin.H{"otp": otp})
	}
}

func SendOTPGoodEcho(c *gin.Context) {
	var req request
	c.ShouldBindJSON(&req)
	c.JSON(200, gin.H{"email": req.Email, "otp": req.OTP, "code": 200})
	c.JSON(200, gin.H{"otp": c.Query("otp")})
}

func SendOTPGoodHash(c *gin.Context) {
	otp := generateOTP()
	save(c.Query("email"), otp)
	c.JSON(200, gin.H{"otp": hashOTP(otp)})
}

// The person shows this code to the driver.
func GoodDeliveryOTP(c *gin.Context) {
	otp := generateOTP()
	save(c.Query("email"), otp)
	c.JSON(200, gin.H{"otp": otp})
}

// The code is for a lesson, and not for an address.
func GenerateOTPGoodLesson(c *gin.Context) {
	c.JSON(200, gin.H{"otp": generateOTP(), "lesson": c.Query("lesson")})
}

type hiddenReply struct {
	Message    string ` + "`json:\"message\"`" + `
	ResetToken string ` + "`json:\"-\"`" + `
	otp        string
}

func ForgotGoodHiddenFields(w http.ResponseWriter, r *http.Request) {
	otp := generateOTP()
	token, _ := newResetToken(r.FormValue("email"))
	save(r.FormValue("email"), otp)
	json.NewEncoder(w).Encode(hiddenReply{Message: "sent", ResetToken: token, otp: otp})
}

type customReply struct {
	Message string
	OTP     string
}

func (r customReply) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]string{"message": r.Message})
}

func SendOTPGoodCustomMarshal(c *gin.Context) {
	var req request
	c.ShouldBindJSON(&req)
	otp := generateOTP()
	save(req.Email, otp)
	c.JSON(200, customReply{Message: "sent", OTP: otp})
}

type ptrCustomReply struct {
	Message string
	OTP     string
}

func (r *ptrCustomReply) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]string{"message": r.Message})
}

func SendOTPPtrCustomMarshal(c *gin.Context) {
	var req request
	c.ShouldBindJSON(&req)
	otp := generateOTP()
	save(req.Email, otp)
	c.JSON(200, &ptrCustomReply{Message: "sent", OTP: otp})
}

func SendOTPPtrCustomMarshalByValue(c *gin.Context) {
	var req request
	c.ShouldBindJSON(&req)
	otp := generateOTP()
	save(req.Email, otp)
	c.JSON(200, ptrCustomReply{Message: "sent", OTP: otp}) // want "the reply contains the new code OTP"
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleCodeInReply: true}}), "p")
}
