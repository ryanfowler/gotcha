package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestPaymentEvents(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/gofiber/fiber/v2/fiber.go": `package fiber
type Ctx struct{}
func (*Ctx) BodyParser(any) error { return nil }
func (*Ctx) Body() []byte { return nil }
func (*Ctx) Get(string, ...string) string { return "" }
func (*Ctx) SendStatus(int) error { return nil }
`,
		"p/p.go": `package p

import (
	"encoding/json"
	"io"
	"log"
	"net/http"

	"github.com/gofiber/fiber/v2"
)

type EventType string

type Event struct {
	Type EventType
	Data struct{ OrderID, Status string }
}

type Notice struct {
	OrderID, TransactionStatus, SignatureKey string
}

func markPaid(id string) error { return nil }

func BadStripe(w http.ResponseWriter, r *http.Request) {
	payload, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 65536))
	var event Event
	if err := json.Unmarshal(payload, &event); err != nil {
		return
	}
	switch event.Type {
	case "payment_intent.failed":
		log.Println("failed")
	case "checkout.session.completed": // want "a client can send the message checkout.session.completed to this handler"
		markPaid(event.Data.OrderID)
	}
}

func BadMap(c *fiber.Ctx) error {
	var notice map[string]any
	if err := json.Unmarshal(c.Body(), &notice); err != nil {
		return err
	}
	id, _ := notice["order_id"].(string)
	status, _ := notice["transaction_status"].(string)
	if status == "capture" || status == "settlement" { // want "a client can send the message settlement"
		return markPaid(id)
	}
	return c.SendStatus(200)
}

func BadStore(c *fiber.Ctx) error {
	var notice Notice
	c.BodyParser(&notice)
	status := "open"
	order := &Notice{}
	if notice.TransactionStatus == "settlement" { // want "a client can send the message settlement"
		order.TransactionStatus = "paid"
	}
	log.Println(status, order)
	return save(order)
}

func save(*Notice) error { return nil }

func XenditCallback(c *fiber.Ctx) error {
	var body struct{ ID, Status string }
	c.BodyParser(&body)
	if body.Status != "PAID" { // want "a client can send the message PAID"
		return nil
	}
	return markPaid(body.ID)
}

func GoodHeader(c *fiber.Ctx) error {
	if c.Get("X-Callback-Token") != "x" {
		return nil
	}
	var notice Notice
	c.BodyParser(&notice)
	if notice.TransactionStatus == "settlement" {
		return markPaid(notice.OrderID)
	}
	return nil
}

func GoodField(c *fiber.Ctx) error {
	var notice Notice
	c.BodyParser(&notice)
	if notice.SignatureKey != sum(notice.OrderID) {
		return nil
	}
	if notice.TransactionStatus == "settlement" {
		return markPaid(notice.OrderID)
	}
	return nil
}

func sum(id string) string { return id }

func GoodVerified(c *fiber.Ctx) error {
	var notice Notice
	c.BodyParser(&notice)
	if !accepted(c) {
		return nil
	}
	if notice.TransactionStatus == "settlement" {
		return markPaid(notice.OrderID)
	}
	return nil
}

func accepted(c *fiber.Ctx) bool { return c.Get("X-Signature") == "x" }

func GoodAsks(c *fiber.Ctx) error {
	var notice Notice
	c.BodyParser(&notice)
	resp, err := http.Get("https://api.example.com/" + notice.OrderID)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if notice.TransactionStatus == "settlement" {
		return markPaid(notice.OrderID)
	}
	return nil
}

func GoodLog(c *fiber.Ctx) error {
	var notice Notice
	c.BodyParser(&notice)
	if notice.TransactionStatus == "settlement" {
		log.Println("paid", notice.OrderID)
	}
	return nil
}

func GoodReply(c *fiber.Ctx) error {
	var event Event
	c.BodyParser(&event)
	if event.Type == "checkout.session.completed" {
		log.Println("paid", event.Data.OrderID)
		return c.SendStatus(200)
	}
	return nil
}

func SendToChannel(text string) {}

func GoodChat(c *fiber.Ctx) error {
	var event Event
	c.BodyParser(&event)
	if event.Type == "customer.subscription.created" {
		SendToChannel("a person subscribed")
	}
	return nil
}

func GoodReport(c *fiber.Ctx) error {
	var body struct{ ID, Kind string }
	c.BodyParser(&body)
	if body.Kind == "settlement" {
		return markPaid(body.ID)
	}
	return nil
}

func BadSelect(c *fiber.Ctx) error {
	var notice map[string]string
	c.BodyParser(&notice)
	status := "open"
	if notice["transactionStatus"] == "settlement" { // want "a client can send the message settlement"
		status = "paid"
	}
	return save(&Notice{OrderID: status})
}

func GoodValues(w http.ResponseWriter, r *http.Request) {
	if len(r.Header.Values("X-Key")) == 0 {
		return
	}
	var event Event
	json.NewDecoder(r.Body).Decode(&event)
	if event.Type == "checkout.session.completed" {
		markPaid(event.Data.OrderID)
	}
}

func HandleMessage(c *fiber.Ctx) error {
	var event Event
	c.BodyParser(&event)
	return process(&event)
}

func process(event *Event) error {
	if event.Type == "charge.success" { // want "a client can send the message charge.success"
		return markPaid(event.Data.OrderID)
	}
	return nil
}

func SafeMessage(c *fiber.Ctx) error {
	if !accepted(c) {
		return nil
	}
	var event Event
	c.BodyParser(&event)
	return processSafe(&event)
}

func processSafe(event *Event) error {
	if event.Type == "charge.success" {
		return markPaid(event.Data.OrderID)
	}
	return nil
}

type webhookHandler struct{}

func (*webhookHandler) Receive(c *fiber.Ctx) error {
	var body struct{ ID, Status string }
	c.BodyParser(&body)
	if body.Status == "PAID" { // want "a client can send the message PAID"
		return markPaid(body.ID)
	}
	return nil
}

func ChangeStatus(c *fiber.Ctx) error {
	var body struct{ ID, Status string }
	c.BodyParser(&body)
	if body.Status == "PAID" {
		return markPaid(body.ID)
	}
	return nil
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleUnverifiedPayment: true}}), "p")
}
