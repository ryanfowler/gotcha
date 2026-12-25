package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestNegativeAmount checks the subtractions of a number that a client can make negative.
func TestNegativeAmount(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"gorm.io/gorm/gorm.go": `package gorm

type DB struct{ Error error }

func Expr(sql string, args ...any) any { return nil }

func (db *DB) Model(value any) *DB                 { return db }
func (db *DB) First(dest any, conds ...any) *DB    { return db }
func (db *DB) Save(value any) *DB                  { return db }
func (db *DB) Update(column string, value any) *DB { return db }
`,
		"github.com/gin-gonic/gin/gin.go": `package gin

type Context struct{}

func (c *Context) ShouldBindJSON(obj any) error { return nil }

func (c *Context) ShouldBindWith(obj, b any) error { return nil }
`,
		"p/p.go": `package p

import (
	"database/sql"
	"encoding/json"
	"log"
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type Account struct{ Balance float64 }

type Product struct{ Stock int }

type Transfer struct {
	To     int
	Amount float64 ` + "`json:\"amount\" binding:\"required\"`" + `
}

type Checked struct {
	Amount float64 ` + "`json:\"amount\" binding:\"required,gt=0\"`" + `
}

type Unsigned struct{ Amount uint }

type Order struct {
	Items []struct{ ID, Quantity int }
}

var db *gorm.DB

func Withdraw(c *gin.Context) {
	var input Transfer
	if err := c.ShouldBindJSON(&input); err != nil {
		return
	}
	var account Account
	db.First(&account, 1)
	if account.Balance < input.Amount {
		return
	}
	account.Balance -= input.Amount // want "the code subtracts the field Amount of the request from Balance"
	db.Save(&account)
	log.Println("withdraw", input.Amount)
}

func Buy(w http.ResponseWriter, r *http.Request) {
	var order Order
	json.NewDecoder(r.Body).Decode(&order)
	for _, item := range order.Items {
		var product Product
		db.First(&product, item.ID)
		if product.Stock < item.Quantity {
			return
		}
		product.Stock -= item.Quantity // want "the code subtracts the field Quantity of the request from Stock"
		db.Save(&product)
	}
}

func Change(c *gin.Context) {
	var input Transfer
	c.ShouldBindJSON(&input)
	var account Account
	if input.To == 0 {
		account.Balance += input.Amount
	} else {
		account.Balance -= input.Amount // want "the code subtracts the field Amount of the request from Balance"
	}
	db.Save(&account)
}

func Expr(c *gin.Context) {
	var input Transfer
	c.ShouldBindJSON(&input)
	db.Model(&Account{}).Update("balance", gorm.Expr("balance - ?", input.Amount)) // want "the code subtracts the field Amount of the request from balance"
}

func Exec(tx *sql.Tx, r *http.Request) {
	var input Transfer
	json.NewDecoder(r.Body).Decode(&input)
	tx.Exec("UPDATE accounts SET balance = balance - $2 WHERE id = $1", input.To, input.Amount) // want "the code subtracts the field Amount of the request from balance"
}

func ExecTwo(tx *sql.Tx, r *http.Request) {
	var input Transfer
	json.NewDecoder(r.Body).Decode(&input)
	tx.Exec("UPDATE a SET note = 'why? it''s', balance = a.balance::numeric - ?::numeric /* ? */ WHERE id = ?", input.Amount, input.To) // want "the code subtracts the field Amount of the request from balance"
}

func StoredAndLogged(c *gin.Context) {
	var input Transfer
	c.ShouldBindJSON(&input)
	var account Account
	rest := account.Balance - input.Amount // want "the code subtracts the field Amount of the request from Balance"
	account.Balance = rest
	log.Println(int64(rest))
}

func NotZero(c *gin.Context) {
	var input Transfer
	c.ShouldBindJSON(&input)
	if input.Amount == 0 {
		return
	}
	var account Account
	account.Balance -= input.Amount // want "the code subtracts the field Amount of the request from Balance"
	db.Save(&account)
}

func GoodSQL(tx *sql.Tx, r *http.Request) {
	var input Transfer
	json.NewDecoder(r.Body).Decode(&input)
	tx.Exec("UPDATE accounts SET balance = balance - $1 WHERE id = $2 AND $1 > 0", input.Amount, input.To)
	tx.Exec("UPDATE accounts SET balance = balance - ? WHERE id = ? AND ? > 0", input.Amount, input.To, input.Amount)
	tx.Exec("UPDATE accounts SET msg = 'balance - ? ' WHERE id = ?", input.To)
	tx.Exec("UPDATE accounts -- balance = balance - ?\nSET id = ?", input.To)
	tx.Query("SELECT id FROM accounts WHERE balance - $1 >= 0", input.Amount)
}

type positive float64

func (p *positive) UnmarshalJSON(data []byte) error { return nil }

func GoodType(c *gin.Context) {
	var input struct{ Amount positive }
	c.ShouldBindJSON(&input)
	var account Account
	account.Balance -= float64(input.Amount)
	db.Save(&account)
}

func GoodWith(c *gin.Context) {
	var input Transfer
	c.ShouldBindWith(&input, nil)
	if !input.valid() {
		return
	}
	var account Account
	account.Balance -= input.Amount
	db.Save(&account)
}

func GoodSwitch(c *gin.Context) {
	var input Transfer
	c.ShouldBindJSON(&input)
	switch input.Amount {
	case 10, 20, 50:
		var account Account
		account.Balance -= input.Amount
		db.Save(&account)
	}
}

func check(amount *float64) bool { return *amount > 0 }

func GoodPointer(c *gin.Context) {
	var input Transfer
	c.ShouldBindJSON(&input)
	if !check(&input.Amount) {
		return
	}
	var account Account
	account.Balance -= input.Amount
	db.Save(&account)
}

func GoodTest(c *gin.Context) {
	var input Transfer
	c.ShouldBindJSON(&input)
	if input.Amount <= 0 {
		return
	}
	var account Account
	account.Balance -= input.Amount
	db.Save(&account)
}

func GoodMinimum(c *gin.Context) {
	var input Transfer
	c.ShouldBindJSON(&input)
	if input.Amount < 50000 {
		return
	}
	var account Account
	account.Balance -= input.Amount
	db.Save(&account)
}

func GoodUndo(c *gin.Context) {
	var input Transfer
	c.ShouldBindJSON(&input)
	var account Account
	account.Balance += input.Amount
	if db.Save(&account).Error != nil {
		account.Balance -= input.Amount
	}
}

func GoodTag(c *gin.Context) {
	var input Checked
	c.ShouldBindJSON(&input)
	var account Account
	account.Balance -= input.Amount
	db.Save(&account)
}

func GoodUnsigned(c *gin.Context) {
	var input Unsigned
	c.ShouldBindJSON(&input)
	var account Account
	account.Balance -= float64(input.Amount)
	db.Save(&account)
}

func (t *Transfer) valid() bool { return t.Amount > 0 }

func GoodMethod(c *gin.Context) {
	var input Transfer
	c.ShouldBindJSON(&input)
	if !input.valid() {
		return
	}
	var account Account
	account.Balance -= input.Amount
	db.Save(&account)
}

func isPositive(n float64) bool { return n > 0 }

func GoodFunction(c *gin.Context) {
	var input Transfer
	c.ShouldBindJSON(&input)
	if !isPositive(input.Amount) {
		return
	}
	var account Account
	account.Balance -= input.Amount
	db.Save(&account)
}

func GoodTotal(w http.ResponseWriter, r *http.Request) {
	var order Order
	json.NewDecoder(r.Body).Decode(&order)
	for _, item := range order.Items {
		if total := item.Quantity * 10; total < 1 {
			return
		}
		var product Product
		product.Stock -= item.Quantity
		db.Save(&product)
	}
}

func GoodDeposit(c *gin.Context) {
	var input Transfer
	c.ShouldBindJSON(&input)
	var account Account
	account.Balance += input.Amount
	db.Save(&account)
}

func GoodOther(amount float64) {
	var account Account
	account.Balance -= amount
	db.Save(&account)
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleNegativeAmount: true}}), "p")
}
