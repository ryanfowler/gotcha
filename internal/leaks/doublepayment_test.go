package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestDoublePayment(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleDoublePayment, `package p

import (
	"database/sql"
	"errors"
	"time"
)

var errDone = errors.New("done")

func Pay(db *sql.DB, id int) error {
	var status string
	var user, amount int
	if err := db.QueryRow("SELECT user_id, amount, status FROM orders WHERE id = $1", id).Scan(&user, &amount, &status); err != nil {
		return err
	}
	if status != "pending" {
		return errDone
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("UPDATE wallets SET balance = balance + $1 WHERE user_id = $2", amount, user); err != nil { // want "the function reads status"
		return err
	}
	if _, err := tx.Exec("UPDATE orders SET status = 'paid' WHERE id = $1", id); err != nil {
		return err
	}
	return tx.Commit()
}

func Redeem(tx *sql.Tx, code string, user int) error {
	var used sql.NullTime
	if err := tx.QueryRow("SELECT used_at FROM coupons WHERE code = $1", code).Scan(&used); err != nil {
		return err
	}
	if used.Valid {
		return errDone
	}
	if _, err := tx.Exec("UPDATE coupons SET used_at = $1 WHERE code = $2", time.Now(), code); err != nil {
		return err
	}
	_, err := tx.Exec("UPDATE users SET credits = credits + 10 WHERE id = $1", user) // want "the function reads used_at"
	return err
}

func PayPending(db *sql.DB, id int) error {
	var user int
	if err := db.QueryRow("SELECT user_id FROM orders WHERE id = $1 AND status = 'pending'", id).Scan(&user); err != nil {
		return err
	}
	if _, err := db.Exec("UPDATE wallets SET balance = balance + 1 WHERE user_id = $1", user); err != nil { // want "the function reads status"
		return err
	}
	_, err := db.Exec("UPDATE orders SET status = 'paid' WHERE id = $1", id)
	return err
}

func PayIgnored(db *sql.DB, id, user int) error {
	var status string
	if err := db.QueryRow("SELECT status FROM orders WHERE id = $1", id).Scan(&status); err != nil {
		return err
	}
	if status != "pending" {
		return errDone
	}
	if _, err := db.Exec("UPDATE orders SET status = 'paid' WHERE id = $1 AND status = 'pending'", id); err != nil {
		return err
	}
	_, err := db.Exec("UPDATE wallets SET balance = balance + 1 WHERE user_id = $1", user) // want "ignores the number of changed rows"
	return err
}

func GoodCondition(db *sql.DB, id, user int) error {
	var status string
	if err := db.QueryRow("SELECT status FROM orders WHERE id = $1", id).Scan(&status); err != nil {
		return err
	}
	if status != "pending" {
		return errDone
	}
	result, err := db.Exec("UPDATE orders SET status = 'paid' WHERE id = $1 AND status = 'pending'", id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n == 0 {
		return errDone
	}
	_, err = db.Exec("UPDATE wallets SET balance = balance + 1 WHERE user_id = $1", user)
	return err
}

func GoodClaim(db *sql.DB, id, user int) error {
	result, err := db.Exec("UPDATE auctions SET ended = true WHERE id = $1 AND NOT ended", id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n == 0 {
		return errDone
	}
	var status string
	if err := db.QueryRow("SELECT status FROM bids WHERE auction_id = $1", id).Scan(&status); err != nil {
		return err
	}
	if status != "active" {
		return errDone
	}
	if _, err := db.Exec("UPDATE wallets SET balance = balance - 1 WHERE user_id = $1", user); err != nil {
		return err
	}
	_, err = db.Exec("UPDATE bids SET status = 'won' WHERE auction_id = $1", id)
	return err
}

func GoodLock(tx *sql.Tx, id, user int) error {
	var status string
	if err := tx.QueryRow("SELECT status FROM locked_orders WHERE id = $1 FOR UPDATE", id).Scan(&status); err != nil {
		return err
	}
	if status != "pending" {
		return errDone
	}
	if _, err := tx.Exec("UPDATE wallets SET balance = balance + 1 WHERE user_id = $1", user); err != nil {
		return err
	}
	_, err := tx.Exec("UPDATE locked_orders SET status = 'paid' WHERE id = $1", id)
	return err
}

func GoodOtherBranch(db *sql.DB, id, user int, pay bool) error {
	var status string
	if err := db.QueryRow("SELECT status FROM orders WHERE id = $1", id).Scan(&status); err != nil {
		return err
	}
	if status != "pending" {
		return errDone
	}
	if pay {
		_, err := db.Exec("UPDATE wallets SET balance = balance + 1 WHERE user_id = $1", user)
		return err
	}
	_, err := db.Exec("UPDATE orders SET status = 'refused' WHERE id = $1", id)
	return err
}

func GoodNoAmount(db *sql.DB, id int) error {
	var status string
	if err := db.QueryRow("SELECT status FROM orders WHERE id = $1", id).Scan(&status); err != nil {
		return err
	}
	if status != "pending" {
		return errDone
	}
	_, err := db.Exec("UPDATE orders SET status = 'paid' WHERE id = $1", id)
	return err
}
`)
}

func TestDoublePaymentGorm(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleDoublePayment, map[string]string{
		"gorm.io/gorm/gorm.go": `package gorm

type DB struct {
	Error        error
	RowsAffected int64
}

func (d *DB) First(dest any, conds ...any) *DB       { return d }
func (d *DB) Where(query any, args ...any) *DB       { return d }
func (d *DB) Model(value any) *DB                    { return d }
func (d *DB) Save(value any) *DB                     { return d }
func (d *DB) Update(column string, value any) *DB    { return d }
func (d *DB) Transaction(fc func(tx *DB) error) error { return fc(d) }

func Expr(text string, args ...any) any { return text }
`,
		"p/p.go": `package p

import (
	"errors"

	"gorm.io/gorm"
)

var errDone = errors.New("done")

type Order struct {
	ID, UserID, Amount int
	Status             string
}

type User struct {
	ID, Balance int
}

func Saved(db *gorm.DB, id int) error {
	var order Order
	if err := db.First(&order, id).Error; err != nil {
		return err
	}
	if order.Status != "pending" {
		return errDone
	}
	db.Model(&User{}).Where("id = ?", order.UserID).Update("balance", gorm.Expr("balance + ?", order.Amount)) // want "the function reads Status"
	order.Status = "paid"
	return db.Save(&order).Error
}

func Updated(db *gorm.DB, id int) error {
	var order Order
	if err := db.Where("id = ? AND status = ?", id, "pending").First(&order).Error; err != nil {
		return err
	}
	var user User
	db.First(&user, order.UserID)
	user.Balance += order.Amount
	db.Save(&user) // want "the function reads Status"
	return db.Model(&order).Update("status", "paid").Error
}

var last Order

func GoodGlobal(db *gorm.DB) error {
	if err := db.First(&last).Error; err != nil {
		return err
	}
	if last.Status != "pending" {
		return errDone
	}
	db.Model(&User{}).Update("balance", gorm.Expr("balance + ?", 10))
	return db.Model(&last).Update("status", "paid").Error
}

func IgnoredRows(db *gorm.DB, id int) error {
	var order Order
	if err := db.First(&order, id).Error; err != nil {
		return err
	}
	if order.Status != "pending" {
		return errDone
	}
	if err := db.Model(&order).Where("status = ?", "pending").Update("status", "paid").Error; err != nil {
		return err
	}
	return db.Model(&User{}).Where("id = ?", order.UserID).Update("balance", gorm.Expr("balance + ?", order.Amount)).Error // want "ignores the number of changed rows"
}

func GoodCondition(db *gorm.DB, id int) error {
	var order Order
	if err := db.First(&order, id).Error; err != nil {
		return err
	}
	if order.Status != "pending" {
		return errDone
	}
	result := db.Model(&order).Where("status = ?", "pending").Update("status", "paid")
	if result.Error != nil || result.RowsAffected == 0 {
		return errDone
	}
	return db.Model(&User{}).Where("id = ?", order.UserID).Update("balance", gorm.Expr("balance + ?", order.Amount)).Error
}

func GoodNotExamined(db *gorm.DB, id int) error {
	var order Order
	if err := db.First(&order, id).Error; err != nil {
		return err
	}
	db.Model(&User{}).Where("id = ?", order.UserID).Update("balance", gorm.Expr("balance + ?", order.Amount))
	order.Status = "paid"
	return db.Save(&order).Error
}

func GoodNoAmount(db *gorm.DB, id int) error {
	var order Order
	if err := db.First(&order, id).Error; err != nil {
		return err
	}
	if order.Status != "pending" {
		return errDone
	}
	order.Status = "paid"
	return db.Save(&order).Error
}
`,
	}, "p")
}
