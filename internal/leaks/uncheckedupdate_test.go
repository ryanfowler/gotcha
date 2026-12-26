package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestUncheckedUpdate(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleUncheckedUpdate, map[string]string{
		"gorm.io/gorm/gorm.go": `package gorm

type DB struct {
	Error        error
	RowsAffected int64
}

func (d *DB) Where(query any, args ...any) *DB    { return d }
func (d *DB) Model(value any) *DB                 { return d }
func (d *DB) Update(column string, value any) *DB { return d }

func Expr(text string, args ...any) any { return text }
`,
		"p/p.go": `package p

import (
	"database/sql"
	"errors"

	"gorm.io/gorm"
)

var errAmount = errors.New("not sufficient")

func Transfer(tx *sql.Tx, from, to, amount int) error {
	_, err := tx.Exec("UPDATE accounts SET balance = balance - $1, updated_at = now() WHERE id = $2 AND balance >= $1", amount, from) // want "if balance does not agree"
	if err != nil {
		return err
	}
	_, err = tx.Exec("UPDATE accounts SET balance = balance + $1 WHERE id = $2", amount, to)
	return err
}

func Reserve(db *sql.DB, id, n int) {
	db.Exec("UPDATE products SET stock = stock - ? WHERE id = ? AND stock - ? >= 0", n, id, n) // want "if stock does not agree"
}

func ReserveNotNull(db *sql.DB, id, n int) {
	db.Exec("UPDATE products SET stock = stock - $1 WHERE stock IS NOT NULL AND id = $2 AND stock >= $1", n, id) // want "if stock does not agree"
}

func GoodRows(tx *sql.Tx, from, amount int) error {
	result, err := tx.Exec("UPDATE accounts SET balance = balance - $1 WHERE id = $2 AND balance >= $1", amount, from)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n == 0 {
		return errAmount
	}
	return nil
}

func GoodReturned(tx *sql.Tx, from, amount int) (sql.Result, error) {
	return tx.Exec("UPDATE accounts SET balance = balance - $1 WHERE id = $2 AND balance >= $1", amount, from)
}

type usage struct{ Used, Size int }

func Fill(db *sql.DB, id int, u usage) error {
	_, err := db.Exec("UPDATE disks SET used = disks.used + ? WHERE id = ? AND used + ? <= size", u.Used, id, u.Used) // want "if used does not agree"
	return err
}

func FillReversed(db *sql.DB, id, n int) error {
	_, err := db.Exec("UPDATE disks SET used = used + $1 WHERE id = $2 AND size >= (disks.used + $1)", n, id) // want "if used does not agree"
	if err != nil {
		return errors.New("the disk needs an exclusive and immediate deadlock()")
	}
	return nil
}

func TakeInParentheses(db *sql.DB, id, n int) error {
	_, err := db.Exec("UPDATE rooms SET free = free - $1 WHERE id = $2 AND (free - $1) >= 0", n, id) // want "if free does not agree"
	return err
}

func UnrelatedLock(tx *sql.Tx, id int) error {
	_, err := tx.Exec("SELECT id FROM orders x WHERE id = $1 FOR UPDATE", id)
	return err
}

func GoodConstant(db *sql.DB, id int) error {
	_, err := db.Exec("UPDATE users SET unread = unread - $1 WHERE id = $2 AND unread >= $1", 1, id)
	return err
}

func GoodDebt(db *sql.DB, id, n int) error {
	_, err := db.Exec("UPDATE users SET credit = credit - $1 WHERE id = $2 AND credit - $1 < 0", n, id)
	return err
}

func GoodCounter(db *sql.DB, id int) error {
	_, err := db.Exec("UPDATE users SET unread = unread - 1 WHERE id = $1 AND unread > 0", id)
	return err
}

func GoodOtherLimit(db *sql.DB, id, n, limit int) error {
	_, err := db.Exec("UPDATE jobs SET attempts = attempts + $1 WHERE id = $2 AND attempts < $3", n, id, limit)
	return err
}

func GoodNoCondition(tx *sql.Tx, from, amount int) error {
	_, err := tx.Exec("UPDATE accounts SET balance = balance - $1 WHERE id = $2", amount, from)
	return err
}

func GoodLock(tx *sql.Tx, from, amount int) error {
	var balance int
	if err := tx.QueryRow("SELECT balance FROM locked_accounts WHERE id = $1 FOR UPDATE", from).Scan(&balance); err != nil {
		return err
	}
	if balance < amount {
		return errAmount
	}
	_, err := tx.Exec("UPDATE locked_accounts SET balance = balance - $1 WHERE id = $2 AND balance >= $1", amount, from)
	return err
}

func Lock(tx *sql.Tx, id int) error {
	_, err := tx.Exec("SELECT quantity FROM items WHERE id = $1 FOR UPDATE", id)
	return err
}

func GoodLockedBefore(tx *sql.Tx, id, n int) error {
	_, err := tx.Exec("UPDATE items SET quantity = quantity - $1 WHERE id = $2 AND quantity >= $1", n, id)
	return err
}

type Product struct{ ID, Stock int }

func ReserveGorm(db *gorm.DB, id, n int) error {
	return db.Model(&Product{}).Where("id = ? AND stock >= ?", id, n).Update("stock", gorm.Expr("stock - ?", n)).Error // want "if stock does not agree"
}

func ReserveReversed(db *gorm.DB, id, n int) error {
	return db.Model(&Product{}).Where("id = ? AND ?<=stock", id, n).Update("stock", gorm.Expr("stock - ?", n)).Error // want "if stock does not agree"
}

func GoodGorm(db *gorm.DB, id, n int) error {
	result := db.Model(&Product{}).Where("id = ? AND stock >= ?", id, n).Update("stock", gorm.Expr("stock - ?", n))
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected == 0 {
		return errAmount
	}
	return nil
}

func GoodGormNoCondition(db *gorm.DB, id, n int) error {
	return db.Model(&Product{}).Where("id = ?", id).Update("stock", gorm.Expr("stock - ?", n)).Error
}
`,
	}, "p")
}
