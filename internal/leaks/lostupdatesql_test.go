package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestLostUpdateSQL(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleLostUpdate, `package p

import (
	"context"
	"database/sql"
	"errors"
	"sync"
)

func Pay(tx *sql.Tx, id, amount int) error {
	var balance int
	if err := tx.QueryRow("SELECT balance FROM accounts WHERE id = $1", id).Scan(&balance); err != nil {
		return err
	}
	if balance < amount {
		return errors.New("not sufficient")
	}
	_, err := tx.Exec("UPDATE accounts SET balance = $1 WHERE id = $2", balance-amount, id) // want "the function reads balance"
	return err
}

func PayInPlace(ctx context.Context, db *sql.DB, id, amount int) error {
	var name string
	var balance int
	if err := db.QueryRowContext(ctx, "SELECT name, COALESCE(a.balance, 0) FROM public.accounts a WHERE id = ?", id).Scan(&name, &balance); err != nil {
		return err
	}
	balance += amount
	if balance < 0 {
		balance = 0
	}
	_, err := db.ExecContext(ctx, "UPDATE public.accounts SET name = ?, balance = ? WHERE id = ?", name, balance, id) // want "the function reads balance"
	return err
}

type account struct {
	ID      int
	Balance float64
}

func PayField(db *sql.DB, id int, amount float64) error {
	var a account
	if err := db.QueryRow("SELECT id, balance FROM accounts WHERE id = $1", id).Scan(&a.ID, &a.Balance); err != nil {
		return err
	}
	a.Balance -= amount
	_, err := db.Exec("UPDATE accounts SET balance = $2::numeric WHERE id = $1", a.ID, a.Balance) // want "the function reads balance"
	return err
}

func GoodLocked(tx *sql.Tx, id, amount int) error {
	var balance int
	if err := tx.QueryRow("SELECT balance FROM locked_accounts WHERE id = $1 FOR UPDATE", id).Scan(&balance); err != nil {
		return err
	}
	_, err := tx.Exec("UPDATE locked_accounts SET balance = $1 WHERE id = $2", balance-amount, id)
	return err
}

func GoodOld(db *sql.DB, id, amount int) error {
	var balance int
	if err := db.QueryRow("SELECT balance FROM accounts WHERE id = $1", id).Scan(&balance); err != nil {
		return err
	}
	_, err := db.Exec("UPDATE accounts SET balance = $1 WHERE id = $2 AND balance = $3", balance-amount, id, balance)
	return err
}

func GoodPossiblySQLite(tx *sql.Tx, id, amount int) error {
	var balance int
	if err := tx.QueryRow("SELECT balance FROM accounts WHERE id = ?", id).Scan(&balance); err != nil {
		return err
	}
	_, err := tx.Exec("UPDATE accounts SET balance = ? WHERE id = ?", balance-amount, id)
	return err
}

func GoodDatabase(db *sql.DB, id, amount int) error {
	var balance int
	if err := db.QueryRow("SELECT balance FROM accounts WHERE id = $1", id).Scan(&balance); err != nil {
		return err
	}
	_, err := db.Exec("UPDATE accounts SET balance = balance - $1 WHERE id = $2", amount, id)
	return err
}

func GoodOtherTable(db *sql.DB, id, amount int) error {
	var balance int
	if err := db.QueryRow("SELECT balance FROM accounts WHERE id = $1", id).Scan(&balance); err != nil {
		return err
	}
	_, err := db.Exec("UPDATE reports SET balance = $1 WHERE id = $2", balance-amount, id)
	return err
}

func LockSchema(tx *sql.Tx, id int) error {
	_, err := tx.Exec("SELECT balance FROM public.shared WHERE id = $1 FOR UPDATE", id)
	return err
}

func GoodLockedBefore(tx *sql.Tx, id, amount int) error {
	var balance int
	if err := tx.QueryRow("SELECT balance FROM shared WHERE id = $1", id).Scan(&balance); err != nil {
		return err
	}
	_, err := tx.Exec("UPDATE shared SET balance = $1 WHERE id = $2", balance-amount, id)
	return err
}

func GoodOtherTableInCondition(db *sql.DB, id, user, amount int) error {
	var balance int
	if err := db.QueryRow("SELECT balance FROM wallets WHERE id IN (SELECT wallet_id FROM members WHERE user_id = $1)", user).Scan(&balance); err != nil {
		return err
	}
	_, err := db.Exec("UPDATE members SET balance = $1 WHERE id = $2", balance-amount, id)
	return err
}

func GoodOtherRow(db *sql.DB, from, to, fee int) error {
	var balance int
	if err := db.QueryRow("SELECT balance FROM accounts WHERE id = $1", from).Scan(&balance); err != nil {
		return err
	}
	_, err := db.Exec("UPDATE accounts SET balance = $1 WHERE id = $2", balance-fee, to)
	return err
}

func PayReturning(db *sql.DB, amount int) error {
	var balance int
	if err := db.QueryRow("SELECT balance FROM bank").Scan(&balance); err != nil {
		return err
	}
	_, err := db.Exec("UPDATE bank SET balance = $1 RETURNING balance", balance-amount) // want "the function reads balance"
	return err
}

func GoodSet(db *sql.DB, id, amount int) error {
	var balance int
	if err := db.QueryRow("SELECT balance FROM accounts WHERE id = $1", id).Scan(&balance); err != nil {
		return err
	}
	if balance == amount {
		return nil
	}
	_, err := db.Exec("UPDATE accounts SET balance = $1 WHERE id = $2", amount, id)
	return err
}

type store struct {
	mu sync.Mutex
	db *sql.DB
}

func (s *store) GoodCaller(id, amount int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.add(id, amount)
}

func (s *store) add(id, amount int) error {
	var balance int
	if err := s.db.QueryRow("SELECT balance FROM accounts WHERE id = $1", id).Scan(&balance); err != nil {
		return err
	}
	_, err := s.db.Exec("UPDATE accounts SET balance = $1 WHERE id = $2", balance+amount, id)
	return err
}
`)
}
