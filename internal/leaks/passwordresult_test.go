package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestPasswordResult(t *testing.T) {
	runTextUse(t, report.RulePasswordInReply, `package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"os"
)

type User struct {
	ID       int
	Name     string
	Password string
}

type Users interface {
	Get(id int) (*User, error)
	Clean(id int) (*User, error)
}

type users struct{ db *sql.DB }

func New(db *sql.DB) Users { return &users{db} }

func (u *users) Get(id int) (*User, error) {
	if id == 0 {
		return nil, errors.New("no id")
	}
	var user User
	err := u.db.QueryRow("SELECT id, password FROM users").Scan(&user.ID, &user.Password)
	if err != nil {
		return &User{}, err
	}
	return &user, nil
}

func (u *users) Clean(id int) (*User, error) {
	user, err := u.Get(id)
	if err != nil {
		return nil, err
	}
	user.Password = ""
	return user, nil
}

func Respond(w http.ResponseWriter, code int, payload any) {
	data, err := json.Marshal(payload)
	if err != nil {
		return
	}
	w.WriteHeader(code)
	w.Write(data)
}

type reply struct {
	OK   bool
	Data any
}

func Success(w http.ResponseWriter, data any) { Respond(w, 200, reply{true, data}) }

func Log(data any) { json.NewEncoder(os.Stdout).Encode(data) }

type Service struct{ users Users }

// Find is a service for Users.
func (s *Service) Find(id int) (*User, error) { return s.users.Get(id) }

func (s *Service) Value(id int) (User, error) {
	user, err := s.Find(id)
	if err != nil {
		return User{}, err
	}
	return *user, nil
}

// Sometimes gives a new user, which has no password.
func (s *Service) Sometimes(id int) (*User, error) {
	if id < 0 {
		return &User{Name: "guest"}, nil
	}
	return s.Find(id)
}

func (s *Service) Name(id int) (string, error) {
	user, err := s.Find(id)
	if err != nil {
		return "", err
	}
	return user.Name, nil
}
`, `package p

import (
	"encoding/json"
	"net/http"

	"store"
)

func Bad(w http.ResponseWriter, users store.Users, s *store.Service) {
	user, err := users.Get(1)
	if err != nil {
		return
	}
	json.NewEncoder(w).Encode(user) // want "the reply contains the field Password"

	found, _ := s.Find(1)
	json.NewEncoder(w).Encode(map[string]any{"user": found}) // want "the reply contains the field Password"

	value, _ := s.Value(1)
	json.NewEncoder(w).Encode(value)  // want "the reply contains the field Password"
	json.NewEncoder(w).Encode(*found) // want "the reply contains the field Password"
}

func BadAddress(w http.ResponseWriter, s *store.Service) {
	value, _ := s.Value(1)
	json.NewEncoder(w).Encode(&value) // want "the reply contains the field Password"
}

func BadHelper(w http.ResponseWriter, s *store.Service) {
	user, _ := s.Find(1)
	store.Log(user.Name)
	store.Success(w, user)                               // want "the reply contains the field Password"
	store.Respond(w, 200, map[string]any{"user": *user}) // want "the reply contains the field Password"
}

func hide(user *store.User) { user.Password = "" }

func Good(w http.ResponseWriter, users store.Users, s *store.Service) {
	clean, _ := users.Clean(1)
	json.NewEncoder(w).Encode(clean)

	sometimes, _ := s.Sometimes(1)
	json.NewEncoder(w).Encode(sometimes)

	name, _ := s.Name(1)
	json.NewEncoder(w).Encode(name)
}

func GoodLog(s *store.Service) {
	user, _ := s.Find(1)
	store.Log(user)
}

func Empty(w http.ResponseWriter, s *store.Service) {
	user, err := s.Value(1)
	if err != nil {
		json.NewEncoder(w).Encode(user)
		return
	}
	if (store.User{}) == user {
		json.NewEncoder(w).Encode(user)
		return
	}
	if user.ID == 0 {
		json.NewEncoder(w).Encode(user)
	} else {
		json.NewEncoder(w).Encode(user) // want "the reply contains the field Password"
	}
}

func GoodHide(w http.ResponseWriter, s *store.Service) {
	user, _ := s.Find(1)
	hide(user)
	json.NewEncoder(w).Encode(user)
}

func GoodClear(w http.ResponseWriter, s *store.Service) {
	user, _ := s.Value(1)
	user.Password = ""
	json.NewEncoder(w).Encode(user)
}

func GoodPart(w http.ResponseWriter, s *store.Service) {
	user, _ := s.Find(1)
	json.NewEncoder(w).Encode(store.User{ID: user.ID, Name: user.Name})
}
`)
}
