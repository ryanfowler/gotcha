package main

import "testing"

// TestEndedContextOfModule tests calls of functions in other packages of the module. Their code
// shows if they need the context.
func TestEndedContextOfModule(t *testing.T) {
	module(t, map[string]string{
		"store/store.go": `package store

import (
	"context"
	"database/sql"
)

type Store struct {
	db    *sql.DB
	items map[string]int
}

// Set keeps the item in memory.
func (s *Store) Set(ctx context.Context, name string) error {
	s.items[name] = 1
	return nil
}

func (s *Store) Save(ctx context.Context, name string) error { return s.insert(ctx, name) }

func (s *Store) insert(ctx context.Context, name string) error {
	_, err := s.db.ExecContext(ctx, "INSERT", name)
	return err
}
`,
		"app.go": `package app

import (
	"context"

	"example.com/demo/store"
)

func bad(ctx context.Context, s *store.Store) error {
	<-ctx.Done()
	return s.Save(ctx, "a")
}

func good(ctx context.Context, s *store.Store) error {
	<-ctx.Done()
	return s.Set(ctx, "a")
}

type saver interface {
	Save(ctx context.Context, name string) error
}

func badInterface(ctx context.Context, s saver) error {
	<-ctx.Done()
	return s.Save(ctx, "a")
}

// setter has an implementation in the package store, which does not need the context.
type setter interface {
	Set(ctx context.Context, name string) error
}

func goodInterface(ctx context.Context, s setter) error {
	<-ctx.Done()
	return s.Set(ctx, "a")
}

// deleter has no known implementation, so its name tells that it needs the context.
type deleter interface {
	Delete(ctx context.Context, name string) error
}

func badUnknown(ctx context.Context, s deleter) error {
	<-ctx.Done()
	return s.Delete(ctx, "a")
}
`,
	})
	checkSymbols(t, "ended-context", "bad", "badInterface", "badUnknown")
}
