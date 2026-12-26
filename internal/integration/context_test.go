package integration

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
)

// TestEndedContextOfModule tests calls of functions in other packages of the module. Their code
// shows if they need the context.
func TestEndedContextOfModule(t *testing.T) {
	clitest.Module(t, map[string]string{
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

// DB has an implementation that other packages do not see.
type DB interface {
	Update(ctx context.Context, name string) error
	Insert(ctx context.Context, name string) error
}

type database struct {
	db    *sql.DB
	items map[string]int
}

func New(db *sql.DB) DB { return &database{db, map[string]int{}} }

type key struct{}

func (d *database) Update(ctx context.Context, name string) error {
	if n, ok := ctx.Value(key{}).(int); ok {
		d.items[name] = n
	}
	return nil
}

func (d *database) Insert(ctx context.Context, name string) error {
	_, err := d.db.ExecContext(ctx, "INSERT", name)
	return err
}

// Cache has only an implementation for tests in this package.
type Cache interface {
	Put(ctx context.Context, name string) error
}

type NoopCache struct{}

func (NoopCache) Put(ctx context.Context, name string) error { return nil }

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

func badDB(ctx context.Context, db store.DB) error {
	<-ctx.Done()
	return db.Insert(ctx, "a")
}

func goodCache(ctx context.Context, c store.Cache) error {
	<-ctx.Done()
	return c.Put(ctx, "a")
}

func goodDB(ctx context.Context, db store.DB) error {
	<-ctx.Done()
	return db.Update(ctx, "a")
}

// ownDB has the methods of an interface of a different package.
type ownDB store.DB

type localDB struct{}

func (localDB) Update(ctx context.Context, name string) error { return nil }
func (localDB) Insert(ctx context.Context, name string) error { return nil }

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

// deleter has no known implementation. Its name is no evidence that it needs the context.
type deleter interface {
	Delete(ctx context.Context, name string) error
}

// schemas has no known implementation.
type schemas interface {
	Schemas(ctx context.Context) error
}

func goodUnknown(ctx context.Context, s schemas) error {
	<-ctx.Done()
	return s.Schemas(ctx)
}

func goodUnknownDelete(ctx context.Context, s deleter) error {
	<-ctx.Done()
	return s.Delete(ctx, "a")
}
`,
	})
	checkSymbols(t, "ended-context", "bad", "badDB", "badInterface")
}
