package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestRequestUse(t *testing.T) {
	runRule(t, report.RuleRequestUse, `package p

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"
)

type server struct {
	mu sync.Mutex
	db *sql.DB
}

func (s *server) BadContext(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	go func() {
		s.db.ExecContext(ctx, "insert") // want "uses the context of the request, but the handler can return first"
	}()
	w.WriteHeader(http.StatusCreated)
}

func (s *server) BadChild(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	go func() {
		defer cancel()
		s.save(ctx)
	}()
}

func (s *server) save(ctx context.Context) {
	s.db.ExecContext(ctx, "insert") // want "the context of the request"
}

func (s *server) BadBody(w http.ResponseWriter, r *http.Request) {
	go func() {
		io.ReadAll(r.Body) // want "uses the body of the request"
	}()
}

func (s *server) BadResponse(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	go fmt.Println("start")
	go func() {
		time.Sleep(time.Second)
		fmt.Fprintln(w, "done") // want "uses the response"
	}()
}

func (s *server) BadDirect(w http.ResponseWriter, r *http.Request) {
	go s.db.PingContext(r.Context()) // want "the context of the request"
}

func (s *server) GoodDetached(w http.ResponseWriter, r *http.Request) {
	ctx := context.WithoutCancel(r.Context())
	go s.save2(ctx)
}

func (s *server) save2(ctx context.Context) { s.db.ExecContext(ctx, "insert") }

func (s *server) GoodWait(w http.ResponseWriter, r *http.Request) {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.db.ExecContext(r.Context(), "insert")
	}()
	wg.Wait()
}

func (s *server) GoodResults(w http.ResponseWriter, r *http.Request) {
	names := r.URL.Query()["name"]
	results := make(chan error, len(names))
	for range names {
		go func() {
			_, err := s.db.ExecContext(r.Context(), "insert")
			results <- err
		}()
	}
	for range names {
		fmt.Fprintln(w, <-results)
	}
}

func (s *server) GoodStream(w http.ResponseWriter, r *http.Request) {
	go s.save2(r.Context())
	io.Copy(w, r.Body)
}

func (s *server) GoodWatch(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
				s.db.PingContext(ctx)
			}
		}
	}()
}

func (s *server) GoodLog(w http.ResponseWriter, r *http.Request) {
	go func() { slog.InfoContext(r.Context(), "created", "path", r.URL.Path) }()
}

// GoodClient is not a handler.
func (s *server) GoodClient(r *http.Request) {
	go s.save2(r.Context())
}

type message struct{}

func (*message) ProtoMessage() {}

func (s *server) BadRPC(ctx context.Context, in *message) (*message, error) {
	go s.save3(ctx)
	return &message{}, nil
}

func (s *server) save3(ctx context.Context) {
	s.db.ExecContext(ctx, "insert") // want "the context of the request"
}

// GoodCall is not known to end a request.
func (s *server) GoodCall(ctx context.Context, name string) (*message, error) {
	go s.save2(ctx)
	return &message{}, nil
}
`)
}
