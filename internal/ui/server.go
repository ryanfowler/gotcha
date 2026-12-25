// Package ui serves the results of a gotcha run to a browser on the
// local machine: the lock-access matrix of each struct and the evidence
// chains of the unsafe findings.
package ui

import (
	"bufio"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ryanfowler/gotcha/internal/report"
)

//go:embed static/*
var static embed.FS

// DefaultPort is the port of the server if the caller has no
// preference.
const DefaultPort = 8080

// Server serves one report. The report is fixed when the server is
// made: the server reads no state after that except the source files.
type Server struct {
	payload []byte   // the report as JSON
	source  *os.Root // the module root; nil if the report has none
	root    string
}

// NewServer returns a server for a report. The source endpoint gives
// access to the Go files below the root directory of the report, and
// to nothing else.
func NewServer(rep *report.Report) (*Server, error) {
	payload, err := json.Marshal(rep)
	if err != nil {
		return nil, err
	}
	s := &Server{payload: payload, root: rep.Root}
	if rep.Root != "" {
		// os.Root refuses every path that leaves the directory, also
		// through a symbolic link.
		if s.source, err = os.OpenRoot(rep.Root); err != nil {
			return nil, fmt.Errorf("module root: %w", err)
		}
	}
	return s, nil
}

// LoadReport reads a report from a file that "gotcha -export-ui-data"
// wrote. The server shows the Go files below the root directory that
// the file names, so the file must come from a source that the user
// trusts.
func LoadReport(path string) (*report.Report, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	// Every report has a list of findings. A file without one is
	// another kind of JSON, and would show as a clean result.
	var probe struct {
		Findings *json.RawMessage `json:"findings"`
	}
	rep := new(report.Report)
	if err := errors.Join(json.Unmarshal(data, &probe), json.Unmarshal(data, rep)); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if probe.Findings == nil {
		return nil, fmt.Errorf("%s is not a gotcha report: it has no findings list", path)
	}
	// The root of the report decides which files the server gives to
	// the browser. A directory tree is the most that a report can ask
	// for; the root of the file system is not.
	if rep.Root != "" {
		root := filepath.Clean(rep.Root)
		if !filepath.IsAbs(root) || filepath.Dir(root) == root {
			return nil, fmt.Errorf("%s: the source root %q is not a project directory", path, rep.Root)
		}
		rep.Root = root
	}
	return rep, nil
}

// Listen opens the listener of the server on the loopback interface.
// If another program uses the port, it takes a free port. The address
// of the listener tells which one. Port 0 asks for a free port.
func Listen(port int) (net.Listener, error) {
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil && port != 0 && addressInUse(err) {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	return ln, err
}

// addressInUse reports whether a listen error says that the port is
// taken.
func addressInUse(err error) bool {
	const wsaeaddrinuse = syscall.Errno(10048) // the Windows code
	var errno syscall.Errno
	return errors.As(err, &errno) && (errno == syscall.EADDRINUSE || errno == wsaeaddrinuse)
}

// Handler returns the HTTP handler of the server:
//
//	GET /             the application
//	GET /api/report   the report as JSON
//	GET /api/rules    the identifiers of the rules, by module
//	GET /api/source   lines of a source file; see handleSource
func (s *Server) Handler() http.Handler {
	assets, err := fs.Sub(static, "static")
	if err != nil {
		panic(err) // the directory is embedded
	}
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServerFS(assets))
	mux.HandleFunc("GET /api/report", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Write(s.payload)
	})
	mux.HandleFunc("GET /api/rules", handleRules)
	mux.HandleFunc("GET /api/source", s.handleSource)
	return guard(mux)
}

// handleRules serves GET /api/rules. The page groups the findings by module, and a
// finding has only the identifier of its rule.
func handleRules(w http.ResponseWriter, r *http.Request) {
	rules := make(map[string][]string)
	for _, rule := range report.Rules {
		rules[rule.Module] = append(rules[rule.Module], rule.ID)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(rules)
}

// guard protects the server from other web sites. A page of another
// site can make the browser send requests to a local port. The check of
// the Host header stops a page that reaches the server through a DNS
// name that it controls. The response headers stop the browser from
// giving the content to another origin, or from running anything that
// the server did not send.
func guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.TrimSuffix(strings.Trim(host, "[]"), ".")
		if ip := net.ParseIP(host); !strings.EqualFold(host, "localhost") && (ip == nil || !ip.IsLoopback()) {
			http.Error(w, "gotcha serves the local machine only", http.StatusForbidden)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// Snippet is the response of the source endpoint.
type Snippet struct {
	File  string   `json:"file"`  // relative to the module root
	Line  int      `json:"line"`  // the line that was asked for
	Start int      `json:"start"` // the number of the first line
	Lines []string `json:"lines"`
}

const (
	defaultContext = 15
	maxContext     = 200
	// maxLineBytes bounds one line of a response. Source lines are
	// shorter; generated or minified text is cut.
	maxLineBytes = 4 << 10
)

// handleSource serves GET /api/source?file=<path>&line=<n>&context=<n>.
// It returns the line and context lines before and after it.
//
// The file must be a Go file inside the module root. The path can be
// absolute, as in the report, or relative to the root.
func (s *Server) handleSource(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	line, err := strconv.Atoi(q.Get("line"))
	if err != nil || line < 1 {
		http.Error(w, "line must be a positive number", http.StatusBadRequest)
		return
	}
	context := defaultContext
	if v := q.Get("context"); v != "" {
		if context, err = strconv.Atoi(v); err != nil || context < 0 {
			http.Error(w, "context must be a number that is not negative", http.StatusBadRequest)
			return
		}
		context = min(context, maxContext)
	}
	snippet, err := s.snippet(q.Get("file"), line, context)
	switch {
	case errors.Is(err, errForbidden):
		http.Error(w, "the file is not a Go file inside the analyzed module", http.StatusForbidden)
	case err != nil:
		// The reason can hold a path of the machine: do not send it.
		http.Error(w, "the file is not available", http.StatusNotFound)
	default:
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		json.NewEncoder(w).Encode(snippet)
	}
}

var errForbidden = errors.New("file outside the module root")

// snippet reads the lines line-context to line+context of a file.
func (s *Server) snippet(file string, line, context int) (*Snippet, error) {
	if s.source == nil || file == "" || strings.ContainsRune(file, 0) {
		return nil, errForbidden
	}
	rel := filepath.FromSlash(file)
	if filepath.IsAbs(rel) {
		var err error
		if rel, err = filepath.Rel(s.root, rel); err != nil {
			return nil, errForbidden
		}
	}
	// IsLocal rejects "..", absolute paths, and reserved names. os.Root
	// then rejects a symbolic link that leaves the root.
	if rel = filepath.Clean(rel); !filepath.IsLocal(rel) || filepath.Ext(rel) != ".go" {
		return nil, errForbidden
	}
	// Only a regular file: a symbolic link can have a Go name and
	// point to another kind of file, and a named pipe never ends.
	info, err := s.source.Lstat(rel)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, err
	case err != nil || !info.Mode().IsRegular():
		return nil, errForbidden
	}
	f, err := s.source.Open(rel)
	if err != nil {
		return nil, errForbidden
	}
	defer f.Close()

	out := &Snippet{File: filepath.ToSlash(rel), Line: line, Start: max(line-context, 1), Lines: []string{}}
	reader := bufio.NewReaderSize(f, maxLineBytes)
	for n := 1; n <= line+context; n++ {
		text, err := readLine(reader)
		if err != nil {
			break // the end of the file
		}
		if n >= out.Start {
			out.Lines = append(out.Lines, text)
		}
	}
	if len(out.Lines) == 0 {
		return nil, fs.ErrNotExist // the file has fewer lines
	}
	return out, nil
}

// readLine reads one line without its line end. It keeps the first
// maxLineBytes bytes of a longer line and marks the cut.
func readLine(r *bufio.Reader) (string, error) {
	chunk, more, err := r.ReadLine()
	if err != nil {
		return "", err
	}
	text := string(chunk)
	for more && err == nil {
		_, more, err = r.ReadLine() // drop the rest of the line
	}
	if len(chunk) == maxLineBytes {
		text += " …"
	}
	return text, nil
}

// Serve answers requests on the listener until ctx is done. It then
// closes the listener and the server.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second}
	// done ends the goroutine also if the server stops by itself.
	done, finish := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-done.Done()
		// The pages of the UI have no long requests: a short wait is
		// enough for them to end. Then close what is left.
		wait, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if srv.Shutdown(wait) != nil {
			srv.Close()
		}
	}()
	err := srv.Serve(ln)
	finish()
	<-stopped
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return errors.Join(err, s.Close())
}

// Close releases the module root. Serve calls it.
func (s *Server) Close() error {
	if s.source == nil {
		return nil
	}
	return s.source.Close()
}
