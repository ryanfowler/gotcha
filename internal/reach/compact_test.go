package reach

import (
	"encoding/json"
	"reflect"
	"testing"
	"unsafe"
)

// TestCompact checks that a compact summary has the same content, and one text for each group of equal texts.
func TestCompact(t *testing.T) {
	data, err := json.Marshal(analyzeSummary(t, map[string]string{"p/p.go": `package p

import "net/http"

type Server struct{ n, on int; next *Server }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.add(1); if s.on == 1 { s.next.add(2) } }

func (s *Server) add(k int) { s.n += k }

func Start(s *Server) { http.Handle("/", s); go s.add(3) }
`}, "p"))
	if err != nil {
		t.Fatal(err)
	}
	s, want := new(Summary), new(Summary) // the cache also makes a new text for each name
	for _, to := range []*Summary{s, want} {
		if err := json.Unmarshal(data, to); err != nil {
			t.Fatal(err)
		}
	}
	s.Calls = append(make([]call, 0, len(s.Calls)+10), s.Calls...)
	s.Compact()
	if !reflect.DeepEqual(s, want) {
		t.Errorf("the content changed:\n%+v\nwant\n%+v", s, want)
	}
	if len(s.Calls) < 2 || cap(s.Calls) != len(s.Calls) {
		t.Errorf("%d calls with the capacity %d, want two or more without unused capacity", len(s.Calls), cap(s.Calls))
	}
	address := make(map[string]*byte)
	check := func(text string) {
		if known, ok := address[text]; ok && known != unsafe.StringData(text) {
			t.Errorf("%q is there two times", text)
		}
		address[text] = unsafe.StringData(text)
	}
	for _, c := range s.Calls {
		check(c.Caller)
		check(c.Callee)
	}
	for name, refs := range s.Refs {
		check(name)
		for _, ref := range refs {
			check(ref)
		}
	}
}
