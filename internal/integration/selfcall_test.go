package integration

import "testing"

// selfCalls has functions that call themselves again. The comment tells the confidence of the finding.
const selfCalls = `package demo

import "fmt"

type Store struct {
	names  map[string]string
	closed bool
}

func Update(s *Store, name string) error { // proven
	return Update(s, name+"x")
}

func Name(s *Store, id string) string { // proven
	if s.closed {
		return ""
	}
	return Name(s, id)
}

func lookup(s *Store, id string) string { // proven
	if s.closed {
		return s.names[id]
	}
	return lookup(s, id)
}

func Printf(format string, v ...any) { // likely
	Printf(fmt.Sprintf(format, v...))
}

func Find(s *Store, id string) string { return lookup(s, id) }

// No other code calls this function, so a usual run does not show the finding.
func unused(s *Store, id string) string {
	return unused(s, id)
}
`

func TestSelfCalls(t *testing.T) {
	t.Parallel()
	compareConfidence(t, "demo.go", selfCalls, "endless-marshal,weak-path-check") // a security rule needs the callers of each function
}
