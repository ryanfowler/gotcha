package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// objectInCall returns a case in which end tests a box, and then gives a box to open. open forgets its file if the condition leaks is true.
func objectInCall(name, shows, leaks, end string) pathCase {
	return pathCase{name: name, rule: report.RuleResourceLeak, shows: shows, code: `
type box struct {
	On    bool
	name  string
	items []int
	next  *box
	flag  *bool
}

type server struct{ b *box }

func demo() {
	b := &box{On: len(os.Args) > 0, name: os.Args[0], items: []int{len(os.Args)}, next: &box{}}
	b.flag = &b.On
	end(&server{b}, b, &box{})
}

func (b *box) isOn() bool { return b.On }
func (b *box) off()       { b.On = false }
func (b *box) clear()     { *b = box{} }
func (s *server) reset()  { s.b = &box{} }
func unset(flag *bool)    { *flag = false }

func open(b *box) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if ` + leaks + ` {
		return nil
	}
	return f.Close()
}

` + end + `
`}
}

// objectInCallCases have a condition about a field in a function, and one about the same field in a function that it calls.
var objectInCallCases = []pathCase{
	objectInCall("incallfield", "file", "b.On", `func end(s *server, b, other *box) { if b.On { open(b) } }`),
	objectInCall("incallmethod", "file", "b.On", `func end(s *server, b, other *box) { b.end() }
func (b *box) end() { if b.On { open(b) } }`),
	objectInCall("incallinner", "file", "b.On", `func end(s *server, b, other *box) { s.end() }
func (s *server) end() { if s.b.On { open(s.b) } }`),
	objectInCall("incalltext", "file", `b.name != ""`, `func end(s *server, b, other *box) { if b.name != "" { open(b) } }`),
	objectInCall("incalllength", "file", "len(b.items) > 0", `func end(s *server, b, other *box) { if len(b.items) > 0 { open(b) } }`),
	objectInCall("incallresult", "file", "b.isOn()", `func end(s *server, b, other *box) { if b.isOn() { open(b) } }`),
	objectInCall("incallthree", "file", "b.On", `func end(s *server, b, other *box) { if b.On { middle(other, b) } }
func middle(other, b *box) { last(b) }
func last(b *box) { if b.On { open(b) } }`),
	objectInCall("incallstored", "file", "b.On", `func end(s *server, b, other *box) { b.On = true; open(b) }`),
	objectInCall("incallunrelated", "file", "b.On", `func end(s *server, b, other *box) { if b.On { b.name = "y"; c := *b; fmt.Sprint(b, c); open(b) } }`),

	// The two conditions are about different objects.
	objectInCall("incallother", "", "b.On", `func end(s *server, b, other *box) { if b.On { open(other) } }`),
	objectInCall("incallnext", "", "b.On", `func end(s *server, b, other *box) { if b.On { open(b.next) } }`),
	objectInCall("incallswapped", "", "b.On", `func end(s *server, b, other *box) { if b.On { middle(other, b) } }
func middle(b, other *box) { open(b) }`),
	unproven(objectInCall("incallotheroff", "file", "!b.On", `func end(s *server, b, other *box) { if b.On { open(other) } }`)),
	objectInCall("incallotherstored", "", "b.On", `func end(s *server, b, other *box) { b.On = true; middle(b, other) }
func middle(b, other *box) { open(other) }`),

	// Two equal calls make two objects.
	objectInCall("incallmade", "", "b.On", `func newBox() *box { return &box{} }
func end(s *server, b, other *box) { two(newBox(), newBox()) }
func two(b, other *box) { b.On = true; middle(b, other) }
func middle(b, other *box) { open(other) }`),

	// The field, or the object, changes between the condition and the call.
	objectInCall("incallchanged", "", "b.On", `func end(s *server, b, other *box) { if b.On { b.On = false; open(b) } }`),
	objectInCall("incallchangedcall", "", "b.On", `func end(s *server, b, other *box) { if b.On { b.off(); open(b) } }`),
	objectInCall("incallchangedlater", "", "b.On", `func end(s *server, b, other *box) { if b.On { middle(b) } }
func middle(b *box) { b.On = false; open(b) }`),
	objectInCall("incallchangedliteral", "", "b.On", `func end(s *server, b, other *box) { if b.On { func() { b.On = false }(); open(b) } }`),
	objectInCall("incallcleared", "", "b.On", `func end(s *server, b, other *box) { if b.On { *b = box{}; open(b) } }`),
	objectInCall("incallclearedcall", "", "b.On", `func end(s *server, b, other *box) { if b.On { b.clear(); open(b) } }`),
	objectInCall("incallpointer", "", "b.On", `func end(s *server, b, other *box) { if b.On { unset(&b.On); open(b) } }`),
	objectInCall("incallkeptpointer", "", "b.On", `func end(s *server, b, other *box) { if b.On { *b.flag = false; open(b) } }`),
	objectInCall("incalldecoded", "", "b.On", `func end(s *server, b, other *box) { if b.On { json.Unmarshal([]byte("{\"On\": false}"), b); open(b) } }`),
	objectInCall("incallscanned", "", "b.On", `func end(s *server, b, other *box) { if b.On { fmt.Sscan("false", &b.On); open(b) } }`),
	objectInCall("incallreplaced", "", "b.On", `func end(s *server, b, other *box) { if s.b.On { s.b = &box{}; open(s.b) } }`),
	objectInCall("incallreplacedcall", "", "b.On", `func end(s *server, b, other *box) { if s.b.On { s.reset(); open(s.b) } }`),
	objectInCall("incallstoredchanged", "", "b.On", `func end(s *server, b, other *box) { b.On = true; b.off(); open(b) }`),

	// The same change in one function.
	objectInCall("incallonecleared", "", "b.changes()", `func (b *box) changes() bool { return false }
func end(s *server, b, other *box) { one(b) }
func one(b *box) {
	if !b.On {
		return
	}
	b.clear()
	f, err := os.Open(".")
	if err != nil {
		return
	}
	if b.On {
		return
	}
	f.Close()
}`),
}

// TestObjectInCall is TestPathsOccur for objectInCallCases.
func TestObjectInCall(t *testing.T) {
	t.Parallel()
	checkPaths(t, objectInCallCases)
}
