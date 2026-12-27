package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// growsCases have a defect that needs a large number, which the program gets only if it repeats a small step. For each form there is a case in
// which the number does not grow.
var growsCases = []pathCase{
	{name: "growcounter", rule: report.RuleMissingUnlock, shows: "deadlock", code: `
type Store struct {
	mu    sync.Mutex
	n     int
	open  bool
	list  []int
	names map[string]int
	part  part
}

type part struct{ n int }

func New() *Store { return &Store{names: map[string]int{}} }

func demo() {
	s := New()
	for i := range 20 {
		s.Add(strconv.Itoa(i))
	}
}

func (s *Store) Add(name string) bool {
	s.mu.Lock()
	if s.n >= 10 {
		return false
	}
	s.n++
	s.mu.Unlock()
	return true
}
`},
	{name: "growcounterafter", rule: report.RuleMissingUnlock, shows: "deadlock", code: `
type Store struct {
	mu    sync.Mutex
	n     int
	open  bool
	list  []int
	names map[string]int
	part  part
}

type part struct{ n int }

func New() *Store { return &Store{names: map[string]int{}} }

func demo() {
	s := New()
	for i := range 20 {
		s.Add(strconv.Itoa(i))
	}
}

func (s *Store) Add(name string) bool {
	s.mu.Lock()
	s.n++
	if s.n > 10 {
		return false
	}
	s.mu.Unlock()
	return true
}
`},
	// The last step comes too early.
	{name: "growlimitnone", rule: report.RuleMissingUnlock, code: `
type Store struct {
	mu    sync.Mutex
	n     int
	open  bool
	list  []int
	names map[string]int
	part  part
}

type part struct{ n int }

func New() *Store { return &Store{names: map[string]int{}} }

func demo() {
	s := New()
	for i := range 20 {
		s.Add(strconv.Itoa(i))
	}
}

func (s *Store) Add(name string) bool {
	s.mu.Lock()
	if s.n < 3 {
		s.n++
	}
	if s.n > 5 {
		return false
	}
	s.mu.Unlock()
	return true
}
`},
	// Each call takes the step back.
	{name: "growbacknone", rule: report.RuleMissingUnlock, code: `
type Store struct {
	mu    sync.Mutex
	n     int
	open  bool
	list  []int
	names map[string]int
	part  part
}

type part struct{ n int }

func New() *Store { return &Store{names: map[string]int{}} }

func demo() {
	s := New()
	for i := range 20 {
		s.Add(strconv.Itoa(i))
	}
}

func (s *Store) Add(name string) bool {
	s.mu.Lock()
	s.n++
	if s.n > 5 {
		return false
	}
	s.n--
	s.mu.Unlock()
	return true
}
`},
	{name: "growdefernone", rule: report.RuleMissingUnlock, code: `
type Store struct {
	mu    sync.Mutex
	n     int
	open  bool
	list  []int
	names map[string]int
	part  part
}

type part struct{ n int }

func New() *Store { return &Store{names: map[string]int{}} }

func demo() {
	s := New()
	for i := range 20 {
		s.Add(strconv.Itoa(i))
	}
}

func (s *Store) Add(name string) bool {
	s.mu.Lock()
	s.n++
	defer func() { s.n-- }()
	if s.n > 5 {
		return false
	}
	s.mu.Unlock()
	return true
}
`},
	{name: "growresetnone", rule: report.RuleMissingUnlock, code: `
type Store struct {
	mu    sync.Mutex
	n     int
	open  bool
	list  []int
	names map[string]int
	part  part
}

type part struct{ n int }

func New() *Store { return &Store{names: map[string]int{}} }

func demo() {
	s := New()
	for i := range 20 {
		s.Add(strconv.Itoa(i))
	}
}

func (s *Store) Add(name string) bool {
	s.mu.Lock()
	s.reset()
	s.n++
	if s.n > 5 {
		return false
	}
	s.mu.Unlock()
	return true
}

func (s *Store) reset() { s.n = 0 }
`},
	// Only the first call makes the step.
	{name: "growoncenone", rule: report.RuleMissingUnlock, code: `
type Store struct {
	mu    sync.Mutex
	n     int
	open  bool
	list  []int
	names map[string]int
	part  part
}

type part struct{ n int }

func New() *Store { return &Store{names: map[string]int{}} }

func demo() {
	s := New()
	for i := range 20 {
		s.Add(strconv.Itoa(i))
	}
}

func (s *Store) Add(name string) bool {
	s.mu.Lock()
	if !s.open {
		s.open = true
		s.n++
	}
	if s.n > 5 {
		return false
	}
	s.mu.Unlock()
	return true
}
`},
	{name: "growlist", rule: report.RuleMissingUnlock, shows: "deadlock", code: `
type Store struct {
	mu    sync.Mutex
	n     int
	open  bool
	list  []int
	names map[string]int
	part  part
}

type part struct{ n int }

func New() *Store { return &Store{names: map[string]int{}} }

func demo() {
	s := New()
	for i := range 20 {
		s.Add(strconv.Itoa(i))
	}
}

func (s *Store) Add(name string) bool {
	s.mu.Lock()
	if len(s.list) >= 10 {
		return false
	}
	s.list = append(s.list, len(name))
	s.mu.Unlock()
	return true
}
`},
	{name: "growlistcutnone", rule: report.RuleMissingUnlock, code: `
type Store struct {
	mu    sync.Mutex
	n     int
	open  bool
	list  []int
	names map[string]int
	part  part
}

type part struct{ n int }

func New() *Store { return &Store{names: map[string]int{}} }

func demo() {
	s := New()
	for i := range 20 {
		s.Add(strconv.Itoa(i))
	}
}

func (s *Store) Add(name string) bool {
	s.mu.Lock()
	s.list = append(s.list, len(name))
	if len(s.list) > 5 {
		return false
	}
	s.list = s.list[1:]
	s.mu.Unlock()
	return true
}
`},
	{name: "growmap", rule: report.RuleMissingUnlock, shows: "deadlock", code: `
type Store struct {
	mu    sync.Mutex
	n     int
	open  bool
	list  []int
	names map[string]int
	part  part
}

type part struct{ n int }

func New() *Store { return &Store{names: map[string]int{}} }

func demo() {
	s := New()
	for i := range 20 {
		s.Add(strconv.Itoa(i))
	}
}

func (s *Store) Add(name string) bool {
	s.mu.Lock()
	if _, ok := s.names[name]; !ok {
		if len(s.names) >= 10 {
			return false
		}
		s.names[name] = 1
	}
	s.mu.Unlock()
	return true
}
`},
	// Each call sets the same entry.
	{name: "growmapkeynone", rule: report.RuleMissingUnlock, code: `
type Store struct {
	mu    sync.Mutex
	n     int
	open  bool
	list  []int
	names map[string]int
	part  part
}

type part struct{ n int }

func New() *Store { return &Store{names: map[string]int{}} }

func demo() {
	s := New()
	for i := range 20 {
		s.Add(strconv.Itoa(i))
	}
}

func (s *Store) Add(name string) bool {
	s.mu.Lock()
	if len(s.names) >= 10 {
		return false
	}
	s.names["name"] = 1
	s.mu.Unlock()
	return true
}
`},
	{name: "growmapremovenone", rule: report.RuleMissingUnlock, code: `
type Store struct {
	mu    sync.Mutex
	n     int
	open  bool
	list  []int
	names map[string]int
	part  part
}

type part struct{ n int }

func New() *Store { return &Store{names: map[string]int{}} }

func demo() {
	s := New()
	for i := range 20 {
		s.Add(strconv.Itoa(i))
	}
}

func (s *Store) Add(name string) bool {
	s.mu.Lock()
	if len(s.names) >= 10 {
		return false
	}
	s.names[name] = 1
	s.remove(name)
	s.mu.Unlock()
	return true
}

func (s *Store) remove(name string) { delete(s.names, name) }
`},
	// The step has a condition with more than one part.
	{name: "growcasenone", rule: report.RuleMissingUnlock, code: `
type Store struct {
	mu    sync.Mutex
	n     int
	open  bool
	list  []int
	names map[string]int
	part  part
}

type part struct{ n int }

func New() *Store { return &Store{names: map[string]int{}} }

func demo() {
	s := New()
	for i := range 20 {
		s.Add(strconv.Itoa(i))
	}
}

func (s *Store) Add(name string) bool {
	s.mu.Lock()
	switch s.n {
	case 0, 1, 2:
		s.n++
	}
	if s.n > 5 {
		return false
	}
	s.mu.Unlock()
	return true
}
`},
	// The code replaces the complete struct.
	{name: "growreplacenone", rule: report.RuleMissingUnlock, code: `
type Store struct {
	mu    sync.Mutex
	n     int
	open  bool
	list  []int
	names map[string]int
	part  part
}

type part struct{ n int }

func New() *Store { return &Store{names: map[string]int{}} }

func demo() {
	s := New()
	for i := range 20 {
		s.Add(strconv.Itoa(i))
	}
}

func (s *Store) Add(name string) bool {
	s.mu.Lock()
	s.part.n++
	if s.part.n > 5 {
		return false
	}
	s.part = part{}
	s.mu.Unlock()
	return true
}
`},
	// Other code gets the map.
	{name: "growmapgivennone", rule: report.RuleMissingUnlock, code: `
type Store struct {
	mu    sync.Mutex
	n     int
	open  bool
	list  []int
	names map[string]int
	part  part
}

type part struct{ n int }

func New() *Store { return &Store{names: map[string]int{}} }

func demo() {
	s := New()
	for i := range 20 {
		s.Add(strconv.Itoa(i))
	}
}

func (s *Store) Add(name string) bool {
	s.mu.Lock()
	if len(s.names) >= 10 {
		return false
	}
	s.names[name] = 1
	drop(s.names, name)
	s.mu.Unlock()
	return true
}

func drop(names map[string]int, name string) { delete(names, name) }
`},
	// The code sets the number to zero before it is too large.
	{name: "growzeronone", rule: report.RuleMissingUnlock, code: `
type Store struct {
	mu    sync.Mutex
	n     int
	open  bool
	list  []int
	names map[string]int
	part  part
}

type part struct{ n int }

func New() *Store { return &Store{names: map[string]int{}} }

func demo() {
	s := New()
	for i := range 20 {
		s.Add(strconv.Itoa(i))
	}
}

func (s *Store) Add(name string) bool {
	s.mu.Lock()
	if s.n > 5 {
		return false
	}
	if s.n++; s.n > 2 {
		s.n = 0
	}
	s.mu.Unlock()
	return true
}
`},
	// Each call makes its own object.
	{name: "growfreshnone", rule: report.RuleSelfDeadlock, code: `
type Store struct {
	mu    sync.Mutex
	n     int
	open  bool
	list  []int
	names map[string]int
	part  part
}

type part struct{ n int }

func New() *Store { return &Store{names: map[string]int{}} }

func demo() {
	for range 20 {
		Add()
	}
}

func Add() { New().add() }

func (s *Store) add() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.n > 5 {
		s.clear()
	}
	s.n++
}

func (s *Store) clear() { s.mu.Lock(); s.list = nil; s.mu.Unlock() }
`},
	// The method changes only its copy.
	{name: "growcopynone", rule: report.RuleSelfDeadlock, code: `
type Store struct {
	mu   sync.Mutex
	full bool
	n    int
}

func demo() {
	s := &Store{}
	s.Add()
	s.Show()
}

func (s Store) Add() { s.full = true }

func (s *Store) Show() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.full {
		s.clear()
	}
}

func (s *Store) clear() { s.mu.Lock(); s.n = 0; s.mu.Unlock() }
`},
	{name: "growvariable", rule: report.RuleSelfDeadlock, shows: "deadlock", code: `
type box struct {
	mu sync.Mutex
	n  int
}

var (
	used   = &box{}
	second = &box{}
)

func demo() {
	for range 20 {
		Add()
		Show()
	}
}

func Add() { used.add() }

func (b *box) add() { b.n++ }

func Show() { used.show() }

func (b *box) show() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.n > 5 {
		println(b.text())
	}
}

func (b *box) text() string { b.mu.Lock(); defer b.mu.Unlock(); return "full" }
`},
	// The code tests a different object.
	{name: "growothernone", rule: report.RuleSelfDeadlock, code: `
type box struct {
	mu sync.Mutex
	n  int
}

var (
	used   = &box{}
	second = &box{}
)

func demo() {
	for range 20 {
		Add()
		Show()
	}
}

func Add() { used.add() }

func (b *box) add() { b.n++ }

func Show() { second.show() }

func (b *box) show() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.n > 5 {
		println(b.text())
	}
}

func (b *box) text() string { b.mu.Lock(); defer b.mu.Unlock(); return "full" }
`},
}

// TestNumbersGrow is TestPathsOccur for growsCases.
func TestNumbersGrow(t *testing.T) {
	t.Parallel()
	checkPaths(t, growsCases)
}
