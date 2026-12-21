// Package outer has data that a second lock orders. The functions that use the
// data cannot name that lock: their callers hold it.
package outer

import "sync"

type item struct{ on bool }

type table struct {
	mu    sync.Mutex
	items map[string]*item
}

// All the callers hold the lock of the client that contains the table.
type client struct {
	mu sync.Mutex
	t  callerTable
}

type callerTable table

func (t *callerTable) on(id string) bool {
	t.mu.Lock()
	it := t.items[id]
	t.mu.Unlock()
	return it.on
}

func (t *callerTable) set(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.items[id].on = true
}

func (c *client) On(id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t.on(id)
}

func (c *client) Set(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setVia(id)
}

// setVia passes the lock of its caller on.
func (c *client) setVia(id string) { c.t.set(id) }

// One caller does not hold the lock.
type missing struct {
	mu sync.Mutex
	t  missingTable
}

type missingTable struct {
	mu    sync.Mutex
	items map[string]*item2
}

type item2 struct{ on bool }

func (t *missingTable) on(id string) bool {
	t.mu.Lock()
	it := t.items[id]
	t.mu.Unlock()
	return it.on // want `outer.item2.on is read after the release of outer.missingTable.mu`
}

func (t *missingTable) set(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.items[id].on = true
}

func (m *missing) On(id string) bool { return m.t.on(id) }

func (m *missing) Set(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.t.set(id)
}

// Two containers can have the same table, so there are two locks.
type shared struct {
	mu sync.Mutex
	t  *sharedTable
}

type sharedTable struct {
	mu    sync.Mutex
	items map[string]*item3
}

type item3 struct{ on bool }

func newShared(t *sharedTable) *shared { return &shared{t: t} }

func Pair() (*shared, *shared) {
	t := &sharedTable{items: map[string]*item3{"a": {}}}
	return newShared(t), newShared(t)
}

func (t *sharedTable) on(id string) bool {
	t.mu.Lock()
	it := t.items[id]
	t.mu.Unlock()
	return it.on // want `outer.item3.on is read after the release of outer.sharedTable.mu`
}

func (t *sharedTable) set(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.items[id].on = true
}

func (s *shared) On(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.t.on(id)
}

func (s *shared) Set(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.t.set(id)
}

// Each owner makes its own table.
type owner struct {
	mu sync.Mutex
	t  *ownedTable
}

type ownedTable struct {
	mu    sync.Mutex
	items map[string]*item4
}

type item4 struct{ on bool }

func NewOwner() *owner { return &owner{t: &ownedTable{items: map[string]*item4{"a": {}}}} }

func (t *ownedTable) on(id string) bool {
	t.mu.Lock()
	it := t.items[id]
	t.mu.Unlock()
	return it.on
}

func (t *ownedTable) set(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.items[id].on = true
}

func (o *owner) On(id string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.t.on(id)
}

func (o *owner) Set(id string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.t.set(id)
}

// Two read locks do not order the write.
type readers struct {
	mu sync.RWMutex
	t  readTable
}

type readTable struct {
	mu    sync.Mutex
	items map[string]*item5
}

type item5 struct{ on bool }

func (t *readTable) on(id string) bool {
	t.mu.Lock()
	it := t.items[id]
	t.mu.Unlock()
	return it.on // want `outer.item5.on is read after the release of outer.readTable.mu`
}

func (t *readTable) set(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.items[id].on = true
}

func (r *readers) On(id string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.t.on(id)
}

func (r *readers) Set(id string) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	r.t.set(id)
}

// One read lock and one write lock do.
type mixed struct {
	mu sync.RWMutex
	t  mixedTable
}

type mixedTable struct {
	mu    sync.Mutex
	items map[string]*item6
}

type item6 struct{ on bool }

func (t *mixedTable) on(id string) bool {
	t.mu.Lock()
	it := t.items[id]
	t.mu.Unlock()
	return it.on
}

func (t *mixedTable) set(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.items[id].on = true
}

func (m *mixed) On(id string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.t.on(id)
}

func (m *mixed) Set(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.t.set(id)
}

// A goroutine does not have the lock of its starter.
type starter struct {
	mu sync.Mutex
	t  startTable
}

type startTable struct {
	mu    sync.Mutex
	items map[string]*item7
}

type item7 struct{ on bool }

func (t *startTable) log(id string) {
	t.mu.Lock()
	it := t.items[id]
	t.mu.Unlock()
	println(it.on) // want `outer.item7.on is read after the release of outer.startTable.mu`
}

func (t *startTable) set(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.items[id].on = true
}

func (s *starter) Log(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	go s.t.log(id)
}

func (s *starter) Set(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.t.set(id)
}

// Other code can call a method value without the lock.
type stored struct {
	mu sync.Mutex
	t  storedTable
}

type storedTable struct {
	mu    sync.Mutex
	items map[string]*item8
}

type item8 struct{ on bool }

func (t *storedTable) on(id string) bool {
	t.mu.Lock()
	it := t.items[id]
	t.mu.Unlock()
	return it.on // want `outer.item8.on is read after the release of outer.storedTable.mu`
}

func (t *storedTable) set(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.items[id].on = true
}

func (s *stored) On(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.t.on(id)
}

func (s *stored) Func() func(string) bool { return s.t.on }

func (s *stored) Set(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.t.set(id)
}

// The package variable is one lock for all the tables.
var all sync.Mutex

type globalTable struct {
	mu    sync.Mutex
	items map[string]*item9
}

type item9 struct{ on bool }

func (t *globalTable) on(id string) bool {
	t.mu.Lock()
	it := t.items[id]
	t.mu.Unlock()
	return it.on
}

func (t *globalTable) set(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.items[id].on = true
}

func On(t *globalTable, id string) bool {
	all.Lock()
	defer all.Unlock()
	return t.on(id)
}

func Set(t *globalTable, id string) {
	all.Lock()
	defer all.Unlock()
	t.set(id)
}

// The function releases the lock of its caller.
type released struct {
	mu sync.Mutex
	t  releasedTable
}

type releasedTable struct {
	mu    sync.Mutex
	items map[string]*item10
}

type item10 struct{ on bool }

func (r *released) on(id string) bool {
	r.t.mu.Lock()
	it := r.t.items[id]
	r.t.mu.Unlock()
	r.mu.Unlock()
	on := it.on // want `outer.item10.on is read after the release of outer.releasedTable.mu`
	r.mu.Lock()
	return on
}

func (t *releasedTable) set(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.items[id].on = true
}

func (r *released) On(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.on(id)
}

func (r *released) Set(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.t.set(id)
}

// A view has the struct of a store under another name, and thus its lock.
type store struct {
	mu    sync.Mutex
	other sync.Mutex
	names []string
}

func (s *store) SetNames(names []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.names = names
}

type view store

func (v *view) Len() int {
	s := (*store)(v)
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.names)
}

func (v *view) First() string {
	s := (*store)(v)
	s.other.Lock()
	defer s.other.Unlock()
	return s.names[0] // want `outer.store.names is read with outer.store.other held, but not outer.store.mu`
}

// The copy of a struct without a lock shares the table.
type copied struct {
	mu  sync.Mutex
	mid middle
}

type middle struct{ t *table1 }

func Copies() (*copied, *copied) {
	a := &copied{mid: middle{t: &table1{items: map[string]*elem1{"a": {}}}}}
	return a, &copied{mid: a.mid}
}

type table1 struct {
	mu    sync.Mutex
	items map[string]*elem1
}

type elem1 struct{ on bool }

func (t *table1) on1(id string) bool {
	t.mu.Lock()
	it := t.items[id]
	t.mu.Unlock()
	return it.on // want `outer.elem1.on is read after the release of outer.table1.mu`
}

func (t *table1) set1(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.items[id].on = true
}

func (o *copied) On(id string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.mid.t.on1(id)
}

func (o *copied) Set(id string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.mid.t.set1(id)
}

// A loop gives one table to many owners.
type looped struct {
	mu sync.Mutex
	t  *table2
}

func Loop(n int) []*looped {
	t := &table2{items: map[string]*elem2{"a": {}}}
	var out []*looped
	for range n {
		out = append(out, &looped{t: t})
	}
	return out
}

type table2 struct {
	mu    sync.Mutex
	items map[string]*elem2
}

type elem2 struct{ on bool }

func (t *table2) on2(id string) bool {
	t.mu.Lock()
	it := t.items[id]
	t.mu.Unlock()
	return it.on // want `outer.elem2.on is read after the release of outer.table2.mu`
}

func (t *table2) set2(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.items[id].on = true
}

func (o *looped) On(id string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.t.on2(id)
}

func (o *looped) Set(id string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.t.set2(id)
}

// The package calls the method through an interface too.
type invoked struct {
	mu sync.Mutex
	t  table3
}

type switcher interface{ on3(id string) bool }

func Ask(s switcher, id string) bool { return s.on3(id) }

func (o *invoked) Switcher() switcher { return &o.t }

type table3 struct {
	mu    sync.Mutex
	items map[string]*elem3
}

type elem3 struct{ on bool }

func (t *table3) on3(id string) bool {
	t.mu.Lock()
	it := t.items[id]
	t.mu.Unlock()
	return it.on // want `outer.elem3.on is read after the release of outer.table3.mu`
}

func (t *table3) set3(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.items[id].on = true
}

func (o *invoked) On(id string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.t.on3(id)
}

func (o *invoked) Set(id string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.t.set3(id)
}

// The variable can point to another lock at each call.
type holder struct{ mu sync.Mutex }

var current = &holder{}

func Replace() { current = &holder{} }

type table4 struct {
	mu    sync.Mutex
	items map[string]*elem4
}

type elem4 struct{ on bool }

func (t *table4) on4(id string) bool {
	t.mu.Lock()
	it := t.items[id]
	t.mu.Unlock()
	return it.on // want `outer.elem4.on is read after the release of outer.table4.mu`
}

func (t *table4) set4(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.items[id].on = true
}

func On4(t *table4, id string) bool {
	current.mu.Lock()
	defer current.mu.Unlock()
	return t.on4(id)
}

func Set4(t *table4, id string) {
	current.mu.Lock()
	defer current.mu.Unlock()
	t.set4(id)
}

// Two variables of one type are two locks. Only the second one is common.
var first, second holder

type table5 struct {
	mu    sync.Mutex
	items map[string]*elem5
}

type elem5 struct{ on bool }

func (t *table5) on5(id string) bool {
	t.mu.Lock()
	it := t.items[id]
	t.mu.Unlock()
	return it.on
}

func (t *table5) set5(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.items[id].on = true
}

func On5(t *table5, id string) bool {
	second.mu.Lock()
	defer second.mu.Unlock()
	return t.on5(id)
}

func Set5(t *table5, id string) {
	first.mu.Lock()
	defer first.mu.Unlock()
	second.mu.Lock()
	defer second.mu.Unlock()
	t.set5(id)
}

type table6 struct {
	mu    sync.Mutex
	items map[string]*elem6
}

type elem6 struct{ on bool }

func (t *table6) on6(id string) bool {
	t.mu.Lock()
	it := t.items[id]
	t.mu.Unlock()
	return it.on // want `outer.elem6.on is read after the release of outer.table6.mu`
}

func (t *table6) set6(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.items[id].on = true
}

func On6(t *table6, id string) bool {
	first.mu.Lock()
	defer first.mu.Unlock()
	return t.on6(id)
}

func Set6(t *table6, id string) {
	second.mu.Lock()
	defer second.mu.Unlock()
	t.set6(id)
}
