package protected

import (
	"sync"
	"sync/atomic"
)

// Service is an object that State gives to its callers.
type Service struct {
	Tags  []string
	Addrs map[string]int
}

type entry struct {
	service *Service
}

type State struct {
	mu       sync.RWMutex
	services map[string]*entry
}

func (s *State) Add(id string, svc *Service) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.services[id] = &entry{service: svc}
}

func (s *State) Service(id string) *Service {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e := s.services[id]
	if e == nil {
		return nil
	}
	return e.service
}

func (s *State) Sync(id string, tags []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.services[id]
	e.service.Tags = tags // want `protected.Service.Tags is written with protected.State.mu held, but Service returns the same object`
}

// The writer changes a copy and stores the copy.
func (s *State) SetAddr(id string, port int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	svc := *s.services[id].service
	svc.Addrs = map[string]int{id: port}
	s.services[id].service = &svc
}

// Private is a registry that gives no reference away.
type Private struct {
	mu    sync.Mutex
	items map[string]*Service
}

func (p *Private) Add(id string, s *Service) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.items[id] = s
}

func (p *Private) get(id string) *Service {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.items[id]
}

func (p *Private) Get(id string) *Service {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := *p.items[id]
	return &s
}

func (p *Private) Sync(id string, tags []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.items[id].Tags = tags
}

// FreeList gives an object away for good: Take removes it.
type FreeList struct {
	mu   sync.Mutex
	free map[string]*Service
}

func (p *FreeList) Put(id string, s *Service) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.free[id] = s
}

func (p *FreeList) Take(id string) *Service {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.free[id]
	delete(p.free, id)
	return s
}

func (p *FreeList) Reset(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.free[id].Tags = nil
}

// Settings is an object that an atomic variable publishes.
type Settings struct {
	Debug  bool
	Limits map[string]int
	Name   string
}

type Server struct {
	mu       sync.Mutex
	settings atomic.Value
	current  atomic.Pointer[Settings]
	table    atomic.Pointer[Settings]
	locked   atomic.Pointer[Settings]
}

func (s *Server) SetDebug(on bool) {
	cfg := s.settings.Load().(*Settings)
	cfg.Debug = on // want `an object that protected.Server.settings publishes is changed in place, and Debug reads the same part`
}

func (s *Server) Debug() bool {
	return s.settings.Load().(*Settings).Debug
}

func (s *Server) load() *Settings { return s.current.Load() }

// The lock of the writer has no effect, because the reader has none.
func (s *Server) SetLimit(k string, n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load().Limits[k] = n // want `an object that protected.Server.current publishes is changed in place, and Limit reads the same part`
}

func (s *Server) Limit(k string) int { return s.load().Limits[k] }

// The writer changes a copy.
func (s *Server) Rename(name string) {
	next := *s.table.Load()
	next.Name = name
	s.table.Store(&next)
}

func (s *Server) Name() string { return s.table.Load().Name }

// Both sides hold the lock.
func (s *Server) RenameLocked(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.locked.Load().Name = name
}

func (s *Server) NameLocked() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.locked.Load().Name
}

// Members gives only a part of its object away.
type Members struct {
	mu    sync.Mutex
	nodes map[string]*member
}

type member struct {
	Service
	Epoch int
}

func (m *Members) Join(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nodes[id] = &member{}
}

func (m *Members) Node(id string) *Service {
	m.mu.Lock()
	defer m.mu.Unlock()
	return &m.nodes[id].Service
}

func (m *Members) Advance(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nodes[id].Epoch++
}

// registry is filled by init functions.
var (
	registryMu sync.Mutex
	registry   = map[string]*Service{}
)

func Register(id string, s *Service) {
	registryMu.Lock()
	defer registryMu.Unlock()
	registry[id] = s
}

func Registry() map[string]*Service {
	registryMu.Lock()
	defer registryMu.Unlock()
	return registry
}

// Live gives its own map away.
type Live struct {
	mu  sync.Mutex
	all map[string]int
}

func (l *Live) All() map[string]int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.all
}

func (l *Live) Set(k string, n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.all[k] = n // want `protected.Live.all\[\*\] is written with protected.Live.mu held, but All returns the same object`
}

// UseCounts changes only a field that a caller in another package cannot read.
type UseCounts struct {
	mu  sync.Mutex
	all map[string]*UseCount
}

type UseCount struct{ uses int }

func (c *UseCounts) Add(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.all[id] = &UseCount{}
}

func (c *UseCounts) UseCount(id string) *UseCount {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.all[id]
}

func (c *UseCounts) Use(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.all[id].uses++
}

// LiveSessions has objects with a lock of their own.
type LiveSessions struct {
	mu  sync.Mutex
	all map[string]*LiveSession
}

type LiveSession struct {
	Mu    sync.Mutex
	State int
}

func (s *LiveSessions) Add(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.all[id] = &LiveSession{}
}

func (s *LiveSessions) LiveSession(id string) *LiveSession {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.all[id]
}

func (s *LiveSessions) Close(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.all[id]
	x.Mu.Lock()
	defer x.Mu.Unlock()
	x.State = 1
}
