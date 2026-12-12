// The caller holds a lock that has no name inside the helper.
package p

import "sync"

type Server struct {
	mu    sync.Mutex
	first *Conn
	conns map[int]*Conn
}
type Conn struct{ n int }

func (c *Conn) bump() { c.n++ }
func (s *Server) A()  { s.mu.Lock(); s.first.n++; s.mu.Unlock() }
func (s *Server) B()  { s.mu.Lock(); s.first.n++; s.mu.Unlock() }
func (s *Server) C()  { s.mu.Lock(); s.first.n++; s.mu.Unlock() }
func (s *Server) D() {
	s.mu.Lock()
	for _, c := range s.conns {
		c.bump()
	}
	s.mu.Unlock()
}
