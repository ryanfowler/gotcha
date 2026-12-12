// The lock held at two writes is not the guard of the field.
package p

import "sync"

var cfgMu sync.RWMutex
var cfg int

type Conn struct{ state int }

func (c *Conn) A() { c.state = 1 }
func (c *Conn) B() { c.state = 2 }
func (c *Conn) C() { c.state = 3 }
func (c *Conn) D() { c.state = 4 }
func (c *Conn) E() { cfgMu.Lock(); cfg++; c.state = cfg; cfgMu.Unlock() }
func (c *Conn) F() { cfgMu.RLock(); c.state = cfg; cfgMu.RUnlock() }
