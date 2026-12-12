// func main writes before it starts the first goroutine.
package main

import "sync"

var mu sync.Mutex
var st = &S{}

type S struct{ n int }

func a()    { mu.Lock(); st.n++; mu.Unlock() }
func b()    { mu.Lock(); st.n++; mu.Unlock() }
func c()    { mu.Lock(); st.n++; mu.Unlock() }
func main() { st.n = 5; go a(); go b(); go c(); select {} }
