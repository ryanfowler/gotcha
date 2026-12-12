package cross

import "lockset/dep"

func ViaFunctions(s *dep.Store) {
	dep.Lock(s)
	s.N++ // want `write Store.N held<p0.Mu:X>$`
	dep.Unlock(s)
	s.N++ // want `write Store.N held<>$`
}

func ViaDefer(s *dep.Store) int {
	dep.Lock(s)
	defer dep.Unlock(s)
	return s.N // want `read Store.N held<p0.Mu:X>$`
}

func ViaWrapper(s *dep.Store) {
	dep.WithLock(s, func() {
		s.N++ // want `write Store.N held<p0.Mu:X>$`
	})
}

func ViaConstructor() *dep.Store { // want `summary ViaConstructor: fresh`
	s := dep.New()
	s.N = 2 // want `write Store.N held<> private$`
	return s
}

// Leak keeps the lock: the summary of a caller of an imported function.
func Leak(s *dep.Store) { // want `summary Leak: acquires\[p0.Mu:X\]`
	dep.Lock(s)
}
