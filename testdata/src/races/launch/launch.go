package launch

type state struct {
	enabled bool
	ready   *int
	n       int
}

func Enabled() int {
	s := &state{enabled: true}
	go func() {
		if s.enabled {
			s.n++
		}
	}()
	return s.n // want "written"
}

func Disabled() int {
	s := &state{enabled: false}
	go func() {
		if s.enabled {
			s.n++
		}
	}()
	return s.n
}

func DisabledCaller() int { return launch(&state{enabled: false}) }
func launch(s *state) int {
	go func() {
		if s.enabled {
			s.n++
		}
	}()
	return s.n
}

func EnabledCaller() int { return run(&state{enabled: true}) }
func run(s *state) int {
	go func() {
		if s.enabled {
			s.n++
		}
	}()
	return s.n // want "written"
}

func Pointer() int {
	s := &state{ready: new(int)}
	go func() {
		if s.ready != nil {
			s.n++
		}
	}()
	return s.n // want "written"
}

func NilPointer() int {
	s := &state{}
	go func() {
		if s.ready != nil {
			s.n++
		}
	}()
	return s.n
}

func Captured() int {
	var n int
	yes := true
	go func() {
		if yes {
			n++
		}
	}()
	return n // want "written"
}

func Parameter() int {
	var n int
	go func(yes bool) {
		if !yes {
			n++
		}
	}(true)
	return n
}

func Reassigned() int {
	s := &state{enabled: true}
	s.enabled = false
	go func() {
		if s.enabled {
			s.n++
		}
	}()
	return s.n
}

func Alias() int {
	s := &state{enabled: true}
	disable(s)
	go func() {
		if s.enabled {
			s.n++
		}
	}()
	return s.n
}
func disable(s *state) { s.enabled = false }

func Joined() int {
	s := &state{enabled: true}
	done := make(chan struct{})
	go func() {
		if s.enabled {
			s.n++
		}
		close(done)
	}()
	<-done
	return s.n
}

func Generic[T comparable](v T) int {
	n := 0
	go func() {
		var zero T
		if v == zero {
			n++
		}
	}()
	return n // want "written"
}

func NestedDisabled() int {
	s := &state{}
	go func() {
		if s.enabled {
			go func() { s.n++ }()
		}
	}()
	return s.n
}
func NestedEnabled() int {
	s := &state{enabled: true}
	go func() {
		if s.enabled {
			go func() { s.n++ }()
		}
	}()
	return s.n // want "written"
}

func Multiple() int { return multiple(false) + multiple(true) }
func multiple(on bool) int {
	var n int
	go func() {
		if on {
			n++
		}
	}()
	return n // want "written"
}

var Indirect = indirect

func FalseOnly() int { return indirect(false) }
func indirect(on bool) int {
	var n int
	go func() {
		if on {
			n++
		}
	}()
	return n // want "written"
}

func Caller() int { return Exported(false) }
func Exported(on bool) int {
	var n int
	go func() {
		if on {
			n++
		}
	}()
	return n // want "written"
}

func Twice() int { s := &state{}; return twice(s, s) }
func twice(s, other *state) int {
	other.enabled = true
	go func() {
		if s.enabled {
			s.n++
		}
	}()
	return s.n // want "written"
}

func BodyParameter() int {
	s := &state{}
	go func(p *state) {
		p.enabled = true
		if p.enabled {
			p.n++
		}
	}(s)
	return s.n // want "written"
}

func BodyCapture() int {
	s := &state{}
	go func() {
		s.enabled = true
		if s.enabled {
			s.n++
		}
	}()
	return s.n // want "written"
}

func enable(s *state) { s.enabled = true }
func Escape() int     { s := &state{}; enable(s); return escaped(s) }
func escaped(s *state) int {
	go func() {
		if s.enabled {
			s.n++
		}
	}()
	return s.n // want "written"
}

func Late() int { s := &state{}; n := late(s); s.enabled = false; return n } // want "written"
func late(s *state) int {
	go func() {
		if !s.enabled {
			s.n++
		}
	}()
	return s.n // want "written"
}

var Published *state

func Change() int { return change(&state{}) }
func change(s *state) int {
	Published = s
	go func() {
		if s.enabled {
			s.n++
		}
	}()
	return s.n // want "written"
}

func ConditionalStore(b bool) int {
	s := &state{}
	if b {
		s.enabled = true
	}
	return conditional(s)
}
func conditional(s *state) int {
	go func() {
		if !s.enabled {
			s.n++
		}
	}()
	return s.n // want "written"
}
