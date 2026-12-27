package engine

import (
	"testing"

	"golang.org/x/tools/go/ssa"
)

// TestSettled checks that a condition about a field is settled only if the code of the package shows each value of the field.
func TestSettled(t *testing.T) {
	const base = "type cfg struct { on bool }\nfunc (c *cfg) test() bool { if c.on { return true }; return false }\n"
	for name, tc := range map[string]struct {
		src  string
		want bool
	}{
		"nothing":     {"func Run() bool { c := &cfg{}; return c.test() }", true},
		"literal":     {"func Run(c *cfg) { *c = cfg{on: false} }", true},
		"zero":        {"func Run(c *cfg) { *c = cfg{} }", true},
		"pointers":    {"type all struct { cs []*cfg }\nfunc (a *all) add(c *cfg) { a.cs = append(a.cs, c) }\nfunc Run() { new(all).add(&cfg{}) }", true},
		"value":       {"func Run(c *cfg) { x := cfg{}; x.on = false; *c = x }", true},
		"handler":     {"type tester interface{ test() bool }\nfunc Run() tester { return &cfg{} }", true},
		"set":         {"func Run(c *cfg) { c.on = true }", false},
		"parameter":   {"func (c *cfg) Set(src cfg) { *c = src }", false},
		"embedded":    {"type outer struct { cfg }\nfunc (o *outer) Set(src outer) { *o = src }", false},
		"element":     {"func Run(items []cfg, c *cfg) { items[0] = *c }", false},
		"map":         {"func Run(items map[string]cfg, c *cfg) { *c = items[\"a\"] }", false},
		"channel":     {"func Run(items chan cfg, c *cfg) { *c = <-items }", false},
		"call":        {"func load() cfg { return cfg{} }\nfunc Run(c *cfg) { *c = load() }", false},
		"unsafe":      {"func Run(c *cfg) { *(*bool)(unsafe.Pointer(c)) = true }", false},
		"reflect":     {"func Run(c *cfg) { reflect.ValueOf(c).Elem().Field(0) }", false},
		"reflectin":   {"type outer struct { c *cfg }\nfunc Run(o *outer) { reflect.ValueOf(o) }", false},
		"converted":   {"type other cfg\nfunc mutate(o *other) { o.on = true }\nfunc Run(c *cfg) { mutate((*other)(c)) }", false},
		"unconverted": {"type other struct { on bool }\nfunc Run(c *cfg, o *other) { *c = cfg(*o) }", false},
		"unnamed":     {"func Run(c *cfg, o struct { on bool }) { *c = o }", false},
	} {
		t.Run(name, func(t *testing.T) {
			p := testProgram(buildSSA(t, "package p\nimport (\"reflect\"; \"unsafe\")\nvar _ = reflect.ValueOf\nvar _ unsafe.Pointer\n"+base+tc.src))
			for _, fn := range p.Funcs {
				if fn.Name() != "test" || len(fn.Blocks) == 0 {
					continue
				}
				branch := fn.Blocks[0].Instrs[len(fn.Blocks[0].Instrs)-1].(*ssa.If)
				if holds, known := p.Settled(branch.Cond); holds || known != tc.want {
					t.Errorf("Settled = %t, %t, want false, %t", holds, known, tc.want)
				}
			}
		})
	}
}
