package prooftest

import "github.com/ryanfowler/gotcha/internal/report"

// otherPointerCases store a value through a pointer. Only some of these stores change the local variable that a later condition examines.
var otherPointerCases = []pathCase{
	{name: "otherpointer", rule: report.RuleResourceLeak, code: `
func demo() { Run(new(bool)) }

func look(*bool) {}

func Run(other *bool) error {
	var skip bool
	look(&skip)
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	*other = true
	if skip {
		return nil
	}
	return f.Close()
}
`},
	{name: "otherpointerfalse", rule: report.RuleResourceLeak, code: `
func demo() { Run(new(bool)) }

func set(p *bool) { *p = true }

func Run(other *bool) error {
	var keep bool
	set(&keep)
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	*other = false
	if !keep {
		return nil
	}
	return f.Close()
}
`},
	// The other pointer has a different type.
	{name: "otherpointertype", rule: report.RuleResourceLeak, code: `
func demo() { Run(new(int)) }

func look(unsafe.Pointer) {}

func Run(other *int) error {
	var skip bool
	look(unsafe.Pointer(&skip))
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	*other = 42
	if skip {
		return nil
	}
	return f.Close()
}
`},
	// The function gives back the pointer that it gets, but the walk does not know this.
	unproven(pathCase{name: "otherpointeralias", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { Run() }

func same(p *bool) *bool { return p }

func Run() error {
	var skip bool
	p := same(&skip)
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	*p = true
	if skip {
		return nil
	}
	return f.Close()
}
`}),
	{name: "otherpointerlocal", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { Run() }

func look(*bool) {}

func Run() error {
	var skip bool
	p := &skip
	look(p)
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	*p = true
	if skip {
		return nil
	}
	return f.Close()
}
`},
	{name: "otherpointerthenown", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { Run(new(bool)) }

func look(*bool) {}

func Run(other *bool) error {
	var skip bool
	look(&skip)
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	*other = false
	skip = true
	if skip {
		return nil
	}
	return f.Close()
}
`},
	// No other code has the address of the variable.
	{name: "otherpointerprivate", code: `
func demo() { Run(new(bool)) }

func Run(other *bool) error {
	skip := false
	defer func() { _ = skip }()
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	*other = true
	if skip {
		return nil
	}
	return f.Close()
}
`},
}
