package facts

import "slices"

// Helper is the fact that a function gets something and gives it to its caller, who must
// release it.
type Helper struct {
	// Resource is the name of the kind of resource, or "" for an HTTP response.
	Resource string
	// Found is the index of the result that is false if the function gives nothing and
	// no error, or 0.
	Found int
}

func (*Helper) AFact() {}

func (h *Helper) String() string {
	if h.Resource == "" {
		return "helper(HTTP response)"
	}
	return "helper(" + h.Resource + ")"
}

// NilWithError is the fact that the first result of a function is nil each time that the
// function gives an error.
type NilWithError struct{}

func (*NilWithError) AFact() {}

func (*NilWithError) String() string { return "nil with an error" }

// NilWithoutError is the fact that a function can give nil as its first result and no error, for a reason that
// its arguments do not show.
type NilWithoutError struct{}

func (*NilWithoutError) AFact() {}

func (*NilWithoutError) String() string { return "can give nil without an error" }

// NilPointerError is the fact that the last result of a function is a pointer of an error type, and
// that the function can give nil for it.
type NilPointerError struct {
	// If OnlyFor is not empty, the function gives nil only if its parameter with the index Param is equal to this
	// constant, such as the code of a success.
	OnlyFor string
	Param   int
}

func (*NilPointerError) AFact() {}

func (*NilPointerError) String() string { return "can give a nil error pointer" }

// NeedsContext is the fact that a function fails if its context already ended.
type NeedsContext struct{}

func (*NeedsContext) AFact() {}

func (*NeedsContext) String() string { return "needs its context" }

// IgnoresContext is the fact that a function works in the same way if its context already ended: it
// uses only the values of the context. For a method of an interface, the fact is about all its
// implementations in the package of the interface.
type IgnoresContext struct{}

func (*IgnoresContext) AFact() {}

func (*IgnoresContext) String() string { return "ignores the end of its context" }

// EnvSource is a set of sources of the environment of a program.
type EnvSource uint8

const (
	EnvProcess EnvSource = 1 << iota // the variables of os.Getenv
	EnvViper                         // the package viper
)

// EnvUse is the fact that a function does something with the environment.
type EnvUse struct {
	Loads    EnvSource // the function, or one that it uses, reads a file into these sources
	Prepares EnvSource // the function, or one that it uses, can give values to these sources
	Reads    EnvSource // the function gives a value of these sources to its caller
	Param    int       // the index of the parameter that has the name of this value
}

func (*EnvUse) AFact() {}

func (*EnvUse) String() string { return "uses the environment" }

// EarlyEnv is the fact that a package uses the environment while the program initializes its packages.
type EarlyEnv struct {
	Prepares EnvSource
	Reads    []EarlyRead
	Changes  []string // the variables of other packages that the package can change later, such as example.com/auth.Key
}

func (*EarlyEnv) AFact() {}

func (*EarlyEnv) String() string { return "uses the environment early" }

// EarlyRead is a package variable that gets its value from the environment.
type EarlyRead struct {
	Source  EnvSource
	Key     string // the name in the environment
	Package string
	Var     string
	At      string // the file and the line
}

// SQLParameters is the fact that a function puts text parameters into an SQL statement, and does not examine them. For a
// method of an interface, the fact is about all its implementations in the package of the interface.
type SQLParameters struct {
	Params []int    // the indices of the parameters
	At     []string // the file and the line of the statement for each parameter
}

func (*SQLParameters) AFact() {}

func (*SQLParameters) String() string { return "puts a parameter into SQL" }

// Has reports whether the fact is about the parameter with the given index. The fact can be nil.
func (s *SQLParameters) Has(param int) bool { return s != nil && slices.Contains(s.Params, param) }

// Add adds the parameter with the given index, which a statement at the given position contains.
func (s *SQLParameters) Add(param int, at string) {
	s.Params, s.At = append(s.Params, param), append(s.At, at)
}
