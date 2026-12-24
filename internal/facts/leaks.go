package facts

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
