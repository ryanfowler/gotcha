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
