package facts

// Helper is the fact that a function gets something and gives it to its caller, who must
// release it.
type Helper struct {
	// Resource is the name of the kind of resource, or "" for an HTTP response.
	Resource string
}

func (*Helper) AFact() {}

func (h *Helper) String() string {
	if h.Resource == "" {
		return "helper(HTTP response)"
	}
	return "helper(" + h.Resource + ")"
}
