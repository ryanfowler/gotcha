package gin

type H map[string]any

type Context struct{}

func (c *Context) JSON(code int, v any) {}

func (c *Context) ShouldBindJSON(v any) error { return nil }
