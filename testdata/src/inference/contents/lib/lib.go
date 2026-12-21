// Package lib has a type that another package puts behind a pointer.
package lib

type Backend struct {
	name  string
	Clean func()
}

func (b *Backend) Setup(name string) { b.name = name }
func (b *Backend) Name() string      { return b.name }
