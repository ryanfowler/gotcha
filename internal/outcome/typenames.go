package outcome

import (
	"go/types"
	"strconv"
	"sync"

	"golang.org/x/tools/go/types/typeutil"
)

// typeNames gives each type a name. Identical types have the same name, and different types have different names. The text of a type is not such a
// name: after type Alias = Mode, []Alias and []Mode are one type with two texts. The names of parameters are also a part of the text of a
// function, but not of its type. Two types of one name in two blocks of a function have the same text.
type typeNames struct {
	mu      sync.Mutex
	numbers typeutil.Map
}

func (n *typeNames) of(t types.Type) string {
	if basic, ok := types.Unalias(t).(*types.Basic); ok {
		return types.Typ[basic.Kind()].Name() // byte is uint8
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	number, ok := n.numbers.At(t).(int)
	if !ok {
		number = n.numbers.Len()
		n.numbers.Set(t, number)
	}
	return "#" + strconv.Itoa(number)
}
