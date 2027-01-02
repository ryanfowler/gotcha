package engine

import (
	"fmt"
	"go/types"
	"slices"
	"strings"
)

// TypeText returns a text that two types share only if they are identical. It is the same for all packages and all runs, so a fact can have
// it. The text of types.TypeString is different for an alias of a type, and for other names of the parameters of a function:
//
//	type Alias = Mode
//	func(mode Mode)
//	func(m Alias)
//
// It is also the same for two types with one name in two functions. A declared type of a package has the text of types.TypeString.
func TypeText(t types.Type) string {
	if named, ok := t.(*types.Named); ok && named.TypeArgs().Len() == 0 && !isLocalType(named) { // the usual case
		return types.TypeString(t, nil)
	}
	var b strings.Builder
	writeType(&b, t)
	return b.String()
}

func writeType(b *strings.Builder, t types.Type) {
	part := func(before string, t types.Type) {
		b.WriteString(before)
		writeType(b, t)
	}
	switch t := types.Unalias(t).(type) {
	case *types.Basic:
		b.WriteString(types.Typ[t.Kind()].String()) // byte is uint8
	case *types.Pointer:
		part("*", t.Elem())
	case *types.Slice:
		part("[]", t.Elem())
	case *types.Array:
		part(fmt.Sprintf("[%d]", t.Len()), t.Elem())
	case *types.Map:
		part("map[", t.Key())
		part("]", t.Elem())
	case *types.Chan:
		part([]string{types.SendRecv: "chan(", types.SendOnly: "chan<-(", types.RecvOnly: "<-chan("}[t.Dir()], t.Elem())
		b.WriteByte(')')
	case *types.Signature:
		b.WriteString("func")
		writeSignature(b, t)
	case *types.Struct:
		b.WriteString("struct{")
		for i := range t.NumFields() {
			field := t.Field(i)
			if !field.Embedded() {
				b.WriteString(memberName(field))
			}
			part(" ", field.Type())
			fmt.Fprintf(b, " %q;", t.Tag(i))
		}
		b.WriteByte('}')
	case *types.Interface:
		b.WriteString("interface{")
		for method := range t.Methods() { // in the order of the names
			b.WriteString(memberName(method))
			writeSignature(b, method.Signature())
			b.WriteByte(';')
		}
		if !t.IsMethodSet() {
			b.WriteString(types.TypeString(t, nil)) // only a type parameter has such a constraint
		}
		b.WriteByte('}')
	case *types.Named:
		b.WriteString(declaredName(t.Obj()))
		for i, arg := range slices.Collect(t.TypeArgs().Types()) {
			part([]string{"[", ","}[min(i, 1)], arg)
		}
		if t.TypeArgs().Len() > 0 {
			b.WriteByte(']')
		}
	default:
		b.WriteString(types.TypeString(t, nil))
	}
}

func writeSignature(b *strings.Builder, sig *types.Signature) {
	for _, tuple := range []*types.Tuple{sig.Params(), sig.Results()} {
		b.WriteByte('(')
		for v := range tuple.Variables() {
			writeType(b, v.Type())
			b.WriteByte(',')
		}
		b.WriteByte(')')
	}
	if sig.Variadic() {
		b.WriteString("...")
	}
}

// memberName returns the name of a field or a method. Two packages can have different members with one name that is not exported.
func memberName(member types.Object) string {
	if member.Exported() || member.Pkg() == nil {
		return member.Name()
	}
	return member.Pkg().Path() + "." + member.Name()
}

// declaredName returns the name of a declared type with its package. A type in a function also has the place of its block: the index of each
// block in the one around it. No other package can name such a type.
func declaredName(obj *types.TypeName) string {
	name := obj.Name()
	if obj.Pkg() != nil {
		name = obj.Pkg().Path() + "." + name
		for block := obj.Parent(); block != nil && block != obj.Pkg().Scope(); block = block.Parent() {
			i := 0
			for block.Parent() != nil && block.Parent().Child(i) != block {
				i++
			}
			name += fmt.Sprintf("·%d", i)
		}
	}
	return name
}

func isLocalType(named *types.Named) bool {
	obj := named.Obj()
	return obj.Pkg() != nil && obj.Parent() != nil && obj.Parent() != obj.Pkg().Scope()
}
