package outcome

import (
	"go/token"
	"go/types"
	"slices"
	"strings"
	"sync"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file has an index of the code that gives the fields and the variables of a package their values.

// A place is a field, as an engine.FieldKey, or a variable, as an *ssa.Global or an *ssa.Alloc.

// packageUses has the uses of the places of a package.
type packageUses struct {
	pkg     *ssa.Package
	stores  map[any][]*ssa.Store
	puts    map[any][]*ssa.MapUpdate // of the map in the place
	atomics map[any][]*ssa.Call      // the functions of sync/atomic that change the place
	// given has the places whose address goes to a function of a different package that sets them, such as flag.BoolVar.
	given map[any]bool
	// bodies has the variables that such a function sets with data of an HTTP request.
	bodies map[any]bool
	// decoders has the parameters that a function of the package gives to such a function.
	decoders map[*ssa.Parameter]bool
	// decoded has the names of the types of which such a function gets an object, as json.Unmarshal does.
	decoded map[*types.TypeName]bool
	// signatures and methods have the function values and the methods of interfaces that the package calls.
	signatures, methods map[string]bool
	creators            map[*types.TypeName][]*ssa.Function
	makes               map[*ssa.Function]bool // the functions that make a struct of the package

	boxing []ssa.CallInstruction // the calls of functions of the package that get a value in an interface

	mu    sync.Mutex
	early map[*types.TypeName]map[*ssa.Function]bool // by the type of the object, or nil for variables; see isEarly
}

func (r *Results) uses() *packageUses {
	r.usesOnce.Do(func() {
		u := &packageUses{
			pkg: r.prog.SSA.Pkg, stores: make(map[any][]*ssa.Store), puts: make(map[any][]*ssa.MapUpdate), atomics: make(map[any][]*ssa.Call),
			given: make(map[any]bool), bodies: make(map[any]bool), decoders: make(map[*ssa.Parameter]bool), decoded: make(map[*types.TypeName]bool), signatures: make(map[string]bool), methods: make(map[string]bool),
			creators: make(map[*types.TypeName][]*ssa.Function), makes: make(map[*ssa.Function]bool), early: make(map[*types.TypeName]map[*ssa.Function]bool),
		}
		funcs := r.prog.Funcs
		if init := u.pkg.Func("init"); init != nil {
			funcs = append(funcs[:len(funcs):len(funcs)], init)
		}
		for _, fn := range funcs {
			for _, b := range fn.Blocks {
				for _, instr := range b.Instrs {
					u.add(fn, instr)
				}
			}
		}
		for size := -1; size < len(u.decoders); { // a function that decodes can call a different one that does
			size = len(u.decoders)
			for _, call := range u.boxing {
				u.addDecoding(call)
			}
		}
		r.packageUses = u
	})
	return r.packageUses
}

func (u *packageUses) add(fn *ssa.Function, instr ssa.Instruction) {
	switch x := instr.(type) {
	case *ssa.Store:
		if place := placeAt(x.Addr); place != nil {
			u.stores[place] = append(u.stores[place], x)
		}
	case *ssa.MapUpdate:
		if place := loadedPlace(x.Map); place != nil {
			u.puts[place] = append(u.puts[place], x)
		}
	case *ssa.Alloc:
		if named, ok := types.Unalias(engine.Deref(x.Type())).(*types.Named); ok {
			name := named.Origin().Obj()
			if _, isStruct := named.Underlying().(*types.Struct); isStruct && name.Pkg() == u.pkg.Pkg {
				u.makes[fn] = true
			}
			if made := u.creators[name]; len(made) == 0 || made[len(made)-1] != fn {
				u.creators[name] = append(made, fn)
			}
		}
	case ssa.CallInstruction:
		u.addCall(x)
	}
}

func (u *packageUses) addCall(call ssa.CallInstruction) {
	common := call.Common()
	if _, ok := common.Value.(*ssa.Builtin); ok {
		return
	}
	callee := common.StaticCallee()
	switch {
	case common.IsInvoke():
		u.methods[common.Method.Name()] = true
	case callee == nil:
		u.signatures[types.TypeString(common.Signature(), nil)] = true
	case callee.Package() == u.pkg && len(callee.Blocks) > 0:
		if slices.ContainsFunc(common.Args, func(arg ssa.Value) bool { return isAny(arg.Type()) }) {
			u.boxing = append(u.boxing, call)
		}
		return
	}
	named := engine.CalleeOf(common)
	if named == nil || named.Pkg() == nil || named.Pkg() == u.pkg.Pkg && !common.IsInvoke() {
		return
	}
	path := named.Pkg().Path()
	if path == "sync/atomic" {
		if change, ok := call.(*ssa.Call); ok && !strings.HasPrefix(named.Name(), "Load") && len(common.Args) > 0 {
			if place := atomicPlace(common.Args[0]); place != nil {
				u.atomics[place] = append(u.atomics[place], change)
			}
		}
		return
	}
	isDecoder := !engine.IsStdlibPkg(path) || path == "flag" || strings.HasPrefix(path, "encoding/")
	if !isDecoder && path != "fmt" && path != "database/sql" && path != "encoding" {
		return
	}
	given := u.given
	if slices.ContainsFunc(common.Args, isFromRequest) || common.IsInvoke() && isFromRequest(common.Value) {
		given = u.bodies
	}
	for i, arg := range common.Args {
		if place := placeAt(arg); place != nil {
			given[place] = true
			continue
		}
		if list, ok := arg.(*ssa.Slice); ok && common.Signature().Variadic() && i == len(common.Args)-1 {
			for _, element := range variadicOf(list) {
				if boxed, ok := element.(*ssa.MakeInterface); ok {
					if place := placeAt(boxed.X); place != nil && isBasicPointer(boxed.X.Type()) {
						given[place] = true
					}
				}
			}
			continue
		}
		if param, ok := arg.(*ssa.Parameter); ok && isDecoder && isAny(param.Type()) {
			u.decoders[param] = true
		}
		boxed, ok := arg.(*ssa.MakeInterface)
		if !ok || !isDecoder {
			continue
		}
		if place := placeAt(boxed.X); place != nil {
			given[place] = true
		}
		if isAny(boxed.Type()) {
			if _, ok := boxed.X.Type().Underlying().(*types.Pointer); ok {
				u.decode(boxed.X.Type(), make(map[types.Type]bool))
			}
		}
	}
}

func isAny(t types.Type) bool {
	iface, ok := t.Underlying().(*types.Interface)
	return ok && iface.NumMethods() == 0
}

// addDecoding is addCall for a function of the package that gives a parameter to a decoder.
func (u *packageUses) addDecoding(call ssa.CallInstruction) {
	common := call.Common()
	callee := common.StaticCallee()
	for i, arg := range common.Args {
		if i >= len(callee.Params) || !u.decoders[callee.Params[i]] {
			continue
		}
		switch x := arg.(type) {
		case *ssa.Parameter:
			u.decoders[x] = true
		case *ssa.MakeInterface:
			given := u.given
			if slices.ContainsFunc(common.Args, isFromRequest) {
				given = u.bodies
			}
			if place := placeAt(x.X); place != nil {
				given[place] = true
			}
			u.decode(x.X.Type(), make(map[types.Type]bool))
		}
	}
}

func isBasicPointer(t types.Type) bool {
	pointer, ok := t.Underlying().(*types.Pointer)
	if !ok {
		return false
	}
	_, ok = pointer.Elem().Underlying().(*types.Basic)
	return ok
}

// variadicOf returns the values in the slice that the compiler makes for variadic arguments.
func variadicOf(list *ssa.Slice) []ssa.Value {
	array, ok := list.X.(*ssa.Alloc)
	if !ok {
		return nil
	}
	var elements []ssa.Value
	for _, ref := range *array.Referrers() {
		if element, ok := ref.(*ssa.IndexAddr); ok {
			for _, use := range *element.Referrers() {
				if store, ok := use.(*ssa.Store); ok && store.Addr == ssa.Value(element) {
					elements = append(elements, store.Val)
				}
			}
		}
	}
	return elements
}

// decode notes that a decoder sets the exported fields of each struct to which t leads.
func (u *packageUses) decode(t types.Type, seen map[types.Type]bool) {
	if t = types.Unalias(t); seen[t] {
		return
	}
	seen[t] = true
	if named, ok := t.(*types.Named); ok {
		u.decoded[named.Origin().Obj()] = true
	}
	switch x := t.Underlying().(type) {
	case *types.Pointer:
		u.decode(x.Elem(), seen)
	case *types.Slice:
		u.decode(x.Elem(), seen)
	case *types.Array:
		u.decode(x.Elem(), seen)
	case *types.Map:
		u.decode(x.Elem(), seen)
	case *types.Struct:
		for field := range x.Fields() {
			if field.Exported() {
				u.decode(field.Type(), seen)
			}
		}
	}
}

// isDecoded reports whether a decoder can set the field with the key.
func (u *packageUses) isDecoded(key engine.FieldKey) bool {
	name, ok := u.pkg.Pkg.Scope().Lookup(key.TypeName).(*types.TypeName)
	return ok && key.PkgPath == u.pkg.Pkg.Path() && u.decoded[name] && token.IsExported(key.FieldName[strings.LastIndex(key.FieldName, ".")+1:])
}

// makesCall reports whether a call of the package through a function value or an interface possibly runs fn.
func (u *packageUses) makesCall(fn *ssa.Function) bool {
	if fn.Signature.Recv() != nil {
		return u.methods[fn.Name()]
	}
	return u.signatures[types.TypeString(fn.Signature, nil)]
}

// isEarly reports whether fn possibly runs each time before other code uses the object with the place: it makes the object, it starts the
// program, or such a function calls it. A handler, or a function that a goroutine runs, is not early.
func (u *packageUses) isEarly(place any, fn *ssa.Function) bool {
	var of *types.TypeName
	if key, ok := place.(engine.FieldKey); ok {
		of, _ = u.pkg.Pkg.Scope().Lookup(key.TypeName).(*types.TypeName)
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	early, ok := u.early[of]
	if !ok {
		early = u.findEarly(u.creators[of])
		u.early[of] = early
	}
	return early[fn]
}

func (u *packageUses) findEarly(creators []*ssa.Function) map[*ssa.Function]bool {
	early := make(map[*ssa.Function]bool)
	var work []*ssa.Function
	add := func(fn *ssa.Function) {
		if fn = engine.Declared(fn); fn != nil && !early[fn] && len(fn.Blocks) > 0 && !slices.ContainsFunc(fn.Params, func(p *ssa.Parameter) bool { return isRequest(p.Type()) }) {
			early[fn] = true
			work = append(work, fn)
		}
	}
	for _, fn := range creators {
		add(fn)
	}
	for name, member := range u.pkg.Members {
		if fn, ok := member.(*ssa.Function); ok && (name == "main" || name == "init" || strings.HasPrefix(name, "init#")) {
			add(fn)
		}
	}
	for len(work) > 0 {
		fn := work[len(work)-1]
		work = work[:len(work)-1]
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				switch x := instr.(type) {
				case *ssa.Go, *ssa.MakeClosure:
				case ssa.CallInstruction:
					if callee := x.Common().StaticCallee(); callee != nil && callee.Package() == u.pkg {
						add(callee)
					}
					for _, arg := range x.Common().Args {
						switch arg := arg.(type) {
						case *ssa.Function:
							add(arg)
						case *ssa.MakeClosure:
							add(arg.Fn.(*ssa.Function))
						}
					}
				}
			}
		}
	}
	return early
}

// placeAt returns the place with the address v, or nil.
func placeAt(v ssa.Value) any {
	switch x := v.(type) {
	case *ssa.FieldAddr:
		if key, ok := engine.ResolveFieldKey(x); ok {
			return key
		}
	case *ssa.Global:
		return x
	case *ssa.Alloc:
		return x
	case *ssa.FreeVar:
		if variable, ok := engine.Variable(x); ok {
			if alloc, ok := variable.(*ssa.Alloc); ok {
				return alloc
			}
		}
	}
	return nil
}

// loadedPlace returns the place from which the code loads v, or nil.
func loadedPlace(v ssa.Value) any {
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		return placeAt(load.X)
	}
	return nil
}

// atomicPlace returns the place of the object that a function of sync/atomic gets: the field or the variable has it, or a pointer to it.
func atomicPlace(v ssa.Value) any {
	if place := placeAt(v); place != nil {
		return place
	}
	return loadedPlace(v)
}

// atomicLoad returns the place that call loads with sync/atomic, or nil.
func atomicLoad(call *ssa.Call) any {
	named := engine.CalleeOf(&call.Call)
	if named == nil || named.Pkg() == nil || named.Pkg().Path() != "sync/atomic" || !strings.HasPrefix(named.Name(), "Load") || len(call.Call.Args) == 0 {
		return nil
	}
	return atomicPlace(call.Call.Args[0])
}
