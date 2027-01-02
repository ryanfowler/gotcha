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
	types   *typeNames
	stores  map[any][]*ssa.Store
	users   map[any][]*ssa.Function  // that load the variable, or that select the field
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
	// indirect has the instructions that possibly change a field without a store to it; see setsIndirectly.
	indirect map[ssa.Instruction]bool
	// taken has the type of each field and package variable whose address the code gives to other code; see engine.TakenAddresses.
	taken map[any]types.Type
	// bound has the places of sync/atomic for which the code makes a function value that changes them, as in set := c.on.Store.
	bound map[any]bool
	// signatures and methods have the function values and the methods of interfaces that the package calls.
	signatures, methods map[string]bool
	creators            map[*types.TypeName][]*ssa.Function
	allocs              map[*types.TypeName][]*ssa.Alloc
	parts               map[*types.TypeName]bool   // the structs that are a part of a different value; see allocsOf
	starters            []*ssa.Function            // the functions that start code which runs later
	implementations     map[string][]*ssa.Function // the methods of the package by name
	makes               map[*ssa.Function]bool     // the functions that make a struct of the package

	boxing []ssa.CallInstruction // the calls of functions of the package that get a value in an interface

	boxed      []types.Type // the types of the values that become an interface
	givenOnce  sync.Once
	givenTypes map[types.Type]bool // see isGiven

	mu    sync.Mutex
	early map[*types.TypeName]map[*ssa.Function]bool // by the type of the object, or nil for variables; see isEarly
	waits map[*ssa.Function]bool                     // the known answers of engine.WaitsIn
}

func (r *Results) uses() *packageUses {
	r.usesOnce.Do(func() {
		u := &packageUses{
			pkg: r.prog.SSA.Pkg, types: &r.types, stores: make(map[any][]*ssa.Store), users: make(map[any][]*ssa.Function), puts: make(map[any][]*ssa.MapUpdate), atomics: make(map[any][]*ssa.Call),
			given: make(map[any]bool), indirect: make(map[ssa.Instruction]bool), taken: make(map[any]types.Type), bound: make(map[any]bool), bodies: make(map[any]bool), decoders: make(map[*ssa.Parameter]bool), decoded: make(map[*types.TypeName]bool), signatures: make(map[string]bool), methods: make(map[string]bool),
			creators: make(map[*types.TypeName][]*ssa.Function), allocs: make(map[*types.TypeName][]*ssa.Alloc), parts: make(map[*types.TypeName]bool),
			implementations: make(map[string][]*ssa.Function), makes: make(map[*ssa.Function]bool), early: make(map[*types.TypeName]map[*ssa.Function]bool), waits: make(map[*ssa.Function]bool),
		}
		funcs := r.prog.Funcs
		if init := u.pkg.Func("init"); init != nil {
			funcs = append(funcs[:len(funcs):len(funcs)], init)
		}
		for _, fn := range funcs {
			if fn.Signature.Recv() != nil {
				u.implementations[fn.Name()] = append(u.implementations[fn.Name()], fn)
			}
			starts := false
			for _, b := range fn.Blocks {
				for _, instr := range b.Instrs {
					u.add(fn, instr)
					starts = starts || u.startsCode(instr)
				}
			}
			if starts {
				u.starters = append(u.starters, fn)
			}
		}
		u.findParts()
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

// findParts finds the structs that are a part of a different struct, or of a package variable.
func (u *packageUses) findParts() {
	note := func(part *types.TypeName) bool {
		u.parts[part] = true
		return false
	}
	for _, member := range u.pkg.Members {
		switch x := member.(type) {
		case *ssa.Type:
			partsOf(x.Type(), note)
		case *ssa.Global:
			partsOf(types.NewArray(engine.Deref(x.Type()), 1), note)
		}
	}
}

func (u *packageUses) add(fn *ssa.Function, instr ssa.Instruction) {
	u.addIndirect(instr)
	switch x := instr.(type) {
	case *ssa.MakeInterface:
		u.boxed = append(u.boxed, x.X.Type())
	case *ssa.Store:
		if place := placeAt(x.Addr); place != nil {
			u.stores[place] = append(u.stores[place], x)
		}
	case *ssa.UnOp:
		u.addUser(loadedPlace(x), fn)
	case *ssa.FieldAddr:
		u.addUser(placeAt(x), fn)
	case *ssa.Field:
		u.addUser(fieldOfValue(x), fn)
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
			u.allocs[name] = append(u.allocs[name], x)
			if made := u.creators[name]; len(made) == 0 || made[len(made)-1] != fn {
				u.creators[name] = append(made, fn)
			}
		}
	case ssa.CallInstruction:
		u.addCall(x)
	}
}

// addUser records that fn uses the place, which can be nil. add visits one function after the other.
func (u *packageUses) addUser(place any, fn *ssa.Function) {
	if known := u.users[place]; place != nil && (len(known) == 0 || known[len(known)-1] != fn) {
		u.users[place] = append(known, fn)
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
		u.signatures[u.types.of(common.Signature())] = true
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
	isDecoder, setsArguments := decodes(named)
	if !setsArguments {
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

// decodes reports whether the function of a different package can set the objects that it gets, and if it can do so for complete structs.
// reflect.ValueOf gives a value with which other code can do this.
func decodes(fn *types.Func) (structs, arguments bool) {
	path := fn.Pkg().Path()
	structs = !engine.IsStdlibPkg(path) || path == "flag" || strings.HasPrefix(path, "encoding/") || path == "reflect" && fn.Name() == "ValueOf"
	return structs, structs || path == "fmt" || path == "database/sql" || path == "encoding"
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
	return u.signatures[u.types.of(fn.Signature)]
}

// ownerOf returns the name of the struct type of the field at place, or nil for a variable.
func (u *packageUses) ownerOf(place any) *types.TypeName {
	key, ok := place.(engine.FieldKey)
	if !ok {
		return nil
	}
	name, _ := u.pkg.Pkg.Scope().Lookup(key.TypeName).(*types.TypeName)
	return name
}

// allocsOf returns the code that makes the objects with the field. known is false if there can be other objects: a struct, a variable, or a
// list that has the struct as a part.
func (u *packageUses) allocsOf(key engine.FieldKey) (allocs []*ssa.Alloc, known bool) {
	name := u.ownerOf(key)
	return u.allocs[name], name != nil && len(u.allocs[name]) > 0 && !u.parts[name]
}

// isEarly reports whether fn possibly runs each time before other code uses the object with the place: it makes the object, it starts the
// program or other code that runs later, or such a function calls it. A handler, or a function that a goroutine runs, is not early, except
// if the code possibly waits for this goroutine.
func (u *packageUses) isEarly(place any, fn *ssa.Function) bool {
	of := u.ownerOf(place)
	u.mu.Lock()
	defer u.mu.Unlock()
	early, ok := u.early[of]
	if !ok {
		var creators []*ssa.Function
		for _, name := range append(u.holders(of), of) {
			creators = append(creators, u.creators[name]...)
		}
		early = u.findEarly(append(creators, u.starters...))
		u.early[of] = early
	}
	return early[engine.Declared(fn)]
}

// holders returns the names of the struct types of the package that have the struct with the name as a part.
func (u *packageUses) holders(name *types.TypeName) []*types.TypeName {
	if name == nil {
		return nil
	}
	found := []*types.TypeName{name}
	for i := 0; i < len(found); i++ {
		for _, other := range u.pkg.Pkg.Scope().Names() {
			outer, ok := u.pkg.Pkg.Scope().Lookup(other).(*types.TypeName)
			if !ok || slices.Contains(found, outer) {
				continue
			}
			if partsOf(outer.Type(), func(part *types.TypeName) bool { return part == found[i] }) {
				found = append(found, outer)
			}
		}
	}
	return found[1:]
}

// partsOf reports whether is returns true for the name of the type of a value that is a part of each value of the struct or the array t.
func partsOf(t types.Type, is func(name *types.TypeName) bool) bool {
	isPart := func(t types.Type) bool {
		if named, ok := types.Unalias(t).(*types.Named); ok {
			return is(named.Origin().Obj())
		}
		return partsOf(t, is)
	}
	switch x := t.Underlying().(type) {
	case *types.Struct:
		for field := range x.Fields() {
			if isPart(field.Type()) {
				return true
			}
		}
	case *types.Array:
		return isPart(x.Elem())
	}
	return false
}

func (u *packageUses) findEarly(starts []*ssa.Function) map[*ssa.Function]bool {
	early := make(map[*ssa.Function]bool)
	var work []*ssa.Function
	add := func(fn *ssa.Function) {
		if fn = engine.Declared(fn); fn != nil && !early[fn] && len(fn.Blocks) > 0 && !servesRequest(fn) {
			early[fn] = true
			work = append(work, fn)
		}
	}
	for _, fn := range starts {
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
		waits := func() bool {
			known, ok := u.waits[fn]
			if !ok {
				known = engine.WaitsIn(blocksOf(fn))
				u.waits[fn] = known
			}
			return known
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				switch x := instr.(type) {
				case *ssa.Go:
					if waits() {
						add(engine.FuncValue(x.Call.Value))
					}
				case *ssa.MakeClosure:
					if !u.runsLater(x) || isStarted(x) && waits() {
						add(u.declaredOf(x.Fn.(*ssa.Function)))
					}
				case ssa.CallInstruction:
					common := x.Common()
					if callee := common.StaticCallee(); callee != nil && callee.Package() == u.pkg {
						add(callee)
					} else if common.IsInvoke() {
						for _, fn := range u.implementations[common.Method.Name()] {
							add(fn)
						}
					}
					for _, arg := range common.Args {
						if fn, ok := arg.(*ssa.Function); ok {
							add(fn)
						}
					}
				}
			}
		}
	}
	return early
}

// servesRequest reports whether fn, or a function around it, gets an HTTP request.
func servesRequest(fn *ssa.Function) bool {
	for ; fn != nil; fn = fn.Parent() {
		if slices.ContainsFunc(fn.Params, func(p *ssa.Parameter) bool { return isRequest(p.Type()) }) {
			return true
		}
	}
	return false
}

func blocksOf(fn *ssa.Function) map[*ssa.BasicBlock]bool {
	blocks := make(map[*ssa.BasicBlock]bool, len(fn.Blocks))
	for _, b := range fn.Blocks {
		blocks[b] = true
	}
	return blocks
}

// declaredOf returns the method for the wrapper that the compiler makes for a method value, or fn.
func (u *packageUses) declaredOf(fn *ssa.Function) *ssa.Function {
	if method, ok := fn.Object().(*types.Func); ok && fn.Synthetic != "" {
		if declared := u.pkg.Prog.FuncValue(method); declared != nil {
			return declared
		}
	}
	return fn
}

func isStarted(closure *ssa.MakeClosure) bool {
	return slices.ContainsFunc(*closure.Referrers(), func(ref ssa.Instruction) bool {
		start, ok := ref.(*ssa.Go)
		return ok && start.Call.Value == ssa.Value(closure)
	})
}

// runsLater reports whether a goroutine runs the closure, or whether a function of a different package gets it. Such a function possibly
// keeps it, as http.HandleFunc and time.AfterFunc do. Those of package sync run it.
func (u *packageUses) runsLater(closure *ssa.MakeClosure) bool {
	return isStarted(closure) || slices.ContainsFunc(*closure.Referrers(), func(ref ssa.Instruction) bool {
		call, ok := ref.(ssa.CallInstruction)
		return ok && call.Common().Value != ssa.Value(closure) && u.isForeign(call.Common())
	})
}

// isForeign reports whether the call runs a function of a different package that possibly keeps its arguments.
func (u *packageUses) isForeign(call *ssa.CallCommon) bool {
	named := engine.CalleeOf(call)
	return named != nil && named.Pkg() != nil && named.Pkg() != u.pkg.Pkg && named.Pkg().Path() != "sync"
}

// startsCode reports whether instr starts code that runs later: a goroutine, a handler, or a timer.
func (u *packageUses) startsCode(instr ssa.Instruction) bool {
	switch x := instr.(type) {
	case *ssa.Go:
		return true
	case *ssa.Call:
		return u.isForeign(&x.Call) && slices.ContainsFunc(x.Call.Args, func(arg ssa.Value) bool {
			if boxed, ok := arg.(*ssa.MakeInterface); ok {
				if set := types.NewMethodSet(boxed.X.Type()); set.Lookup(nil, "ServeHTTP") != nil {
					return true
				}
			}
			return engine.FuncValue(engine.Origin(arg)) != nil
		})
	}
	return false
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
