package outcome

import (
	"go/constant"
	"go/token"
	"go/types"
	"reflect"
	"slices"
	"strings"
	"sync"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file tells which conditions the client of a server decides: those about a part of the request, such as the method, the path, a
// header, or a field of the JSON body. A client can send each value, so a run exists for each result:
//
//	if r.Method == http.MethodPost {
//		s.count++
//	}
//
// The user of a program decides its environment variables in the same way.
//
// Other code can limit the requests before the function gets them: a caller that examines the same part, or a router with a pattern such
// as "POST /count". A condition about this part is then open.

const (
	partMethod = "Method"
	partPath   = "URL.Path"
	partLength = "ContentLength"

	partBody = "Body " // with the path of a field
	partEnv  = "Env "  // with the name of an environment variable; it has no request
)

// requestOf returns the parameter of fn that has the request of a server. It is nil if fn is no request handler, or if it can change the
// request.
func requestOf(fn *ssa.Function) *ssa.Parameter {
	var request *ssa.Parameter
	writes := false
	for _, p := range fn.Params {
		switch {
		case engine.TypeIs(p.Type(), "*net/http.Request"):
			request = p
		case engine.TypeIs(p.Type(), "net/http.ResponseWriter"):
			writes = true
		}
	}
	if request == nil || !writes || changesRequest(fn) {
		return nil
	}
	return request
}

// changesRequest reports whether fn stores to a request, or gives the address of one of its parts to other code.
func changesRequest(fn *ssa.Function) bool {
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.FieldAddr:
			field, ok := engine.FieldVar(x)
			isPart := engine.TypeIs(x.X.Type(), "*net/url.URL") ||
				engine.TypeIs(x.X.Type(), "*net/http.Request") && (!ok || field.Name() != "Body" && field.Name() != "Form" && field.Name() != "PostForm")
			return isPart && !engine.OnlyLoads(x)
		case *ssa.MapUpdate:
			return engine.TypeIs(x.Map.Type(), "net/http.Header") || engine.TypeIs(x.Map.Type(), "net/url.Values")
		case *ssa.Call:
			return engine.SSAFuncIs(x.Call.StaticCallee(), "(net/http.Header).Set", "(net/http.Header).Del", "(net/http.Header).Add") &&
				fieldOf(x.Call.Args[0], "*net/http.Request", "Header") != nil
		}
		return false
	}) || slices.ContainsFunc(fn.AnonFuncs, changesRequest)
}

// fieldOf returns the object of which v is the field with the name, or nil. typ is the type of the object.
func fieldOf(v ssa.Value, typ, name string) ssa.Value {
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return nil
	}
	field, ok := load.X.(*ssa.FieldAddr)
	if !ok || !engine.TypeIs(field.X.Type(), typ) {
		return nil
	}
	if variable, ok := engine.FieldVar(field); !ok || variable.Name() != name {
		return nil
	}
	return field.X
}

// partOf returns the name of the part of the HTTP request that v is, and the request. The name is "" if v is something else.
func partOf(v ssa.Value) (name string, request ssa.Value) {
	switch x := v.(type) {
	case *ssa.UnOp:
		for _, name := range []string{partMethod, partLength} {
			if r := fieldOf(x, "*net/http.Request", name); r != nil {
				return name, r
			}
		}
		if path, r := decodedField(x); r != nil {
			return partBody + path, r
		}
		if url := fieldOf(x, "*net/url.URL", "Path"); url != nil {
			if r := fieldOf(url, "*net/http.Request", "URL"); r != nil {
				return partPath, r
			}
		}
	case *ssa.Extract:
		call, ok := x.Tuple.(*ssa.Call)
		if !ok {
			return "", nil
		}
		callee := call.Call.StaticCallee()
		switch {
		case engine.SSAFuncIs(callee, "(*net/http.Request).BasicAuth") && x.Index == 2:
			return "BasicAuth", call.Call.Args[0]
		case engine.SSAFuncIs(callee, "(*net/http.Request).Cookie") && x.Index == 1:
			if key, ok := constantString(call.Call.Args[1]); ok {
				return "Cookie " + key, call.Call.Args[0]
			}
		}
	case *ssa.Call:
		callee, args := x.Call.StaticCallee(), x.Call.Args
		if isEnv(x) {
			if key, ok := constantString(args[0]); ok {
				return partEnv + key, nil
			}
		}
		if callee == nil || len(args) != 2 {
			return "", nil
		}
		key, ok := constantString(args[1])
		if !ok {
			return "", nil
		}
		switch {
		case engine.SSAFuncIs(callee, "(*net/http.Request).FormValue", "(*net/http.Request).PostFormValue"):
			return "Form " + key, args[0]
		case engine.SSAFuncIs(callee, "(net/http.Header).Get"):
			if r := fieldOf(args[0], "*net/http.Request", "Header"); r != nil {
				return "Header " + strings.ToLower(key), r
			}
		case engine.SSAFuncIs(callee, "(net/url.Values).Get"):
			query, ok := args[0].(*ssa.Call)
			if !ok || !engine.SSAFuncIs(query.Call.StaticCallee(), "(*net/url.URL).Query") {
				return "", nil
			}
			if r := fieldOf(query.Call.Args[0], "*net/http.Request", "URL"); r != nil {
				return "Form " + key, r // FormValue also gives the values of the query
			}
		}
	}
	return "", nil
}

// isEnv reports whether v is the value of an environment variable.
func isEnv(v ssa.Value) bool {
	call, ok := v.(*ssa.Call)
	return ok && engine.SSAFuncIs(call.Call.StaticCallee(), "os.Getenv")
}

// decodedField returns the path of the field that load reads, and the request, if the field is in a local variable that gets its value only
// from the JSON body of the request, as in
//
//	err := json.NewDecoder(r.Body).Decode(&order)
//
// The type of the field is a text, a number, or a bool, and no type on the path has its own decoder. Thus the client can send each value.
func decodedField(load *ssa.UnOp) (path string, request ssa.Value) {
	if basic, ok := load.Type().Underlying().(*types.Basic); load.Op != token.MUL || !ok || basic.Info()&(types.IsString|types.IsInteger|types.IsBoolean) == 0 ||
		hasDecoder(load.Type()) {
		return "", nil
	}
	addr := load.X
	for {
		field, ok := addr.(*ssa.FieldAddr)
		if !ok {
			break
		}
		owner := engine.Deref(field.X.Type())
		record, ok := owner.Underlying().(*types.Struct)
		if !ok || hasDecoder(owner) || !isDecoded(record, field.Field) {
			return "", nil
		}
		path = "." + record.Field(field.Field).Name() + path
		addr = field.X
	}
	variable, ok := addr.(*ssa.Alloc)
	if !ok || path == "" {
		return "", nil
	}
	var decode *ssa.Call
	for _, ref := range *variable.Referrers() {
		if engine.OnlyLoads(ref) {
			continue
		}
		target, ok := ref.(*ssa.MakeInterface)
		if !ok || len(*target.Referrers()) != 1 || decode != nil {
			return "", nil
		}
		if decode, ok = (*target.Referrers())[0].(*ssa.Call); !ok {
			return "", nil
		}
	}
	if decode == nil || !engine.Dominates(decode, load) {
		return "", nil
	}
	if request = decodedRequest(decode); request == nil || engine.AnyInstr(load.Parent(), func(instr ssa.Instruction) bool {
		// A second variable from the same body has the same data. A new body has different data.
		switch x := instr.(type) {
		case *ssa.Call:
			return x != decode && decodedRequest(x) != nil
		case *ssa.Store:
			field, ok := x.Addr.(*ssa.FieldAddr)
			return ok && engine.TypeIs(field.X.Type(), "*net/http.Request") && bodyIn(x.Val) == nil
		}
		return false
	}) {
		return "", nil
	}
	return path, request
}

// hasDecoder reports whether the type t decides how it gets a value from JSON.
func hasDecoder(t types.Type) bool {
	for _, name := range []string{"UnmarshalJSON", "UnmarshalText"} {
		if method, _, _ := types.LookupFieldOrMethod(t, true, nil, name); method != nil {
			return true
		}
	}
	return false
}

// isDecoded reports whether the field i of a struct gets a value from JSON, and no other field gets the same one.
func isDecoded(record *types.Struct, i int) bool {
	field := record.Field(i)
	name, _, _ := strings.Cut(reflect.StructTag(record.Tag(i)).Get("json"), ",")
	return field.Exported() && !field.Anonymous() && name != "-"
}

// decodedRequest returns the request whose JSON body call decodes, or nil.
func decodedRequest(call *ssa.Call) ssa.Value {
	switch callee := call.Call.StaticCallee(); {
	case engine.SSAFuncIs(callee, "encoding/json.Unmarshal"):
		if data, ok := engine.Origin(call.Call.Args[0]).(*ssa.Extract); ok && data.Index == 0 {
			if read, ok := data.Tuple.(*ssa.Call); ok && engine.SSAFuncIs(read.Call.StaticCallee(), "io.ReadAll", "io/ioutil.ReadAll") {
				return bodyIn(read.Call.Args[0])
			}
		}
	case engine.SSAFuncIs(callee, "(*encoding/json.Decoder).Decode"):
		if decoder, ok := engine.Origin(call.Call.Args[0]).(*ssa.Call); ok && engine.SSAFuncIs(decoder.Call.StaticCallee(), "encoding/json.NewDecoder") {
			return bodyIn(decoder.Call.Args[0])
		}
	}
	return nil
}

// bodyIn returns the request whose body the reader v reads, possibly with a limit, or nil.
func bodyIn(v ssa.Value) ssa.Value {
	switch x := engine.Origin(v).(type) {
	case *ssa.ChangeInterface:
		return bodyIn(x.X)
	case *ssa.Call:
		if engine.SSAFuncIs(x.Call.StaticCallee(), "net/http.MaxBytesReader") {
			return bodyIn(x.Call.Args[1])
		}
		if engine.SSAFuncIs(x.Call.StaticCallee(), "io.LimitReader") {
			return bodyIn(x.Call.Args[0])
		}
	case *ssa.UnOp:
		return fieldOf(x, "*net/http.Request", "Body")
	}
	return nil
}

// constantString returns the text of v, if v is a constant text.
func constantString(v ssa.Value) (string, bool) {
	k, ok := v.(*ssa.Const)
	if !ok || k.Value == nil || k.Value.Kind() != constant.String {
		return "", false
	}
	return constant.StringVal(k.Value), true
}

// requestPart returns the key of the term for v, if v is a part of the request that the function gets. Each use of one part then has the
// same term.
func (d *draft) requestPart(v ssa.Value) (termKey, bool) {
	if d.request == nil && !isEnv(v) {
		return termKey{}, false // the usual case
	}
	name, from := partOf(v)
	if from == nil {
		return termKey{op: opRequest, s: name}, name != ""
	}
	if !isCopy(from, d.request, make(map[ssa.Value]bool)) {
		return termKey{}, false
	}
	return termKey{op: opRequest, a: d.termOf(termKey{op: opValue, v: d.request}, nil), s: name}, true
}

// isCopy reports whether v is always the request, or a copy with a different context. seen has the values that the caller already examines.
func isCopy(v ssa.Value, request *ssa.Parameter, seen map[ssa.Value]bool) bool {
	if v == request || seen[v] {
		return true
	}
	seen[v] = true
	isOne := func(v ssa.Value) bool { return isCopy(v, request, seen) }
	switch x := v.(type) {
	case *ssa.Call:
		return engine.SSAFuncIs(x.Call.StaticCallee(), "(*net/http.Request).WithContext", "(*net/http.Request).Clone") && isOne(x.Call.Args[0])
	case *ssa.Phi:
		return every(x.Edges, isOne)
	case *ssa.UnOp:
		variable, ok := x.X.(*ssa.Alloc)
		if !ok || x.Op != token.MUL {
			return false
		}
		values, known := valuesOf(variable)
		return known && len(values) > 0 && every(values, isOne)
	}
	return false
}

// isRequest reports whether t is the request that the function gets.
func (m *memory) isRequest(t int) bool {
	key := m.terms[t].key
	return m.request != nil && key.op == opValue && key.v == m.request
}

// usesRequest reports whether the code calculates the term t from the complete request, and not only from its known parts.
func (d *draft) usesRequest(t int) bool {
	uses := false
	d.visitRequest(t, func(part int) { uses = uses || d.terms[part].key.op != opRequest })
	return uses
}

// visitRequest calls visit for each term of a part of the request from which the code calculates t, and for the complete request.
func (d *draft) visitRequest(t int, visit func(part int)) {
	seen := make(map[ssa.Value]bool)
	var term func(t int)
	var value func(v ssa.Value)
	value = func(v ssa.Value) {
		if seen[v] {
			return
		}
		seen[v] = true
		if at := d.term(v); d.terms[at].key.op == opRequest || d.isRequest(at) {
			visit(at)
			return
		}
		for _, leaf := range operandsOf(v) {
			value(leaf)
		}
	}
	term = func(t int) {
		key := d.terms[t].key
		if key.op == opRequest || d.isRequest(t) {
			visit(t)
			return
		}
		if key.a != 0 {
			term(key.a)
		}
		if key.b != 0 {
			term(key.b)
		}
		if key.v != nil {
			value(key.v)
		}
	}
	term(t)
}

// operandsOf returns the values from which the instruction v calculates its value.
func operandsOf(v ssa.Value) []ssa.Value {
	instr, ok := v.(ssa.Instruction)
	if _, isPhi := v.(*ssa.Phi); !ok || isPhi {
		return nil
	}
	var values []ssa.Value
	var buf [8]*ssa.Value
	for _, op := range instr.Operands(buf[:0]) {
		if *op != nil {
			values = append(values, *op)
		}
	}
	return values
}

// isAboutRequest reports whether the client decides the question q, so that each answer is possible.
func (d *draft) isAboutRequest(q question) bool {
	if d.outcomes == nil {
		return false
	}
	key := d.terms[q.about].key
	part, compared := q.about, "" // the constant text that the question compares with the part
	switch key.op {
	case opRequest:
		switch q.ask {
		case asksEqual:
			if text := d.terms[q.text].value; text == nil || text.Kind() != constant.String || !canSend(key.s, constant.StringVal(text)) {
				return false
			} else {
				compared = constant.StringVal(text)
			}
		case asksNumber:
			sent := d.numbers(part)
			if key.s == partLength {
				sent = sent.and(numbers{{-1, 1 << 40}}) // -1 is for a body without a known length
			}
			if len(sent.and(q.nums)) == 0 || len(sent.and(q.nums.others())) == 0 {
				return false
			}
		}
	case opLen:
		part = key.a
		sent := numbers{{0, 1 << 10}}
		if len(sent.and(q.nums)) == 0 || len(sent.and(q.nums.others())) == 0 || q.ask != asksNumber || d.isExaminedPart(part) || !d.canBeEmpty(part) {
			return false
		}
	case opEqual:
		// The client can know the other value, such as a password. A path or a method can have only some values.
		part = key.a
		other := key.b
		if d.terms[part].key.op != opRequest {
			part, other = other, part
		}
		asks := false
		d.visitRequest(other, func(int) { asks = true })
		if asks || d.isExaminedPart(part) || !d.canBeEmpty(part) {
			return false
		}
	case opAnswer:
		call, ok := key.v.(*ssa.Call)
		if !ok || !engine.SSAFuncIs(call.Call.StaticCallee(), "strings.HasPrefix", "strings.HasSuffix", "strings.Contains", "strings.EqualFold") {
			return false
		}
		text, ok := constantString(call.Call.Args[1])
		part = d.term(call.Call.Args[0])
		// Each path starts with a slash.
		if !ok || text == "" || text == "/" && call.Call.StaticCallee().Name() != "HasSuffix" || d.isExaminedPart(part) {
			return false
		}
		if call.Call.StaticCallee().Name() != "HasSuffix" && call.Call.StaticCallee().Name() != "Contains" {
			compared = text
		}
	default:
		return false
	}
	if d.terms[part].key.op != opRequest || d.isExaminedPart(part) && key.op != opRequest {
		return false
	}
	name := d.terms[part].key.s
	if strings.HasPrefix(name, partEnv) {
		return d.outcomes.isUserOf(name)
	}
	return !d.outcomes.restricts(d.request.Parent(), name, compared)
}

// canSend reports whether a client can send a request in which the part with the name has the value text.
func canSend(name, text string) bool {
	switch name {
	case partMethod:
		return text != "" && !strings.ContainsAny(text, " \t\r\n/")
	case partPath:
		return strings.HasPrefix(text, "/")
	}
	return !strings.ContainsAny(text, "\r\n\x00")
}

// canBeEmpty reports whether the part t of the request can be each text, also the empty one.
func (d *draft) canBeEmpty(t int) bool {
	key := d.terms[t].key
	return key.op == opRequest && slices.ContainsFunc([]string{"Form ", "Header ", partBody, partEnv}, func(kind string) bool { return strings.HasPrefix(key.s, kind) })
}

// isExaminedPart reports whether an earlier condition of the way examined the part t of the request.
func (d *draft) isExaminedPart(t int) bool {
	if f, ok := d.facts.get(t); ok && !f.empty() {
		return true
	}
	for other := range d.facts.all() {
		if key := d.terms[other].key; key.a == t || key.b == t {
			return true
		}
	}
	return false
}

// routes knows how the package gives request handlers to a router. It is empty before the first use.
type routes struct {
	once  sync.Once
	index map[*ssa.Function][]route
	paths map[string]bool // the paths of all the patterns
}

// route is one call that gives a handler to other code.
type route struct {
	method bool   // the router selects the requests by the method
	path   string // the path of the pattern, or "" if the code selects no path
	// around is the function of the package that gets the handler, such as middleware, or nil.
	around *ssa.Function
}

// allows reports whether the router can give the handler requests for which the question about the part has each answer. text is the text
// that the question compares with the part, or "".
func (to route) allows(part, text string) bool {
	if to.around != nil && (examines(to.around, part) || slices.ContainsFunc(to.around.AnonFuncs, func(fn *ssa.Function) bool { return examines(fn, part) })) {
		return false
	}
	switch part {
	case partMethod:
		return !to.method
	case partPath:
		return to.path == "" || to.path == "/" || strings.HasSuffix(to.path, "/") && strings.HasPrefix(text, to.path) && text != to.path
	}
	return true
}

// maxCallers is the number of functions before a handler that restricts examines.
const maxCallers = 32

// restricts reports whether code before fn possibly examined the part with the name of each request that fn gets, and thus decided a
// question that compares the part with text.
func (r *Results) restricts(fn *ssa.Function, part, text string) bool {
	r.routes.once.Do(r.findRoutes)
	isOther := part == partPath && r.routes.paths[text] // the router possibly gives this path to a different handler
	seen := map[*ssa.Function]bool{fn: true}
	for work := []*ssa.Function{fn}; len(work) > 0; {
		fn, work = work[0], work[1:]
		routes := r.routes.index[engine.Declared(fn)]
		if slices.ContainsFunc(routes, func(to route) bool { return !to.allows(part, text) }) {
			return true
		}
		isOther = isOther && !slices.ContainsFunc(routes, func(to route) bool { return to.path == text })
		calls, _ := r.prog.CallsOf(fn)
		for _, call := range calls {
			caller := call.Parent()
			if seen[caller] {
				continue
			}
			if len(seen) == maxCallers || examines(caller, part) {
				return true
			}
			seen[caller] = true
			work = append(work, caller)
		}
	}
	return isOther
}

// isUserOf reports whether only one place of a program reads the environment variable with the name of the part, and no code changes the
// environment. A different place possibly ends the program for some values.
func (r *Results) isUserOf(part string) bool {
	if r.pass.Pkg.Name() != "main" {
		return false
	}
	reads := 0
	for _, fn := range r.prog.Funcs {
		if engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			call, ok := instr.(*ssa.Call)
			if !ok {
				return false
			}
			if name, _ := partOf(call); name == part {
				reads++
			}
			callee := call.Call.StaticCallee()
			if engine.SSAFuncIs(callee, "os.Setenv", "os.Unsetenv") {
				key, ok := constantString(call.Call.Args[0])
				return !ok || partEnv+key == part
			}
			return engine.SSAFuncIs(callee, "os.Clearenv")
		}) {
			return false
		}
	}
	return reads == 1
}

// examines reports whether fn uses the part of a request with the name. A function that uses the body possibly examines each field of it.
func examines(fn *ssa.Function, part string) bool {
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		v, ok := instr.(ssa.Value)
		if !ok {
			return false
		}
		if load, ok := v.(*ssa.UnOp); ok && strings.HasPrefix(part, partBody) && fieldOf(load, "*net/http.Request", "Body") != nil {
			return true
		}
		name, _ := partOf(v)
		return name == part
	})
}

// findRoutes looks for the calls that get a handler, such as mux.HandleFunc("POST /count", s.count). The methods of http.ServeMux select
// the method only if the pattern has one, and a pattern that ends with a slash has many paths. A different router possibly also selects the
// method.
func (r *Results) findRoutes() {
	r.routes.index, r.routes.paths = make(map[*ssa.Function][]route), make(map[string]bool)
	for _, fn := range r.prog.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if call, ok := instr.(ssa.CallInstruction); ok {
					r.addRoute(call)
				}
			}
		}
	}
}

func (r *Results) addRoute(call ssa.CallInstruction) {
	args := call.Common().Args
	if !slices.ContainsFunc(args, func(arg ssa.Value) bool { return isFunction(arg.Type()) || hasServeHTTP(arg.Type()) }) {
		return
	}
	var to route
	callee, named := call.Common().StaticCallee(), engine.CalleeOf(call.Common())
	if callee != nil && len(callee.Blocks) > 0 {
		to.around = callee
	}
	isMux := named != nil && (named.Name() == "HandleFunc" || named.Name() == "Handle")
	isPrefix := engine.SSAFuncIs(callee, "net/http.StripPrefix")
	if !isMux && !isPrefix && named != nil && named.Pkg() != nil && named.Pkg().Path() == "net/http" {
		return // such as TimeoutHandler, which does not examine the request
	}
	for _, arg := range args {
		pattern, ok := constantString(arg)
		method, path, hasMethod := strings.Cut(pattern, " ")
		if !hasMethod {
			path = method
		}
		if !ok || to.path != "" || !strings.Contains(path, "/") {
			continue
		}
		to.method, to.path = hasMethod, path
		r.routes.paths[path] = true
		if to.around == nil && !isPrefix {
			result, _ := call.(*ssa.Call) // a router can have more conditions, as in Handle("/count", h).Methods("POST")
			to.method = hasMethod || !isMux || result != nil && len(*result.Referrers()) > 0
		}
	}
	for _, arg := range args {
		r.handlersOf(arg, 0, func(fn *ssa.Function) {
			fn = engine.Declared(fn)
			r.routes.index[fn] = append(r.routes.index[fn], to)
		})
	}
}

func hasServeHTTP(t types.Type) bool {
	method, _, _ := types.LookupFieldOrMethod(t, false, nil, "ServeHTTP")
	return method != nil
}

// maxWrappers is the number of functions around a handler, such as middleware, that handlersOf follows.
const maxWrappers = 4

// handlersOf calls visit for each request handler that v can run: v itself, and the handlers that functions such as logged(h) get.
func (r *Results) handlersOf(v ssa.Value, depth int, visit func(*ssa.Function)) {
	if depth > maxWrappers {
		return
	}
	switch x := engine.Origin(v).(type) {
	case *ssa.Function:
		if x.Synthetic != "" { // of a method value
			if method, ok := x.Object().(*types.Func); ok {
				if declared := r.prog.SSA.Pkg.Prog.FuncValue(method); declared != nil {
					x = declared
				}
			}
		}
		if len(x.Blocks) > 0 {
			visit(x)
		}
	case *ssa.MakeClosure:
		r.handlersOf(x.Fn, depth, visit)
		for _, bound := range x.Bindings {
			if isFunction(engine.Deref(bound.Type())) {
				r.handlersOf(bound, depth+1, visit)
			}
		}
	case *ssa.MakeInterface:
		if isFunction(x.X.Type()) {
			r.handlersOf(x.X, depth, visit)
		} else if sel := r.prog.SSA.Pkg.Prog.MethodSets.MethodSet(x.X.Type()).Lookup(nil, "ServeHTTP"); sel != nil {
			if method, ok := sel.Obj().(*types.Func); ok {
				if fn := r.prog.SSA.Pkg.Prog.FuncValue(method.Origin()); fn != nil && len(fn.Blocks) > 0 {
					visit(fn)
				}
			}
		}
	case *ssa.Call:
		for _, arg := range x.Call.Args {
			r.handlersOf(arg, depth+1, visit)
		}
		if callee := x.Call.StaticCallee(); callee != nil {
			for _, literal := range callee.AnonFuncs {
				visit(literal)
			}
		}
	}
}

func isFunction(t types.Type) bool {
	_, ok := t.Underlying().(*types.Signature)
	return ok
}
