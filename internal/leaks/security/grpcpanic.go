package security

import (
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
)

// messageKey is the key of the fields of a message in facts.ServerPanics. The other keys are those of the metadata.
const messageKey = "message"

var grpcPanics = panicFramework{
	name:     "gRPC",
	path:     "google.golang.org/grpc",
	starts:   engine.NewFuncSet(map[string]string{"(*google.golang.org/grpc.Server)": "Serve"}),
	recovers: inspect.NameWords{Contains: inspect.Words("recovery sentrygrpc sentry-go/grpc")},
	examines: map[string]inspect.NameWords{
		messageKey: {Contains: inspect.Words("protovalidate grpc-middleware/validator interceptors/validator")},
	},
	canGuard: isInterceptor,
	visit:    visitGRPC,
}

var (
	readsMetadata  = engine.NewFuncSet(map[string]string{"google.golang.org/grpc/metadata": "FromIncomingContext"})
	readsMetaEntry = engine.NewFuncSet(map[string]string{"google.golang.org/grpc/metadata": "ValueFromIncomingContext"})
	getsMetaEntry  = engine.NewFuncSet(map[string]string{"(google.golang.org/grpc/metadata.MD)": "Get"})
)

// alwaysSent has the keys of the metadata that each client sends. The names of the others of this kind start with ":".
var alwaysSent = inspect.Words("content-type user-agent")

// isInterceptor reports whether fn gets the handler that it must call.
func isInterceptor(fn *ssa.Function) bool {
	return slices.ContainsFunc(fn.Params, func(param *ssa.Parameter) bool {
		return inspect.TypeIs(param.Type(), "google.golang.org/grpc.UnaryHandler", "google.golang.org/grpc.StreamHandler")
	})
}

// requestMessage returns the parameter for the message of a request, if fn is a method of a gRPC server.
func requestMessage(fn *ssa.Function) *ssa.Parameter {
	for i, param := range fn.Params[:max(len(fn.Params)-1, 0)] {
		if inspect.HandlerPart(param) == inspect.RequestCtx {
			return fn.Params[i+1]
		}
	}
	return nil
}

// visitGRPC also examines the metadata in functions that are not handlers, because a handler or an interceptor often gets it
// from a helper.
func visitGRPC(pass *analysis.Pass, fn *ssa.Function, add func(pos token.Pos, cause, key string), examined func(key string)) {
	request := requestMessage(fn)
	var missing []string // the fields that can have no value; one place for each of them is sufficient
	addField := func(value ssa.Value, at ssa.Instruction) {
		path := fieldPath(value, request)
		isMissing := slices.ContainsFunc(missing, func(field string) bool { return path == field || strings.HasPrefix(path, field+".") })
		if path != "" && !isMissing && !examinesField(pass, fn, request, path, at) {
			missing = append(missing, path)
			add(at.Pos(), "the message has no value for the field "+path, messageKey)
		}
	}
	engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		if v, ok := instr.(ssa.Value); ok && request == nil { // an interceptor, or its helper
			if key := metadataKey(v); key != "" && examinesMetadata(pass, fn, key, nil) {
				examined(key)
			}
		}
		switch x := instr.(type) {
		case *ssa.IndexAddr:
			key := metadataKey(x.X)
			if _, isConst := inspect.IntConst(x.Index); isConst && key != "" && !strings.HasPrefix(key, ":") && !slices.Contains(alwaysSent, key) && !examinesMetadata(pass, fn, key, x) {
				add(x.Pos(), "the metadata of the request has no value for "+key, key)
			}
		case *ssa.FieldAddr:
			if request != nil {
				addField(x.X, x)
			}
		case *ssa.UnOp:
			if request != nil && x.Op == token.MUL {
				if ptr, ok := x.X.Type().Underlying().(*types.Pointer); ok {
					if _, isBasic := ptr.Elem().Underlying().(*types.Basic); isBasic {
						addField(x.X, x) // an optional field, as in *req.Limit
					}
				}
			}
		}
		return false
	})
}

// metadataKey returns the key in small letters, if v has the values for a key in the metadata of a request.
func metadataKey(v ssa.Value) string {
	v = engine.Origin(v)
	if result, ok := v.(*ssa.Extract); ok && result.Index == 0 {
		v = result.Tuple
	}
	switch x := v.(type) {
	case *ssa.Lookup:
		if key, ok := inspect.StringConst(x.Index); ok && isMetadata(x.X) {
			return strings.ToLower(key)
		}
	case *ssa.Call:
		callee := engine.CalleeOf(&x.Call)
		if readsMetaEntry.HasFunc(callee) || getsMetaEntry.HasFunc(callee) && isMetadata(x.Call.Args[0]) {
			return strings.ToLower(inspect.ConstantKey(x))
		}
	}
	return ""
}

// isMetadata reports whether v is the metadata of a request, and not that of a reply.
func isMetadata(v ssa.Value) bool {
	result, ok := engine.Origin(v).(*ssa.Extract)
	if !ok {
		return false
	}
	call, ok := result.Tuple.(*ssa.Call)
	return ok && readsMetadata.HasFunc(engine.CalleeOf(&call.Call))
}

// examinesMetadata reports whether fn possibly examines if the metadata has values for the key, before the instruction at. If
// at is nil, each place in fn is sufficient.
func examinesMetadata(pass *analysis.Pass, fn *ssa.Function, key string, at ssa.Instruction) bool {
	isEntry := func(v ssa.Value) bool { return metadataKey(v) == key }
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		if at != nil && !inspect.CanFollow(instr, at) {
			return false
		}
		switch x := instr.(type) {
		case *ssa.Lookup:
			return x.CommaOk && isEntry(x)
		case *ssa.BinOp:
			return isEntry(x.X) || isEntry(x.Y)
		case *ssa.Call:
			args := inspect.ArgsOf(&x.Call)
			return (inspect.IsBuiltin(&x.Call, "len") || inspect.CanRefuse(x)) && slices.ContainsFunc(args, isEntry) ||
				possiblyValidates(pass, x) && slices.ContainsFunc(args, isMetadata)
		}
		return false
	})
}

// possiblyValidates reports whether call can tell its caller that a value is not correct. For a function of the program,
// each result can do this, such as a list of errors.
func possiblyValidates(pass *analysis.Pass, call *ssa.Call) bool {
	callee := engine.CalleeOf(&call.Call)
	if callee == nil || callee.Pkg() == nil || !inspect.InModule(pass, callee.Pkg()) {
		return inspect.CanRefuse(call) && !getsMetaEntry.HasFunc(callee)
	}
	return call.Call.Signature().Results().Len() > 0 && !strings.HasPrefix(callee.Name(), "Get")
}

// fieldPath returns the names of the fields that lead from the message request to the pointer v, with dots between them. It
// returns "" if v does not come from request, or if v is not a field that a client can omit.
func fieldPath(v ssa.Value, request *ssa.Parameter) string {
	if _, ok := v.Type().Underlying().(*types.Pointer); !ok {
		return ""
	}
	var names []string
	for range engine.MaxSteps {
		v = engine.Origin(v)
		if v == ssa.Value(request) {
			return strings.Join(names, ".")
		}
		switch x := v.(type) {
		case *ssa.UnOp:
			address, ok := x.X.(*ssa.FieldAddr)
			if !ok {
				return ""
			}
			field, ok := engine.FieldVar(address)
			if !ok {
				return ""
			}
			names, v = slices.Insert(names, 0, field.Name()), address.X
		case *ssa.Call: // a method such as req.GetUser
			callee := engine.CalleeOf(&x.Call)
			if callee == nil || len(x.Call.Args) != 1 || callee.Signature().Recv() == nil {
				return ""
			}
			name, ok := strings.CutPrefix(callee.Name(), "Get")
			if field, _, _ := types.LookupFieldOrMethod(x.Call.Args[0].Type(), true, callee.Pkg(), name); !ok || !isField(field) {
				return ""
			}
			names, v = slices.Insert(names, 0, name), x.Call.Args[0]
		default:
			return ""
		}
	}
	return ""
}

func isField(object types.Object) bool {
	field, ok := object.(*types.Var)
	return ok && field.IsField()
}

// examinesField reports whether fn possibly examines if the field path of request has a value before the instruction at.
func examinesField(pass *analysis.Pass, fn *ssa.Function, request *ssa.Parameter, path string, at ssa.Instruction) bool {
	// has reports whether v is the message, the field, or a message that has the field.
	has := func(v ssa.Value) bool {
		v = inspect.MadeFrom(v)
		if engine.Origin(v) == ssa.Value(request) {
			return true
		}
		name := fieldPath(v, request)
		return name != "" && (name == path || strings.HasPrefix(path, name+"."))
	}
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		if !inspect.CanFollow(instr, at) {
			return false
		}
		switch x := instr.(type) {
		case *ssa.BinOp:
			return fieldPath(x.X, request) == path || fieldPath(x.Y, request) == path
		case *ssa.Store:
			address, ok := x.Addr.(*ssa.FieldAddr)
			if !ok {
				return false
			}
			field, ok := engine.FieldVar(address)
			owner := fieldPath(address.X, request)
			return ok && (owner != "" || engine.Origin(address.X) == ssa.Value(request)) && strings.TrimPrefix(owner+"."+field.Name(), ".") == path
		case *ssa.Call:
			return possiblyValidates(pass, x) && slices.ContainsFunc(inspect.ArgsOf(&x.Call), has)
		}
		return false
	})
}
