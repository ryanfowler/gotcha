package misuse

import (
	"go/token"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// getsURL matches the functions that send a request to the URL in an argument.
	getsURL = engine.NewFuncSet(map[string]string{
		"net/http":           "Get Head Post PostForm NewRequest NewRequestWithContext",
		"(*net/http.Client)": "Get Head Post PostForm",
	})
	// connects matches the functions that get a network and then an address.
	connects = engine.NewFuncSet(map[string]string{
		"net":                               "Dial DialTimeout Listen",
		"crypto/tls":                        "Dial Listen",
		"(*net.Dialer) (*net.ListenConfig)": "Dial DialContext Listen",
	})
	// connectsGRPC matches the functions of gRPC that get an address.
	connectsGRPC = engine.NewFuncSet(map[string]string{"google.golang.org/grpc": "Dial DialContext NewClient"})
	// serves matches the functions that get an address on which they listen.
	serves = engine.NewFuncSet(map[string]string{
		"net/http github.com/valyala/fasthttp (*github.com/valyala/fasthttp.Server)": "ListenAndServe ListenAndServeTLS",
		"(*github.com/gin-gonic/gin.Engine)":                                         "Run RunTLS",
		"(*github.com/labstack/echo/v*.Echo)":                                        "Start StartTLS",
		"(*github.com/gofiber/fiber/v2.App)":                                         "Listen ListenTLS",
	})
	// startsServer matches the methods that use the field Addr of their receiver.
	startsServer = engine.NewFuncSet(map[string]string{"(*net/http.Server)": "ListenAndServe ListenAndServeTLS"})

	// webSchemes has the schemes that are common in a wrong address.
	webSchemes = inspect.Words("http https ws wss tcp udp")
	// publicDomains has the last parts of common names of hosts.
	publicDomains = inspect.Words("com org net io dev app")
)

// startsWithHost reports whether url starts with the name of a host, and not with a scheme.
func startsWithHost(url string) bool {
	host := url
	if i := strings.IndexAny(url, ":/"); i >= 0 {
		host = url[:i]
	}
	i := strings.LastIndexByte(host, '.')
	return isLocalHost(host) || i > 0 && slices.Contains(publicDomains, host[i+1:]) &&
		!slices.ContainsFunc(strings.Split(host[:i], "."), func(part string) bool { return !inspect.MadeOf(part, inspect.LowerLetters+inspect.Digits+"-") })
}

// startsWithLocalPort reports whether url starts with a host such as localhost or 10.0.0.1, and then a colon.
func startsWithLocalPort(url string) bool {
	host, _, ok := strings.Cut(url, ":")
	return ok && isLocalHost(host)
}

// isLocalHost reports whether host is localhost or an IP address.
func isLocalHost(host string) bool {
	parts := strings.Split(host, ".")
	return host == "localhost" || len(parts) == 4 &&
		!slices.ContainsFunc(parts, func(part string) bool { return !inspect.MadeOf(part, inspect.Digits) })
}

// CheckAddresses reports the addresses that a call always refuses:
//
//	http.Get("localhost:8080/status")          // no scheme
//	net.Dial("tcp", "http://localhost:8080")   // a scheme
//	http.ListenAndServe("8080", nil)           // no colon
func CheckAddresses(c *inspect.Checker) {
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		if startsServer.Has(name) {
			for _, address := range addressesOf(call.Call.Args[0], call) {
				checkServerAddress(c, fn, call.Pos(), address)
			}
			return
		}
		args := inspect.ArgsOf(&call.Call)
		if !call.Call.IsInvoke() && call.Call.Signature().Recv() != nil {
			args = args[1:]
		}
		if len(args) > 0 && inspect.TypeIs(args[0].Type(), "context.Context") {
			args = args[1:]
		}
		if len(args) == 0 {
			return
		}
		switch {
		case getsURL.Has(name):
			wrong := startsWithHost
			if strings.Contains(name, "NewRequest") { // the code can complete the URL of a request later
				args = args[1:]
				wrong = startsWithLocalPort
			}
			if url := textStart(c, args[0]); wrong(url) {
				reportAddress(c, fn, call.Pos(), url, "the URL has no scheme, so the request always fails; write http:// or https:// before the host")
			}
		case connects.Has(name) && len(args) > 1:
			network, _ := inspect.StringConst(args[0])
			if !strings.HasPrefix(network, "tcp") && !strings.HasPrefix(network, "udp") {
				return
			}
			if address := textStart(c, args[1]); hasScheme(address, webSchemes) {
				reportAddress(c, fn, call.Pos(), address, "the call needs a host and a port, and it always refuses a URL; remove the scheme")
			} else if text, ok := inspect.StringConst(engine.Origin(args[1])); ok && text != "" && !strings.Contains(text, ":") {
				reportAddress(c, fn, call.Pos(), text, "the address has no port, so the call always fails")
			}
		case connectsGRPC.Has(name):
			if address := textStart(c, args[0]); strings.HasPrefix(address, "http://") || strings.HasPrefix(address, "https://") {
				reportAddress(c, fn, call.Pos(), address, "gRPC needs a host and a port, and no connection with this URL succeeds; remove the scheme")
			}
		case serves.Has(name):
			checkServerAddress(c, fn, call.Pos(), args[0])
		}
	})
}

// addressesOf returns the values stored in the field Addr of a new server that can reach call without
// being overwritten by another store to Addr.
func addressesOf(server ssa.Value, call *ssa.Call) (values []ssa.Value) {
	made, ok := engine.Origin(server).(*ssa.Alloc)
	if !ok {
		return nil
	}
	var stores []*ssa.Store
	for _, ref := range *made.Referrers() {
		field, ok := ref.(*ssa.FieldAddr)
		if !ok {
			continue
		}
		if v, ok := engine.FieldVar(field); !ok || v.Name() != "Addr" {
			continue
		}
		for _, use := range *field.Referrers() {
			if store, ok := use.(*ssa.Store); ok && store.Addr == ssa.Value(field) {
				stores = append(stores, store)
			}
		}
	}
	for _, store := range stores {
		if store.Parent() != call.Parent() {
			values = append(values, store.Val)
			continue
		}
		overwritten := func(cur ssa.Instruction) bool {
			other, ok := cur.(*ssa.Store)
			return ok && other != store && slices.Contains(stores, other)
		}
		if engine.Reaches(store, call, overwritten, nil) {
			values = append(values, store.Val)
		}
	}
	return values
}

// checkServerAddress examines the address on which a server listens.
func checkServerAddress(c *inspect.Checker, fn *ssa.Function, pos token.Pos, v ssa.Value) {
	if address := textStart(c, v); hasScheme(address, webSchemes) {
		reportAddress(c, fn, pos, address, "a server needs a host and a port, and it always refuses a URL; remove the scheme")
	} else if text, ok := inspect.StringConst(engine.Origin(v)); ok && inspect.MadeOf(text, inspect.Digits) {
		reportAddress(c, fn, pos, text, "the address has no colon before the port, so the server never starts; write "+strconv.Quote(":"+text))
	} else if ok && text != "" && !strings.ContainsAny(text, ":/") { // fiber can also listen on a file
		reportAddress(c, fn, pos, text, "the address has no port, so the server never starts; write a colon and a port after the host")
	}
}

func reportAddress(c *inspect.Checker, fn *ssa.Function, pos token.Pos, address, why string) {
	c.Emit(fn, report.RuleWrongAddress, pos, engine.Frame(fn).RelString(c.Pass.Pkg),
		"the call always refuses the form of the address", "the address starts with "+strconv.Quote(address)+"; "+why,
		[]report.Evidence{{Pos: pos, Label: "the address has a wrong form here", Kind: report.StepConflict}})
}
