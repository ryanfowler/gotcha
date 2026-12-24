package leaks

import (
	"go/token"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// getsURL matches the functions that send a request to the URL in an argument.
	getsURL = newFuncSet(map[string]string{
		"net/http":           "Get Head Post PostForm NewRequest NewRequestWithContext",
		"(*net/http.Client)": "Get Head Post PostForm",
	})
	// connects matches the functions that get a network and then an address.
	connects = newFuncSet(map[string]string{
		"net":                               "Dial DialTimeout Listen",
		"crypto/tls":                        "Dial Listen",
		"(*net.Dialer) (*net.ListenConfig)": "Dial DialContext Listen",
	})
	// connectsGRPC matches the functions of gRPC that get an address.
	connectsGRPC = newFuncSet(map[string]string{"google.golang.org/grpc": "Dial DialContext NewClient"})
	// serves matches the functions that get an address on which they listen.
	serves = newFuncSet(map[string]string{
		"net/http github.com/valyala/fasthttp (*github.com/valyala/fasthttp.Server)": "ListenAndServe ListenAndServeTLS",
		"(*github.com/gin-gonic/gin.Engine)":                                         "Run RunTLS",
		"(*github.com/labstack/echo/v*.Echo)":                                        "Start StartTLS",
		"(*github.com/gofiber/fiber/v2.App)":                                         "Listen ListenTLS",
	})
	// startsServer matches the methods that use the field Addr of their receiver.
	startsServer = newFuncSet(map[string]string{"(*net/http.Server)": "ListenAndServe ListenAndServeTLS"})

	hostWithPort = regexp.MustCompile(`^(localhost|\d+\.\d+\.\d+\.\d+):`)
	// hostWithoutScheme matches a URL that starts with the name of a host.
	hostWithoutScheme = regexp.MustCompile(`^(localhost|\d+\.\d+\.\d+\.\d+|([a-z0-9-]+\.)+(com|org|net|io|dev|app))([:/]|$)`)
	webScheme         = regexp.MustCompile(`^(https?|wss?|tcp|udp)://`)
	onlyDigits        = regexp.MustCompile(`^\d+$`)
)

// checkAddresses reports the addresses that a call always refuses:
//
//	http.Get("localhost:8080/status")          // no scheme
//	net.Dial("tcp", "http://localhost:8080")   // a scheme
//	http.ListenAndServe("8080", nil)           // no colon
func (c *checker) checkAddresses() {
	c.eachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		if startsServer.has(name) {
			for _, address := range addressesOf(call.Call.Args[0]) {
				c.checkServerAddress(fn, call.Pos(), address)
			}
			return
		}
		args := argsOf(&call.Call)
		if !call.Call.IsInvoke() && call.Call.Signature().Recv() != nil {
			args = args[1:]
		}
		if len(args) > 0 && typeIs(args[0].Type(), "context.Context") {
			args = args[1:]
		}
		if len(args) == 0 {
			return
		}
		switch {
		case getsURL.has(name):
			wrong := hostWithoutScheme
			if strings.Contains(name, "NewRequest") { // the code can complete the URL of a request later
				args = args[1:]
				wrong = hostWithPort
			}
			if url := c.textStart(args[0]); wrong.MatchString(url) {
				c.reportAddress(fn, call.Pos(), url, "the URL has no scheme, so the request always fails; write http:// or https:// before the host")
			}
		case connects.has(name) && len(args) > 1:
			network, _ := stringConst(args[0])
			if !strings.HasPrefix(network, "tcp") && !strings.HasPrefix(network, "udp") {
				return
			}
			if address := c.textStart(args[1]); webScheme.MatchString(address) {
				c.reportAddress(fn, call.Pos(), address, "the call needs a host and a port, and it always refuses a URL; remove the scheme")
			} else if text, ok := stringConst(engine.Origin(args[1])); ok && text != "" && !strings.Contains(text, ":") {
				c.reportAddress(fn, call.Pos(), text, "the address has no port, so the call always fails")
			}
		case connectsGRPC.has(name):
			if address := c.textStart(args[0]); strings.HasPrefix(address, "http://") || strings.HasPrefix(address, "https://") {
				c.reportAddress(fn, call.Pos(), address, "gRPC needs a host and a port, and no connection with this URL succeeds; remove the scheme")
			}
		case serves.has(name):
			c.checkServerAddress(fn, call.Pos(), args[0])
		}
	})
}

// addressesOf returns the values that the code gives to the field Addr of a new server.
func addressesOf(server ssa.Value) (values []ssa.Value) {
	made, ok := engine.Origin(server).(*ssa.Alloc)
	if !ok {
		return nil
	}
	for _, ref := range *made.Referrers() {
		field, ok := ref.(*ssa.FieldAddr)
		if !ok {
			continue
		}
		if v, ok := engine.FieldVar(field); !ok || v.Name() != "Addr" {
			continue
		}
		values = append(values, storedIn(field)...)
	}
	return values
}

// checkServerAddress examines the address on which a server listens.
func (c *checker) checkServerAddress(fn *ssa.Function, pos token.Pos, v ssa.Value) {
	if address := c.textStart(v); webScheme.MatchString(address) {
		c.reportAddress(fn, pos, address, "a server needs a host and a port, and it always refuses a URL; remove the scheme")
	} else if text, ok := stringConst(engine.Origin(v)); ok && onlyDigits.MatchString(text) {
		c.reportAddress(fn, pos, text, "the address has no colon before the port, so the server never starts; write "+strconv.Quote(":"+text))
	} else if ok && text != "" && !strings.ContainsAny(text, ":/") { // fiber can also listen on a file
		c.reportAddress(fn, pos, text, "the address has no port, so the server never starts; write a colon and a port after the host")
	}
}

func (c *checker) reportAddress(fn *ssa.Function, pos token.Pos, address, why string) {
	c.emit(fn, report.RuleWrongAddress, pos, engine.Frame(fn).RelString(c.pass.Pkg),
		"the call always refuses the form of the address", "the address starts with "+strconv.Quote(address)+"; "+why,
		[]report.Evidence{{Pos: pos, Label: "the address has a wrong form here", Kind: report.StepConflict}})
}
