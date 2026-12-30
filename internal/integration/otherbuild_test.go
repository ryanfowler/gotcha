package integration

import (
	"fmt"
	"strings"
	"testing"
)

// otherBuilds has the code around a call. In this build, no run gets to the call because of a constant.
var otherBuilds = map[string]string{
	"system":     `if runtime.GOOS == "plan9" { CALL }`,
	"processor":  `if runtime.GOARCH == "mips" { CALL }`,
	"wordSize":   `if strconv.IntSize == 16 { CALL }`,
	"largest":    `if uint64(math.MaxInt) == math.MaxInt16 { CALL }`,
	"pointer":    `if unsafe.Sizeof(uintptr(0)) == 2 { CALL }`,
	"constant":   `if debug { CALL }`,
	"variable":   `if onPlan9 { CALL }`,
	"function":   `if isPlan9() { CALL }`,
	"local":      `plan9 := runtime.GOOS == "plan9"; if plan9 { CALL }`,
	"earlyExit":  `if runtime.GOOS != "plan9" { return }; CALL`,
	"either":     `if runtime.GOOS == "plan9" || runtime.GOOS == "js" { CALL }`,
	"both":       `if runtime.GOOS == "plan9" && n > 3 { CALL }`,
	"selected":   `switch runtime.GOOS { case "plan9", "js": CALL }`,
	"otherwise":  `if runtime.GOOS != "plan9" { println(n) } else { CALL }`,
	"generic":    `ifZero[bool]()`,
	"thisSystem": `if runtime.GOOS != "plan9" { CALL }`,
	// The next code is dead in each build.
	"excluded":     `if n > 10 { if n < 5 { CALL } }`,
	"excludedHere": `if debug { println(n) }; if runtime.GOOS != "plan9" { if n > 10 { if n < 5 { CALL } } }`,
}

// TestOtherBuild checks that code for a different build is not dead, and that it has no proof.
func TestOtherBuild(t *testing.T) {
	t.Parallel()
	source := `package demo

import (
	"math"
	"net/http"
	"runtime"
	"strconv"
	"unsafe"
)

const debug = false

var onPlan9 = runtime.GOOS == "plan9"

func isPlan9() bool { return runtime.GOOS == "plan9" }

func ifZero[T ~bool]() { var zero T; if zero { inGeneric() } }

var _ = []any{math.Pi, strconv.IntSize, unsafe.Sizeof(0)}
`
	for name, code := range otherBuilds {
		confidence := " // likely"
		switch name {
		case "thisSystem":
			confidence = " // proven"
		case "excluded", "excludedHere":
			confidence = ""
		}
		called := strings.ToUpper(name[:1]) + name[1:]
		source += fmt.Sprintf(`
func %s(n int) {
	%s
}

func in%s() {%s
	resp, err := http.Get("http://localhost")
	if err != nil {
		return
	}
	println(resp.StatusCode)
}
`, called, strings.ReplaceAll(code, "CALL", "in"+called+"()"), called, confidence)
	}
	compareConfidence(t, "demo.go", source, "http-body-leak")
}
