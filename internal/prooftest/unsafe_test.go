package prooftest

import (
	"slices"
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestUnsafePaths is TestPathsOccur for the unsafe rules. The race detector also examines the alignment of a cast to a type with pointers.
func TestUnsafePaths(t *testing.T) {
	t.Parallel()
	checkPaths(t, slices.Concat(alignCases, appendCases))
}

// castCase is a case of unsafe-align. The function put stores an entry at the address &buf[i].
func castCase(name, shows, code string) pathCase {
	return pathCase{name: name, rule: report.RuleUnsafeAlign, shows: shows, code: `
type entry struct{ name string }

const size = int(unsafe.Sizeof(entry{}))

var sink any
` + code}
}

// aligned is a castCase without a finding.
func aligned(name, code string) pathCase {
	tc := castCase(name, "", code)
	tc.rule = ""
	return tc
}

// alignCases cast an element of a buffer. The address depends on the index.
var alignCases = []pathCase{
	aligned("alignstep", `
func demo() {
	buf := make([]byte, 64)
	for i := 0; i+size <= len(buf); i += size {
		(*entry)(unsafe.Pointer(&buf[i])).name = "ok"
	}
	sink = buf
}
`),
	aligned("alignscale", `
func demo() {
	buf := make([]byte, 64)
	for i := range len(buf) / size {
		(*entry)(unsafe.Pointer(&buf[i*size])).name = "ok"
		rest := buf[i<<4:]
		(*entry)(unsafe.Pointer(&rest[0])).name = "ok"
	}
	sink = buf
}
`),
	aligned("alignmask", `
func demo() { set(9) }

func set(at int) {
	buf := make([]byte, 64)
	(*entry)(unsafe.Pointer(&buf[(at+7)&^7])).name = "ok"
	sink = buf
}
`),
	// The index that is not aligned never gets to the cast, and gotcha does not know this.
	castCase("alignchecked", "", `
func demo() { set(9); set(16) }

func set(at int) {
	buf := make([]byte, 64)
	if at%8 != 0 {
		return
	}
	(*entry)(unsafe.Pointer(&buf[at])).name = "ok"
	sink = buf
}
`),
	castCase("aligncalls", "", `
func demo() { set(0); set(16) }

func set(at int) {
	buf := make([]byte, 64)
	(*entry)(unsafe.Pointer(&buf[at])).name = "ok"
	sink = buf
}
`),
	aligned("alignoneround", `
func demo() {
	buf := make([]byte, 64)
	for i := 0; i < len(buf); i += 4 {
		(*entry)(unsafe.Pointer(&buf[i])).name = "ok"
		break
	}
	sink = buf
}
`),
	castCase("misalignconstant", "panic", `
func demo() {
	buf := make([]byte, 64)
	(*entry)(unsafe.Pointer(&buf[4])).name = "bad"
	sink = buf
}
`),
	unproven(castCase("misalignstart", "panic", `
func demo() {
	buf := make([]byte, 64)
	for i := 4; i+size <= len(buf); i += size {
		(*entry)(unsafe.Pointer(&buf[i])).name = "bad"
	}
	sink = buf
}
`)),
	unproven(castCase("misalignstep", "panic", `
func demo() {
	buf := make([]byte, 64)
	for i := 0; i+size <= len(buf); i += size + 4 {
		(*entry)(unsafe.Pointer(&buf[i])).name = "bad"
	}
	sink = buf
}
`)),
	unproven(castCase("misalignlimit", "panic", `
func demo() { fill(3) }

func fill(n int) {
	buf := make([]byte, 64)
	for i := 0; i < n; i++ {
		(*entry)(unsafe.Pointer(&buf[i*4])).name = "bad"
	}
	sink = buf
}
`)),
	unproven(castCase("misaligncall", "panic", `
func demo() { set(0); set(12) }

func set(at int) {
	buf := make([]byte, 64)
	(*entry)(unsafe.Pointer(&buf[at])).name = "bad"
	sink = buf
}
`)),
	castCase("misalignsometimes", "", `
func demo() { fill(false) }

func fill(all bool) {
	buf := make([]byte, 64)
	for i := 0; i+size <= len(buf); i += 4 {
		if i%8 != 0 && !all {
			continue
		}
		(*entry)(unsafe.Pointer(&buf[i])).name = "ok"
	}
	sink = buf
}
`),
	castCase("misalignbreak", "", `
func demo() {
	buf := make([]byte, 64)
	for i := 0; i+size <= len(buf); i += 4 {
		(*entry)(unsafe.Pointer(&buf[i])).name = "ok"
		if i == 0 {
			break
		}
	}
	sink = buf
}
`),
	castCase("misalignunknown", "", `
func demo() { set([]int{0, 16}) }

func set(at []int) {
	buf := make([]byte, 64)
	for _, i := range at {
		(*entry)(unsafe.Pointer(&buf[i])).name = "ok"
	}
	sink = buf
}
`),
}

// appendCase is a case of readonly-mutation. The slice b has the memory of the text hello.
func appendCase(name, shows, code string) pathCase {
	return pathCase{name: name, rule: report.RuleReadonlyMutation, shows: shows, code: `
func bytesOf(s string) []byte { return unsafe.Slice(unsafe.StringData(s), len(s)) }

func demo() {
	s := "hello"
	b := unsafe.Slice(unsafe.StringData(s), len(s))
	` + code + `
}

func add(b []byte, n int) []byte { return append(b[:n], '!') }

func addAll(b []byte) []byte { return append(b[:len(b)], '!') }
`}
}

// copies is an appendCase without a finding: append makes a new array.
func copies(name, code string) pathCase {
	tc := appendCase(name, "", code)
	tc.rule = ""
	return tc
}

// appendCases append to a part of a slice. append writes to the memory of the text only if the new bytes fit after the part.
var appendCases = []pathCase{
	copies("appendfull", "_ = append(b[:len(b)], '!')"),
	copies("appendfulltext", "_ = append(b[:len(s)], '!')"),
	copies("appendfullcap", "_ = append(b[:cap(b)], '!')"),
	copies("appendfullconstant", "_ = append(b[:5], '!')"),
	copies("appendfullvariable", "c := b; d := c[1:]; _ = append(d[:len(d)], '!')"),
	appendCase("appendfullcaptured", "", "func() { _ = append(b[:len(b)], '!') }()"),
	copies("appendfullhelper", "b = bytesOf(s); _ = append(b[:len(b)], '!')"),
	copies("appendfullcallee", "addAll(b); addAll(bytesOf(s))"),
	copies("appendtoomany", "_ = append(b[:2], \"long\"...)"),
	copies("appendlimit", "_ = append(b[:2:2], '!'); _ = append(b[:len(b):len(b)], '!')"),
	appendCase("appendlimitbefore", "", "c := b[:2:3]; _ = append(c[:3], '!')"),
	appendCase("appendempty", "panic", "_ = append(b[:0], '!')"),
	appendCase("appendpart", "panic", "_ = append(b[:2], '!')"),
	unproven(appendCase("appendshort", "panic", "_ = append(b[:len(b)-1], '!')")),
	appendCase("appendfits", "panic", "_ = append(b[:2], \"all\"...)"),
	appendCase("appendvariable", "panic", "c := b; c = c[:2]; d := c; _ = append(d[:len(d)], '!')"),
	unproven(appendCase("appendcallee", "panic", "add(b, 2)")),
	copies("appendfullmany", "other := []byte(s); _ = append(b[:5], other...)"),
	appendCase("appendmany", "", "other := []byte(\"toolong\"); _ = append(b[:2], other...); _ = append(b[:2], make([]byte, 10)...)"),
	appendCase("appendfullnumber", "", "add(b, 5)"),
	appendCase("appendunknown", "", "n, _ := strconv.Atoi(\"5\"); _ = append(b[:n], '!')"),
}
