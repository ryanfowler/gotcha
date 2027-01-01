package prooftest

import (
	"fmt"

	"github.com/ryanfowler/gotcha/internal/report"
)

// rangeCase is a function that opens a file, and does not close it if its condition is true. The calls and the variables decide if the
// condition can be true.
type rangeCase struct {
	name string
	// isReal is true if the condition is true in the run of the demo.
	isReal bool
	// isKnown is true if gotcha knows that the condition is false, and gives no finding.
	isKnown      bool
	params       string
	condition    string
	demo         string
	declarations string
}

const rangeFile = `
%s
func demo() { %s }

func Work(%s) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if %s {
		return nil
	}
	return f.Close()
}
`

func rangeCases() []pathCase {
	var cases []pathCase
	for _, c := range ranges {
		tc := pathCase{name: "range" + c.name, rule: report.RuleResourceLeak, code: fmt.Sprintf(rangeFile, c.declarations, c.demo, c.params, c.condition)}
		switch {
		case c.isReal:
			tc.shows = "file"
		case c.isKnown:
			tc.rule = ""
		}
		cases = append(cases, tc)
	}
	// The length of a part is the number that Read gives.
	return append(cases, pathCase{name: "rangelengthread", shows: "file", rule: report.RuleResourceLeak, code: `
var limit = 2

func demo() { Work(strings.NewReader("abc"), make([]byte, 8)) }

func Work(r io.Reader, b []byte) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	n, _ := r.Read(b)
	if len(b[:n]) > limit {
		return nil
	}
	return f.Close()
}
`})
}

var ranges = []rangeCase{
	// A conversion to a wider type does not give each number.
	{name: "wider", params: "b byte", condition: "int(b) > limit", demo: "Work(255)", declarations: "var limit = 1000"},
	{name: "widerlast", params: "b byte", condition: "int(b) > limit", demo: "Work(255)", declarations: "var limit = 255"},
	{name: "widerreal", isReal: true, params: "b byte", condition: "int(b) > limit", demo: "Work(255)", declarations: "var limit = 254"},
	{name: "widermirrored", params: "b byte", condition: "limit < int(b)", demo: "Work(255)", declarations: "var limit = 1000"},
	{name: "widermirroredreal", isReal: true, params: "b byte", condition: "limit < int(b)", demo: "Work(255)", declarations: "var limit = 9"},
	{name: "widerequal", params: "b byte", condition: "int(b) == limit", demo: "Work(0)", declarations: "var limit = -1"},
	{name: "widerequalreal", isReal: true, params: "b byte", condition: "int(b) == limit", demo: "Work(7)", declarations: "var limit = 7"},
	{name: "widerdiffers", isReal: true, params: "b byte", condition: "int(b) != limit", demo: "Work(7)", declarations: "var limit = 1000"},
	{name: "widersigned", params: "n int8", condition: "int(n) < limit", demo: "Work(-128)", declarations: "var limit = -128"},
	{name: "widersignedreal", isReal: true, params: "n int8", condition: "int(n) < limit", demo: "Work(-128)", declarations: "var limit = -127"},
	{name: "wideragain", params: "b byte", condition: "int32(int64(b)) < 0", demo: "Work(255)"},
	{name: "widervariable", params: "b byte", condition: "int32(wide(b)) < 0", demo: "Work(255)", declarations: "func wide(b byte) int64 { v := int64(b); return v }"},
	{name: "wideragainreal", isReal: true, params: "b byte", condition: "int32(int64(b)) > 200", demo: "Work(255)"},
	{name: "narrowreal", isReal: true, params: "n int64", condition: "int32(n) < 0", demo: "Work(1<<31)"},
	{name: "widerparameter", params: "b byte", condition: "check(int(b))", demo: "Work(255)", declarations: "var limit = 1000\nfunc check(n int) bool { return n > limit }"},
	{name: "widernot", params: "b byte", condition: "!(int(b) <= limit)", demo: "Work(255)", declarations: "var limit = 1000"},
	// Two sources: each one alone has a small range.
	{name: "widerboth", isReal: true, params: "b, c byte", condition: "int(b) > int(c)", demo: "Work(1, 0)"},
	{name: "widerapart", params: "b byte, u uint32", condition: "int64(u) < -int64(b)-1", demo: "Work(0, 0)"},
	// A length is not negative.
	{name: "length", params: "s string", condition: "len(s) < limit", demo: `Work("")`, declarations: "var limit = -1"},
	{name: "lengthzero", params: "s string", condition: "len(s) < limit", demo: `Work("")`, declarations: "var limit int"},
	{name: "lengthreal", isReal: true, params: "s string", condition: "len(s) < limit", demo: `Work("")`, declarations: "var limit = 1"},
	{name: "lengthmore", isReal: true, params: "s string", condition: "len(s) > limit", demo: `Work("abc")`, declarations: "var limit = 2"},
	{name: "lengthlist", params: "s []int", condition: "len(s) <= limit", demo: `Work(nil)`, declarations: "var limit = -1"},
	{name: "lengthconverted", params: "s string", condition: "int64(len(s)) < limit", demo: `Work("")`, declarations: "var limit int64 = -1"},
	{name: "lengthconvertedreal", isReal: true, params: "s string", condition: "int64(len(s)) > limit", demo: `Work("ab")`, declarations: "var limit int64 = 1"},
	// A number of a small size in a large type.
	{name: "parsed", params: "s string", condition: "parse(s) > limit", demo: `Work("127")`, declarations: `var limit int64 = 127
func parse(s string) int64 { n, _ := strconv.ParseInt(s, 10, 8); return n }`},
	{name: "parsedreal", isReal: true, params: "s string", condition: "parse(s) > limit", demo: `Work("127")`, declarations: `var limit int64 = 126
func parse(s string) int64 { n, _ := strconv.ParseInt(s, 10, 8); return n }`},
	{name: "lengthpart", params: "l []int", condition: "len(l[:2]) > limit", demo: "Work([]int{1, 2, 3})", declarations: "var limit = 2"},
	{name: "lengthmiddle", params: "l []int", condition: "len(l[1:3]) == 5", demo: "Work([]int{1, 2, 3})"},
	{name: "lengthrest", isReal: true, params: "l []int", condition: "len(l[1:]) > limit", demo: "Work([]int{1, 2, 3})", declarations: "var limit = 1"},
	{name: "lengthtextpart", params: "s string", condition: "len(s[:2]) > limit", demo: `Work("abc")`, declarations: "var limit = 2"},
	{name: "lengthto", isReal: true, params: "l []int, n int", condition: "len(l[:n]) > limit", demo: "Work([]int{1, 2, 3}, 3)", declarations: "var limit = 2"},
	// The length of the list depends on itself.
	{name: "lengthcycle", params: "s *store", condition: "len(s.list) > limit", demo: "Work(&store{})", declarations: `var limit = 2
type store struct { list []int }
func (s *store) Trim() { s.list = s.list[:len(s.list)] }`},
	{name: "lengthtowider", params: "l []int, b byte", condition: "len(l[:int(b)]) == 300", demo: "Work(make([]int, 400), 255)"},
	{name: "lengtharguments", condition: "len(os.Args) < limit", demo: "Work()", declarations: "var limit = 1"},
	{name: "lengthargumentsreal", isReal: true, condition: "len(os.Args) > limit", demo: "Work()", declarations: "var limit = 0"},
	{name: "lengthsplit", params: "s string", condition: `len(strings.Split(s, ",")) < limit`, demo: `Work("")`, declarations: "var limit = 1"},
	// The widest one of the alternatives decides.
	{name: "storedead", isReal: true, params: "n int", condition: "number > limit", demo: "Full(2000); Work(0)", declarations: `var limit = 1000
var number int
func Dead(b byte) { if false { number = int(b) } }
func Full(n int) { number = n }`},
	{name: "storeboth", isReal: true, params: "n int", condition: "number > limit", demo: "Full(2000); Work(0)", declarations: `var limit = 1000
var number int
func Small(b byte) { number = int(b) }
func Full(n int) { number = n }`},
	{name: "storesmall", params: "n int", condition: "number > limit", demo: "Small(255); Other(1); Work(0)", declarations: `var limit = 1000
var number int
func Small(b byte) { number = int(b) }
func Other(n int8) { number = int(n) }`},
	{name: "storefulldead", params: "n int", condition: "number > limit", demo: "Small(255); Full(2000); Work(0)", declarations: `var limit = 1000
var number int
func Small(b byte) { number = int(b) }
func Full(n int) { if false { number = n } }`},
	{name: "returned", isReal: true, params: "b byte, n int, small bool", condition: "pick(b, n, small) > limit", demo: "Work(0, 2000, false)", declarations: `var limit = 1000
func pick(b byte, n int, small bool) int { if small { return int(b) }; return n }`},
	{name: "returneddead", isReal: true, params: "b byte, n int", condition: "pick(b, n) > limit", demo: "Work(0, 2000)", declarations: `var limit = 1000
func pick(b byte, n int) int { if false { return int(b) }; return n }`},
	{name: "variable", params: "b byte, n int", condition: "first(b, n) > limit", demo: "Work(255, 2000)", declarations: `var limit = 1000
func first(b byte, n int) int { v := int(b); f := func() { v = n }; r := v; f(); return r }`},
	// No number is above the highest one of its type.
	{name: "overlocal", params: "n int64", condition: "above(n)", demo: "Work(1<<63 - 1)", declarations: "func above(n int64) bool { var limit int64 = 1<<63 - 1; return n > limit }"},
	{name: "overconstant", params: "n int64", condition: "n > 1<<63-1", demo: "Work(1<<63 - 1)"},
	{name: "overnot", params: "n int64", condition: "!(n <= 1<<63-1)", demo: "Work(1<<63 - 1)"},
	{name: "overequal", isReal: true, params: "n int64", condition: "n >= 1<<63-1", demo: "Work(1<<63 - 1)"},
	{name: "overunsigned", isReal: true, params: "n uint64", condition: "n > 1<<63-1", demo: "Work(1<<63)"},
	{name: "overless", isReal: true, params: "n int64", condition: "n <= 1<<63-1", demo: "Work(5)"},
	{name: "overlessunsigned", isReal: true, params: "n uint64", condition: "n <= 1<<63-1", demo: "Work(5)"},
	{name: "overhighest", params: "n uint64", condition: "n > 1<<64-1", demo: "Work(1<<64 - 1)"},
	{name: "underlowest", isKnown: true, params: "n int64", condition: "n < -1<<63", demo: "Work(-1<<63)"},
	{name: "underequal", isReal: true, params: "n int64", condition: "n <= -1<<63", demo: "Work(-1<<63)"},
	// No number is below the lowest one of its type.
	{name: "lowest", params: "u uint", condition: "u < limit", demo: "Work(0)", declarations: "var limit uint = 0"},
	{name: "lowestreal", isReal: true, params: "u uint", condition: "u < limit", demo: "Work(0)", declarations: "var limit uint = 1"},
	{name: "lowestequal", isReal: true, params: "u uint", condition: "u <= limit", demo: "Work(0)", declarations: "var limit uint = 0"},
	{name: "highest", params: "b byte", condition: "b > limit", demo: "Work(255)", declarations: "var limit byte = 255"},
	{name: "highestreal", isReal: true, params: "b byte", condition: "b > limit", demo: "Work(255)", declarations: "var limit byte = 254"},
	{name: "highestint", params: "n int", condition: "n > limit", demo: "Work(1<<63 - 1)", declarations: "var limit = 1<<63 - 1"},
	{name: "highestuint", params: "n uint64", condition: "n > limit", demo: "Work(1<<64 - 1)", declarations: "var limit uint64 = 1<<64 - 1"},
	{name: "highestuintreal", isReal: true, params: "n uint64", condition: "n > limit", demo: "Work(1<<64 - 1)", declarations: "var limit uint64 = 1<<64 - 2"},
	{name: "lowesttext", params: "s string", condition: "s < limit", demo: `Work("")`, declarations: "var limit string"},
	{name: "lowesttextreal", isReal: true, params: "s string", condition: "s < limit", demo: `Work("")`, declarations: `var limit = "a"`},
	{name: "twofree", isReal: true, params: "a, b uint", condition: "a < b", demo: "Work(1, 2)"},
	// The result of a calculation does not have each number.
	{name: "rest", params: "n uint", condition: "n%10 > limit", demo: "Work(9)", declarations: "var limit uint = 50"},
	{name: "mask", params: "n int", condition: "n&0xff > limit", demo: "Work(255)", declarations: "var limit = 1000"},
	{name: "shift", params: "n uint16", condition: "n>>8 > limit", demo: "Work(1<<16 - 1)", declarations: "var limit uint16 = 300"},
	{name: "capacity", params: "s []int", condition: "cap(s) < limit", demo: "Work(nil)", declarations: "var limit = -1"},
	{name: "least", params: "n int", condition: "min(n, 10) > limit", demo: "Work(99)", declarations: "var limit = 50"},
}

// callerRanges has a function that the package calls with numbers of different sizes. One call with a sufficient number is enough.
const callerRange = `
var limit, few = 1000, 0

func demo() { %s }

%s

func work(%s) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if %s {
		return nil
	}
	return f.Close()
}
`

func callerRangeCases() []pathCase {
	const calls = `
func Small(b byte) { work(int(b)) }
func Full(n int) { %s }`
	var cases []pathCase
	for _, c := range []struct {
		name, demo, calls, params, condition string
		isReal                               bool
	}{
		{"both", "Small(1); Full(2000)", fmt.Sprintf(calls, "work(n)"), "n int", "n > limit", true},
		{"small", "Small(255); Full(1)", fmt.Sprintf(calls, "work(int(int8(n)))"), "n int", "n > limit", false},
		{"dead", "Small(255); Full(2000)", fmt.Sprintf(calls, "if false { work(n) }"), "n int", "n > limit", false},
		{"apart", "Parse(`-1`); Count()", "func Parse(s string) { n, _ := strconv.ParseInt(s, 10, 1); work(int(n)) }\nfunc Count() { work(len(os.Args)) }", "n int", "n > few", true},
		// No call gives two large numbers.
		{"two", "Left(1, 2000); Right(2000, 1)", "func Left(b byte, n int) { work(int(b), n) }\nfunc Right(n int, b byte) { work(n, int(b)) }", "n, m int",
			"n > limit && m > limit", false},
	} {
		tc := pathCase{name: "callerrange" + c.name, rule: report.RuleResourceLeak, code: fmt.Sprintf(callerRange, c.demo, c.calls, c.params, c.condition)}
		if c.isReal {
			tc.shows = "file"
		}
		cases = append(cases, tc)
	}
	return cases
}
