package outcome

import (
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"math"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
)

type integer interface {
	int | int8 | int16 | int32 | int64 | uint | uint8 | uint16 | uint32 | uint64 | uintptr
}

// limitPatterns has the bits of the limits of each integer type, and of the numbers next to them.
func limitPatterns() (all []uint64) {
	for _, bits := range []int{0, 7, 8, 15, 16, 31, 32, 63} {
		limit := uint64(1) << bits
		all = append(all, limit-1, limit, limit+1, -limit-1, -limit, -limit+1)
	}
	return append(all, 0, math.MaxUint64)
}

// conversion is a real conversion of a number: the texts are its value before and after it.
type conversion struct{ from, to, before, after string }

func convert[F, T integer](from, to string) (all []conversion) {
	seen := make(map[F]bool)
	for _, bits := range limitPatterns() {
		if n := F(bits); !seen[n] {
			seen[n] = true
			all = append(all, conversion{from, to, fmt.Sprint(n), fmt.Sprint(T(n))})
		}
	}
	return all
}

// convertAll converts from F to each type. I, U, and P are the types that int, uint, and uintptr stand for.
func convertAll[F, I, U, P integer](from string) [][]conversion {
	return [][]conversion{
		convert[F, int8](from, "int8"), convert[F, int16](from, "int16"), convert[F, int32](from, "int32"), convert[F, int64](from, "int64"),
		convert[F, uint8](from, "uint8"), convert[F, uint16](from, "uint16"), convert[F, uint32](from, "uint32"), convert[F, uint64](from, "uint64"),
		convert[F, I](from, "int"), convert[F, U](from, "uint"), convert[F, P](from, "uintptr"),
	}
}

func conversions[I, U, P integer]() (pairs [][]conversion) {
	for _, from := range [][][]conversion{
		convertAll[int8, I, U, P]("int8"), convertAll[int16, I, U, P]("int16"), convertAll[int32, I, U, P]("int32"), convertAll[int64, I, U, P]("int64"),
		convertAll[uint8, I, U, P]("uint8"), convertAll[uint16, I, U, P]("uint16"), convertAll[uint32, I, U, P]("uint32"), convertAll[uint64, I, U, P]("uint64"),
		convertAll[I, I, U, P]("int"), convertAll[U, I, U, P]("uint"), convertAll[P, I, U, P]("uintptr"),
	} {
		pairs = append(pairs, from...)
	}
	return pairs
}

func numberIn(text string) constant.Value {
	if digits, isNegative := strings.CutPrefix(text, "-"); isNegative {
		return constant.UnaryOp(token.SUB, constant.MakeFromLiteral(digits, token.INT, 0), 0)
	}
	return constant.MakeFromLiteral(text, token.INT, 0)
}

// TestBeyond compares the numbers that a conversion changes with real conversions of the limits of the types.
func TestBeyond(t *testing.T) {
	t.Parallel()
	for arch, pairs := range map[string][][]conversion{"amd64": conversions[int64, uint64, uint64](), "386": conversions[int32, uint32, uint32]()} {
		r := &Results{pass: &analysis.Pass{TypesSizes: types.SizesFor("gc", arch)}}
		typeOf := func(name string) integerType {
			return r.integerOf(types.Universe.Lookup(name).Type().(*types.Basic))
		}
		for _, pair := range pairs {
			parts := typeOf(pair[0].to).beyond(typeOf(pair[0].from))
			if changes := len(parts) > 0; changes != changesNumber(pair) {
				t.Errorf("%s: %s to %s: changes a number: %t", arch, pair[0].from, pair[0].to, changes)
			}
			for _, c := range pair {
				isBeyond := false
				for _, part := range parts {
					isBeyond = isBeyond || fits(numberIn(c.before), []test{part.is}) == Possible
				}
				if isBeyond != (c.before != c.after) {
					t.Errorf("%s: %s(%s) is %s, and beyond is %t", arch, c.to, c.before, c.after, isBeyond)
				}
			}
		}
	}
}

func changesNumber(all []conversion) bool {
	for _, c := range all {
		if c.before != c.after {
			return true
		}
	}
	return false
}

// TestConverted asks for conditions about conversions of a constant, and compares the answers with real conversions.
func TestConverted(t *testing.T) {
	t.Parallel()
	type answer struct {
		conversion
		text  string
		holds bool
	}
	want := make(map[string]answer)
	var src strings.Builder
	src.WriteString("package p\n\n")
	for _, pair := range conversions[int, uint, uintptr]() {
		if strings.Contains(pair[0].from+pair[0].to, "16") || strings.Contains(pair[0].from+pair[0].to, "ptr") {
			continue // the other types have the same forms
		}
		for _, c := range pair {
			for op, limit := range map[token.Token]string{token.EQL: c.after, token.LSS: "0"} {
				name := fmt.Sprintf("f%d", len(want))
				holds := constant.Compare(numberIn(c.after), op, numberIn(limit))
				want[name] = answer{c, fmt.Sprintf("%s(%s(%s)) %s %s", c.to, c.from, c.before, op, limit), holds}
				fmt.Fprintf(&src, "func init() { %s(%s) }\nfunc %s(x %s) { if %s(x) %s %s { print() } }\n", name, c.before, name, c.from, c.to, op, limit)
			}
		}
	}
	asked := 0
	dir := analyzertest.WriteFiles(t, map[string]string{"p/p.go": src.String()})
	analyzertest.Run(t, dir, &analysis.Analyzer{
		Name:     "testconverted",
		Doc:      "asks for the values of conversions",
		Requires: []*analysis.Analyzer{Analyzer},
		Run: func(pass *analysis.Pass) (any, error) {
			r := pass.ResultOf[Analyzer].(*Results)
			for _, fn := range r.prog.Funcs {
				a, ok := want[fn.Name()]
				if !ok {
					continue
				}
				asked++
				can, _ := r.CanOccur(fn.Blocks[0].Instrs[len(fn.Blocks[0].Instrs)-1].(*ssa.If).Cond, true)
				isNarrow := r.integerOf(types.Universe.Lookup(a.from).Type().(*types.Basic)).bits > r.integerOf(types.Universe.Lookup(a.to).Type().(*types.Basic)).bits
				switch {
				case can == Unclear && isNarrow && a.before != a.after: // the search does not calculate this
				case can != Possible && a.holds, can != Impossible && !a.holds:
					t.Errorf("%s is %t, but the answer is %d", a.text, a.holds, can)
				}
			}
			return nil, nil
		},
	}, "p")
	if asked != len(want) {
		t.Errorf("%d questions, want %d", asked, len(want))
	}
}

// TestChanged asks for conditions about the sum of a parameter and a constant, and compares the answers with the sums of the numbers at the
// limits of the type.
func TestChanged(t *testing.T) {
	t.Parallel()
	want := make(map[string]bool)
	texts := make(map[string]string)
	var src strings.Builder
	src.WriteString("package p\n\n")
	for name, kind := range map[string]types.BasicKind{"int8": types.Int8, "uint8": types.Uint8, "int": types.Int, "int64": types.Int64, "uint64": types.Uint64} {
		r := &Results{pass: &analysis.Pass{TypesSizes: types.SizesFor("gc", "amd64")}}
		typ := r.integerOf(types.Typ[kind])
		all := typ.limits()
		near := func(distance int64) (numbers []constant.Value) {
			for _, n := range []constant.Value{all.low, constant.MakeInt64(0), all.end} {
				for delta := -distance; delta <= distance; delta++ {
					if x := constant.BinaryOp(n, token.ADD, constant.MakeInt64(delta)); fits(x, all.tests()) == Possible {
						numbers = append(numbers, x)
					}
				}
			}
			return numbers
		}
		for _, op := range []token.Token{token.ADD, token.SUB} {
			for _, change := range []int64{1, 2, 100} {
				for _, compare := range []token.Token{token.EQL, token.LSS, token.GTR} {
					for _, limit := range near(1) {
						holds := false
						for _, n := range near(128) {
							sum := constant.BinaryOp(n, op, constant.MakeInt64(change))
							if constant.Compare(sum, token.GEQ, all.end) {
								sum = constant.BinaryOp(sum, token.SUB, powerOfTwo(typ.bits))
							} else if constant.Compare(sum, token.LSS, all.low) {
								sum = constant.BinaryOp(sum, token.ADD, powerOfTwo(typ.bits))
							}
							holds = holds || constant.Compare(sum, compare, limit)
						}
						fn := fmt.Sprintf("F%d", len(want))
						want[fn], texts[fn] = holds, fmt.Sprintf("%s: n%s%d %s %s", name, op, change, compare, limit.ExactString())
						fmt.Fprintf(&src, "func %s(n %s) { if n%s%d %s %s { print() } }\n", fn, name, op, change, compare, limit.ExactString())
					}
				}
			}
		}
	}
	asked := 0
	dir := analyzertest.WriteFiles(t, map[string]string{"p/p.go": src.String()})
	analyzertest.Run(t, dir, &analysis.Analyzer{
		Name:     "testchanged",
		Doc:      "asks for the values of sums",
		Requires: []*analysis.Analyzer{Analyzer},
		Run: func(pass *analysis.Pass) (any, error) {
			r := pass.ResultOf[Analyzer].(*Results)
			for _, fn := range r.prog.Funcs {
				holds, ok := want[fn.Name()]
				if !ok {
					continue
				}
				asked++
				can, _ := r.CanOccur(fn.Blocks[0].Instrs[len(fn.Blocks[0].Instrs)-1].(*ssa.If).Cond, true)
				if holds && can != Possible || !holds && can != Impossible {
					t.Errorf("%s is %t, but the answer is %d", texts[fn.Name()], holds, can)
				}
			}
			return nil, nil
		},
	}, "p")
	if asked != len(want) {
		t.Errorf("%d questions, want %d", asked, len(want))
	}
}
