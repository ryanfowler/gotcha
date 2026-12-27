package outcome

import (
	"slices"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
)

// TestCanOccur asks for the result true of the first condition of each function. The value of the map tells the answer, and the lines of
// the sources after the comment "source" in the code.
func TestCanOccur(t *testing.T) {
	t.Parallel()
	const src = `package p

import (
	"os"
	"strconv"
	"strings"
)

type cfg struct {
	stored, off, unset, unused, dead bool
	mode                             string
	from                             string
	Open                             bool
	set                              bool
}

func (c *cfg) turn() {
	c.stored = true // source stored
	c.off = false
	c.mode = "read" // source mode
	c.from = os.Getenv("MODE") // source fromEnv
	c.give(false)
}

func (c *cfg) give(on bool) { c.set = on }
func (c *cfg) later()       { c.unused = true }

const debug = false

func (c *cfg) other() {
	if debug {
		c.dead = true
	}
}

func Run() {
	c := &cfg{}
	c.turn()
	c.other()
	stored(c)
	off(c)
	unset(c)
	unused(c)
	dead(c)
	mode(c)
	otherMode(c)
	fromEnv(c)
	argument(c)
	result()
	resultOff()
	constant(true)
	words(os.Getenv("WORDS"))
	n, _ := strconv.Atoi(os.Getenv("NUMBER"))
	numbers(len(os.Getenv("WORDS")), n)
}

func words(text string) {
	noArguments()
	narrowOwn()
	arguments()
	list(text)
	oneWord(text)
	twoWords(text)
	trimmed(text)
}

func numbers(size, n int) {
	difference(n)
	nextNumber(n)
	nextSize(size)
	previousSize(size)
}

func Narrow(n int)          { if int8(n) > 3 { print() } }
func narrowed() int64       { return 300 }
func narrowOwn()            { if int8(narrowed()) == 44 { print() } }
func noArguments()          { if len(os.Args) == 0 { print() } }
func arguments()            { if len(os.Args[1:]) == 0 { print() } }
func list(text string)      { if len(strings.Split(text, " ")) == 0 { print() } }
func oneWord(text string)   { if len(strings.Split(text, " ")) != 0 { print() } }
func twoWords(text string)  { if len(strings.Split(text, " ")) == 2 { print() } }
func difference(n int)      { if n-n == 1 { print() } }
func nextNumber(n int)      { if n+1 == 5 { print() } }
func nextSize(n int)        { if n+1 == 0 { print() } }
func previousSize(n int)    { if n-1 == 0 { print() } }
func trimmed(text string) {
	for range 3 {
		text = strings.TrimSpace(text)
	}
	if text == "a" { print() }
}

func stored(c *cfg)    { if c.stored { print() } }
func off(c *cfg)       { if c.off { print() } }
func unset(c *cfg)     { if c.unset { print() } }
func unused(c *cfg)    { if c.unused { print() } }
func dead(c *cfg)      { if c.dead { print() } }
func mode(c *cfg)      { if c.mode == "read" { print() } }
func otherMode(c *cfg) { if c.mode == "write" { print() } }
func fromEnv(c *cfg)   { if c.from == "write" { print() } }
func argument(c *cfg)  { if c.set { print() } }
func Param(on bool)    { if on { print() } } // source Param
func Field(c *cfg)     { if c.Open { print() } }
func constant(on bool) { if on { print() } }
func result()          { if get() != "" { print() } }
func resultOff()       { if none() != "" { print() } }
func get() string      { return os.Args[0] } // source result
func none() string     { return "" }
`
	want := map[string]Possibility{
		"stored": Possible, "off": Impossible, "unset": Impossible, "unused": Impossible, "dead": Impossible, "mode": Possible, "otherMode": Impossible,
		"fromEnv": Possible, "argument": Impossible, "Param": Possible, "Field": Unclear, "constant": Possible, "result": Possible, "resultOff": Impossible,
		"noArguments": Impossible, "arguments": Possible, "list": Impossible, "oneWord": Possible, "twoWords": Possible, "trimmed": Possible,
		"Narrow": Possible, "narrowOwn": Unclear, "difference": Unclear, "nextNumber": Possible, "nextSize": Impossible, "previousSize": Possible,
	}
	lines := sourceLines(src)
	asked := 0
	dir := analyzertest.WriteFiles(t, map[string]string{"p/p.go": src})
	analyzertest.Run(t, dir, &analysis.Analyzer{
		Name:     "testoccurs",
		Doc:      "asks if a value can occur",
		Requires: []*analysis.Analyzer{Analyzer},
		Run: func(pass *analysis.Pass) (any, error) {
			r := pass.ResultOf[Analyzer].(*Results)
			for _, fn := range r.prog.Funcs {
				can, ok := want[fn.Name()]
				if !ok {
					continue
				}
				asked++
				var branch *ssa.If // the last one
				for _, b := range fn.Blocks {
					if last, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If); ok {
						branch = last
					}
				}
				got, sources := r.CanOccur(branch.Cond, true)
				if got != can {
					t.Errorf("%s: got %d, want %d", fn.Name(), got, can)
				}
				var at []int
				for _, source := range sources {
					at = append(at, pass.Fset.Position(source.At.Pos()).Line)
				}
				for _, line := range lines[fn.Name()] {
					if !slices.Contains(at, line) {
						t.Errorf("%s: no source in line %d, but in %v", fn.Name(), line, at)
					}
				}
			}
			return nil, nil
		},
	}, "p")
	if asked != len(want) {
		t.Errorf("%d questions, want %d", asked, len(want))
	}
}

// sourceLines returns the numbers of the lines with a comment "source", by each name in the comment.
func sourceLines(src string) map[string][]int {
	lines := make(map[string][]int)
	number := 0
	for line := range strings.Lines(src) {
		number++
		if _, names, ok := strings.Cut(line, "// source "); ok {
			for _, name := range strings.Fields(names) {
				lines[name] = append(lines[name], number)
			}
		}
	}
	return lines
}

// TestFailuresLookForNoValue checks that the search for the functions that can fail does not start the search for the value of a condition.
// That one needs the complete result of the first, and had a panic without it.
func TestFailuresLookForNoValue(t *testing.T) {
	dir := analyzertest.WriteFiles(t, map[string]string{"p/p.go": `package p

import "os"

type config struct{ names, unset []string }

var kinds = map[int]string{1: "one"}

func load() (*config, error) {
	c := &config{}
	if err := c.read(os.Args); err != nil { return nil, err }
	return c, nil
}

func (c *config) read(names []string) error {
	for _, name := range names { c.names = append(c.names, name) }
	for _, name := range c.names {
		if name == kinds[1] { return os.Remove(name) }
	}
	for _, name := range c.unset {
		if err := os.Remove(name); err != nil { return err }
	}
	return nil
}
`})
	analyzertest.Run(t, dir, &analysis.Analyzer{
		Name:     "testnovalue",
		Doc:      "asks if the analysis looked for a value",
		Requires: []*analysis.Analyzer{Analyzer},
		Run: func(pass *analysis.Pass) (any, error) {
			pass.ResultOf[Analyzer].(*Results).sources.Range(func(key, _ any) bool {
				t.Errorf("the analysis looked for the value of %v", key.(asked).v)
				return true
			})
			return nil, nil
		},
	}, "p")
}
