package report

import (
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"
)

// Confidence levels of a finding.
const (
	// ConfidenceProven: the code allows at least one real run in which the
	// bug happens, and gotcha can describe that run: each step can occur,
	// and the steps can occur together. It does not tell that such a run is
	// frequent.
	ConfidenceProven = "proven"
	// ConfidenceLikely: gotcha sees a specific reason that possibly excludes
	// the run, or cannot follow a part of the code. The assumptions of the
	// finding tell which one.
	ConfidenceLikely = "likely"
	// ConfidenceUnsupported: the finding needs evidence from the whole program, and
	// the program does not give it. The code is often correct. Or the finding is in
	// a test, where its defect usually has no effect; see RuleInfo.HarmlessInTests.
	ConfidenceUnsupported = "unsupported"
)

// Consequences of a defect, the most severe first.
const (
	ConsequenceCrash         = "crash"         // a panic or a fatal error can stop the program
	ConsequenceDeadlock      = "deadlock"      // goroutines can wait forever
	ConsequenceCorruption    = "corruption"    // memory can have an invalid or mixed value
	ConsequenceVulnerability = "vulnerability" // a client can read, change, or do something without permission
	ConsequenceWrong         = "wrong-result"  // code can use an old value, lose an update, or skip a step
	ConsequenceLeak          = "leak"          // the program keeps memory, connections, or goroutines
)

// Consequences lists the consequences, the most severe first.
var Consequences = []string{ConsequenceCrash, ConsequenceDeadlock, ConsequenceCorruption, ConsequenceVulnerability, ConsequenceWrong, ConsequenceLeak}

// Exposures tell which code of the package leads to a defect.
const (
	ExposureRequest    = "request-handler" // a handler of HTTP or gRPC requests
	ExposureBackground = "background"      // a goroutine
	ExposureStartup    = "startup"         // an init function
	ExposureCommand    = "command"         // the main function
	ExposureTest       = "test"            // only test code
	ExposureLibrary    = "library"         // code that other packages call
)

// Exposures lists the exposures in the order of their priority in the output. A request or a goroutine can run the
// defect again and again in a process that keeps running. For library code, gotcha does not know
// this. A command and an init function usually run one time.
var Exposures = []string{ExposureRequest, ExposureBackground, ExposureLibrary, ExposureCommand, ExposureStartup, ExposureTest}

// Impact tells how sure a finding is and what it means for the program.
type Impact struct {
	Confidence string `json:"confidence,omitempty"`
	// Assumptions lists what gotcha could not see in the code. A finding
	// with an assumption has ConfidenceLikely.
	Assumptions []string `json:"assumptions,omitempty"`
	Consequence string   `json:"consequence,omitempty"`
	Exposure    string   `json:"exposure,omitempty"`
	// Trigger tells in one sentence what must occur for the defect to show.
	Trigger string `json:"trigger,omitempty"`
	// Gap tells why a finding is not proven, although its rule can give a proof with the
	// evidence of the whole program.
	Gap *Gap `json:"gap,omitempty"`
}

// Gap is the first part of a proof that gotcha did not find.
type Gap struct {
	Step   string `json:"step"`
	Detail string `json:"detail"`
}

// The steps of a proof that two runs of the program compete, in their order.
const (
	GapName      = "name"      // the object of the accesses has a name in the whole program
	GapRun       = "run"       // a request or a goroutine makes each access
	GapObject    = "object"    // the runs get the same object
	GapTime      = "time"      // the runs can be at the same time
	GapCondition = "condition" // no lock, order, or different element separates the accesses
)

// GapSteps has all the steps of a proof in their order.
var GapSteps = []string{GapName, GapRun, GapObject, GapTime, GapCondition}

// CompareGaps returns a positive number if a is nearer to a proof than b.
func CompareGaps(a, b *Gap) int {
	return slices.Index(GapSteps, a.Step) - slices.Index(GapSteps, b.Step)
}

// Assume adds a condition that the analysis could not prove.
func (i *Impact) Assume(what string) {
	if !slices.Contains(i.Assumptions, what) {
		i.Assumptions = append(i.Assumptions, what)
	}
	i.Confidence = ConfidenceLikely
}

// ShowRuns adds what the whole program shows about the finding: the two runs of the
// trigger. The conditions that the program does not show replace the assumption
// answered, or the one of the rule if answered is "", and tell more than the gap. The finding is
// proven if no assumption is left.
func (f *Finding) ShowRuns(trigger, answered string, open []string) {
	f.Trigger, f.Gap = trigger, nil
	if rule, _ := LookupRule(f.Rule); answered == "" {
		if !rule.Provable {
			return
		}
		answered = rule.Assumes
	}
	f.replace(answered, open...)
}

// Report returns f. A type that embeds a Finding thus also gives its report.
func (f *Finding) Report() *Finding { return f }

// Confirm tells that the code shows the assumption of the rule for this finding, apart from the conditions open. The finding is proven if
// no assumption is left.
func (f *Finding) Confirm(open ...string) {
	rule, _ := LookupRule(f.Rule)
	f.replace(rule.Assumes, open...)
}

// ShowPlatform tells that the code with the defect compiles for a 32-bit platform, such as "linux/386". It answers Assumes32Bit.
func (i *Impact) ShowPlatform(platform string) {
	i.Trigger = "The program does the marked operation in a build for a 32-bit platform. The package compiles for " + platform + "."
	i.replace(Assumes32Bit)
}

// replace puts the assumptions open in the place of the assumption answered.
func (i *Impact) replace(answered string, open ...string) {
	i.Assumptions = slices.DeleteFunc(slices.Clone(i.Assumptions), func(a string) bool { return a == answered })
	for _, what := range open {
		i.Assume(what)
	}
	if len(i.Assumptions) == 0 {
		i.Assumptions, i.Confidence = nil, ConfidenceProven
	}
}

// RaceConsequence returns what two accesses to a variable of type t can do
// if no lock orders them. A value of more than one machine word can be a mix
// of two values.
func RaceConsequence(t types.Type) string {
	switch u := t.Underlying().(type) {
	case *types.Slice, *types.Interface, *types.Struct, *types.Array:
		return ConsequenceCorruption
	case *types.Basic:
		if u.Info()&(types.IsString|types.IsComplex) != 0 {
			return ConsequenceCorruption
		}
	}
	return ConsequenceWrong
}

// ReadConsequence returns what a read can do if it has no order with a write
// to the same variable. Code that uses only the length of a value does not
// use a mixed value.
func ReadConsequence(load *ssa.UnOp) string {
	if refs := load.Referrers(); refs != nil && !slices.ContainsFunc(*refs, func(ref ssa.Instruction) bool { return !usesLength(ref) }) {
		return ConsequenceWrong
	}
	return RaceConsequence(load.Type())
}

func usesLength(instr ssa.Instruction) bool {
	if call, ok := instr.(*ssa.Call); ok {
		b, ok := call.Call.Value.(*ssa.Builtin)
		return ok && (b.Name() == "len" || b.Name() == "cap")
	}
	_, debug := instr.(*ssa.DebugRef)
	return debug
}

// Worse returns the more severe of two consequences. An empty consequence
// is the least severe.
func Worse(a, b string) string {
	if b == "" || a != "" && slices.Index(Consequences, a) <= slices.Index(Consequences, b) {
		return a
	}
	return b
}

// effect describes the consequence and the exposure in one phrase, such as
// "crash in a request handler".
func (i Impact) effect() string {
	where := map[string]string{
		ExposureRequest:    " in a request handler",
		ExposureBackground: " in a background goroutine",
		ExposureStartup:    " at startup",
		ExposureCommand:    " in the command",
		ExposureTest:       " in test code",
		ExposureLibrary:    " in library code",
	}[i.Exposure]
	return strings.ReplaceAll(i.Consequence, "-", " ") + where
}

// impactOfMeta returns the impact of a new finding using precomputed package metadata.
func impactOfMeta(meta *PackageMeta, rule string, positions []token.Pos) Impact {
	info, _ := LookupRule(rule)
	i := info.Impact()
	i.Exposure = meta.exposure(positions)
	return i
}

// exposure returns the most exposed code of the package that leads to one of
// the positions. It follows the references between the functions of the
// package. It does not see the code of other packages.
func exposure(pass *analysis.Pass, positions []token.Pos) string {
	return packageMeta(pass).exposure(positions)
}

// requestTypes are the types that a server makes only for a request. A function with such a
// parameter runs in a request.
var requestTypes = []string{
	"*github.com/gin-gonic/gin.Context",
	"github.com/labstack/echo.Context",
	"github.com/labstack/echo/v4.Context",
	"*github.com/labstack/echo/v5.Context",
	"*github.com/gofiber/fiber.Ctx",
	"*github.com/gofiber/fiber/v2.Ctx",
	"github.com/gofiber/fiber/v3.Ctx",
	"*github.com/valyala/fasthttp.RequestCtx",
	// The interceptors of gRPC.
	"*google.golang.org/grpc.UnaryServerInfo",
	"*google.golang.org/grpc.StreamServerInfo",
}
