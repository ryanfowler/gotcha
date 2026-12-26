package integration

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestGuessedName checks that a default run does not report a finding if only a name tells what the code does.
func TestGuessedName(t *testing.T) {
	const prelude = "package main\n\nimport (\n\t\"flag\"\n\t\"time\"\n)\n\n"
	for _, tc := range []struct {
		name, code string
		guessed    bool
	}{
		{"a constant", "func main() { time.Sleep(30) }\nvar _ = flag.Int", false},
		{"the name of a variable", "type config struct{ IntervalSeconds int }\n\nfunc main() {\n\tvar cfg config\n\tflag.IntVar(&cfg.IntervalSeconds, \"pause\", 5, \"\")\n\tflag.Parse()\n\ttime.Sleep(time.Duration(cfg.IntervalSeconds))\n}", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clitest.Module(t, map[string]string{"main.go": prelude + tc.code + "\n"})
			count := func(args ...string) (all, unsupported int) {
				for _, f := range clitest.JSONReport(t, append(args, "./...")...).Findings {
					if f.Rule == report.RuleUnitlessDuration {
						all++
						if f.Confidence == report.ConfidenceUnsupported {
							unsupported++
						}
					}
				}
				return all, unsupported
			}
			if all, _ := count(); (all == 0) != tc.guessed {
				t.Errorf("a default run gives %d findings", all)
			}
			if all, unsupported := count("--confidence=unsupported"); all != 1 || (unsupported == 1) != tc.guessed {
				t.Errorf("%d findings, %d of them unsupported", all, unsupported)
			}
		})
	}
}
