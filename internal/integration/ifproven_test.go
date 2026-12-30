package integration

import (
	"slices"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// nilResults has a proven and a likely finding of nil-result-use: a server selects the status, but the caller of find possibly knows that
// the file exists.
const nilResults = `package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
)

func main() {
	Text(os.Args[1])
	show(os.Args[2])
}

func raw(address string) (io.ReadCloser, error) {
	resp, err := http.Get(address)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNoContent {
		resp.Body.Close()
		return nil, nil
	}
	return resp.Body, nil
}

func Text(address string) (string, error) {
	body, err := raw(address)
	if err != nil {
		return "", err
	}
	defer body.Close()
	data, err := io.ReadAll(body)
	return string(data), err
}

type config struct{ text string }

func find(name string) (*config, error) {
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &config{string(data)}, nil
}

func show(name string) {
	c, err := find(name)
	if err != nil {
		return
	}
	fmt.Println(c.text)
}
`

// TestIfProven checks that the selection of a module shows only the proven findings of a rule with report.IfProven, and that the name of
// the rule shows all of them.
func TestIfProven(t *testing.T) {
	t.Parallel()
	dir := clitest.WriteModule(t, map[string]string{"main.go": nilResults})
	hidden, all := []string{report.ConfidenceProven}, []string{report.ConfidenceLikely, report.ConfidenceProven}
	for _, tc := range []struct {
		flags []string
		want  []string // the levels of the findings
	}{
		{nil, hidden},
		{[]string{"--enable=leaks"}, hidden},
		{[]string{"--enable=leaks,nil-result-use"}, all},
		{[]string{"--enable=all"}, all},
		{[]string{"--confidence=unsupported"}, []string{report.ConfidenceProven, report.ConfidenceUnsupported}},
	} {
		var got []string
		for _, f := range clitest.JSONReportIn(t, dir, append(tc.flags, "./...")...).Findings {
			if f.Rule == report.RuleNilResultUse {
				got = append(got, f.Confidence)
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%v: got the levels %v, want %v", tc.flags, got, tc.want)
		}
	}
}
