package ui

import (
	"os/exec"
	"strings"
	"testing"
)

// TestApp runs the tests of static/app.js. They need Node.js, but no package.
func TestApp(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("no Node.js:", err)
	}
	out, err := exec.CommandContext(t.Context(), node, "--test", "testdata/app_test.js").CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	t.Logf("%s", out)
}

// TestAppAddsNoHTML checks that the page cannot make HTML from the text of a
// report, also if Node.js is not available.
func TestAppAddsNoHTML(t *testing.T) {
	src, err := static.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "DOMParser", "createContextualFragment", "eval("} {
		if strings.Contains(string(src), name) {
			t.Errorf("app.js uses %s", name)
		}
	}
}
