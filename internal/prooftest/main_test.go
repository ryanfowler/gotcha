package prooftest

import (
	"os"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
)

func TestMain(m *testing.M) {
	os.Exit(clitest.Main(m))
}
