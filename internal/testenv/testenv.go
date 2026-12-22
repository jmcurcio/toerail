// Package testenv finds programs that tests need.
package testenv

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/jmcurcio/toerail/internal/core"
)

// Opengrep returns the path of the pinned Opengrep. CI must have it.
func Opengrep(t testing.TB) string {
	t.Helper()
	bin := os.Getenv("TOERAIL_TEST_OPENGREP")
	if bin == "" {
		home, _ := os.UserHomeDir()
		bin = core.OpengrepPath(filepath.Join(home, ".toerail"))
	}
	if _, err := os.Stat(bin); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("Opengrep is required in CI: ", err)
		}
		t.Skip("run toerail init, or set TOERAIL_TEST_OPENGREP: ", err)
	}
	return bin
}
