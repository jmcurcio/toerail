package rules_test

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jmcurcio/toerail/internal/contract"
	"github.com/jmcurcio/toerail/internal/engines"
	"github.com/jmcurcio/toerail/internal/testenv"
)

// The examples mark each unsafe call UNSAFE and each safe one SAFE. Both the
// edit check (depth 0) and the turn-end check must find exactly the first.
func TestExamples(t *testing.T) {
	examples := map[string]string{
		"command_injection.py": "CWE-78", "command_injection.ts": "CWE-78",
		"sql_injection.py": "CWE-89", "sql_injection.ts": "CWE-89",
	}
	var files, want []string
	for name, cwe := range examples {
		files = append(files, name)
		raw, err := os.ReadFile(filepath.Join("examples", name))
		if err != nil {
			t.Fatal(err)
		}
		unsafe, safe := 0, 0
		for i, line := range strings.Split(string(raw), "\n") {
			switch {
			case strings.HasSuffix(line, " UNSAFE"):
				unsafe++
				want = append(want, fmt.Sprintf("%s:%d %s high", name, i+1, cwe))
			case strings.HasSuffix(line, " SAFE"):
				safe++
			}
		}
		if unsafe < 3 || safe < 3 {
			t.Errorf("%s has %d unsafe and %d safe examples, want at least 3 of each", name, unsafe, safe)
		}
	}
	slices.Sort(want)

	bin := testenv.Opengrep(t)
	for _, depth := range []int{0, 2} {
		tmp := t.TempDir()
		og := engines.Opengrep{Bin: bin, Env: []string{"HOME=" + tmp, "PATH=/usr/bin:/bin", "TMPDIR=" + tmp}, Tmp: tmp}
		found, check := og.Scan(t.Context(), "examples", files, depth)
		if check.Status != contract.Ran {
			t.Errorf("depth %d: %+v", depth, check)
		}
		var got []string
		for _, f := range found {
			got = append(got, fmt.Sprintf("%s:%d %s %s", f.Path, f.Line, f.CWE, f.Confidence))
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("depth %d: got\n%s\nwant\n%s", depth, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
}
