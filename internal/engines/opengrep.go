// Package engines runs the scanners.
package engines

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jmcurcio/toerail/internal/contract"
	"github.com/jmcurcio/toerail/internal/proc"
	"github.com/jmcurcio/toerail/rules"
)

// PastDepth is the one gap that most real projects have on most turns.
const PastDepth = "some call chains are longer than the search depth"

type Opengrep struct {
	Bin string
	Env []string
	Tmp string // private folder, outside every scanned one
}

type location struct {
	Path  string
	Start struct{ Line int }
	End   struct{ Line int }
}

type output struct {
	Results []struct {
		CheckID string `json:"check_id"`
		location
		Extra struct {
			Message  string
			Metadata struct {
				CWE                  string
				Severity, Confidence contract.Level
			}
			Trace []struct {
				Kind     string
				Location location
			} `json:"dataflow_trace"`
		}
	}
	Errors []struct {
		Type    any // a name, or a list that starts with one
		Path    string
		Message string
	}
	Paths struct{ Scanned []string }
}

// Scan checks dir, which must hold files and nothing else that Opengrep would
// read as code. It follows calls depth deep across files; 0 means each file
// alone.
func (o Opengrep) Scan(ctx context.Context, dir string, files []string, depth int) ([]contract.Finding, contract.Check) {
	start := time.Now()
	found, status, detail := o.scan(ctx, dir, files, depth)
	return found, contract.Check{Name: "opengrep", Status: status, Detail: detail, Millis: time.Since(start).Milliseconds(), Quiet: detail == PastDepth}
}

func (o Opengrep) scan(ctx context.Context, dir string, files []string, depth int) ([]contract.Finding, contract.Status, string) {
	config := filepath.Join(o.Tmp, "rules.yaml")
	if err := os.WriteFile(config, rules.Injection, 0o600); err != nil {
		return nil, contract.Failed, err.Error()
	}
	argv := []string{o.Bin, "scan", "--config", config, "--json", "--quiet", "--dataflow-traces",
		"--disable-nosem", "--x-ignore-semgrepignore-files", "--no-git-ignore", "--max-target-bytes=0"}
	if depth > 0 {
		argv = append(argv, "--enable-interfile", "--interfile-dedup-by=source-sink", fmt.Sprintf("--interfile-depth=%d", depth))
	} else {
		argv = append(argv, "--taint-intrafile")
	}
	raw, _, err := proc.Run(ctx, o.Env, dir, nil, append(argv, ".")...)
	if errors.Is(err, context.DeadlineExceeded) {
		return nil, contract.TimedOut, "stopped at its time limit"
	}
	if err != nil {
		return nil, contract.Failed, err.Error()
	}
	var out output
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, contract.Failed, "its output was not valid JSON"
	}
	if gaps := out.gaps(files); len(gaps) > 0 {
		return out.findings(dir), contract.Partial, strings.Join(gaps, "; ")
	}
	return out.findings(dir), contract.Ran, ""
}

// gaps says what the scan was asked to cover and did not. Opengrep exits 0 in
// all these cases.
func (out output) gaps(files []string) []string {
	var gaps []string
	scanned := map[string]bool{}
	for _, p := range out.Paths.Scanned {
		scanned[filepath.Clean(p)] = true
	}
	var missing []string
	for _, f := range files {
		if !scanned[f] {
			missing = append(missing, f)
		}
	}
	if len(missing) > 0 {
		gaps = append(gaps, "not scanned: "+list(missing))
	}

	broken, other, short := map[string]bool{}, map[string]bool{}, false
	for _, e := range out.Errors {
		kind, _ := e.Type.(string)
		if l, ok := e.Type.([]any); ok && len(l) > 0 {
			kind, _ = l[0].(string)
		}
		switch {
		case e.Path != "": // first, because the message then quotes a name from the project
			broken[filepath.Clean(e.Path)] = true
		case strings.Contains(e.Message, "the interfile search stopped at depth"):
			short = true
		default:
			other[kind] = true
		}
	}
	if len(broken) > 0 {
		gaps = append(gaps, "not fully parsed: "+list(slices.Sorted(maps.Keys(broken))))
	}
	if len(other) > 0 {
		gaps = append(gaps, "Opengrep reported "+list(slices.Sorted(maps.Keys(other))))
	}
	if short {
		gaps = append(gaps, PastDepth)
	}
	return gaps
}

func (out output) findings(dir string) []contract.Finding {
	code := reader(dir)
	res := out.Results
	source := func(i int) location {
		for _, t := range res[i].Extra.Trace {
			if t.Kind == "source" {
				return t.Location
			}
		}
		return location{}
	}
	sort.SliceStable(res, func(i, j int) bool {
		a, b := res[i], res[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Start.Line != b.Start.Line {
			return a.Start.Line < b.Start.Line
		}
		return source(i).Start.Line < source(j).Start.Line
	})

	ids := contract.IDs{}
	var found []contract.Finding
	for i, r := range res {
		src := source(i)
		// Opengrep prefixes a rule's name with the folder it was read from.
		rule := r.CheckID[strings.LastIndex(r.CheckID, ".")+1:]
		f := contract.Finding{
			ID:         ids.Next(rule, r.Path, code(r.location), src.Path, code(src)),
			Rule:       rule,
			CWE:        r.Extra.Metadata.CWE,
			Severity:   r.Extra.Metadata.Severity,
			Confidence: r.Extra.Metadata.Confidence,
			Path:       r.Path,
			Line:       r.Start.Line,
			Message:    r.Extra.Message,
			Engine:     "opengrep",
		}
		if src.Path != "" {
			f.Source = fmt.Sprintf("%s:%d", src.Path, src.Start.Line)
		}
		found = append(found, f)
	}
	return found
}

// reader returns the lines at a location in dir.
func reader(dir string) func(location) string {
	files := map[string][]string{}
	return func(l location) string {
		if l.Path == "" {
			return ""
		}
		lines, ok := files[l.Path]
		if !ok {
			b, _ := os.ReadFile(filepath.Join(dir, l.Path))
			lines = strings.Split(string(b), "\n")
			files[l.Path] = lines
		}
		if l.Start.Line < 1 || l.End.Line > len(lines) || l.Start.Line > l.End.Line {
			return ""
		}
		return strings.Join(lines[l.Start.Line-1:l.End.Line], "\n")
	}
}

// list names the first few items and counts the rest.
func list(items []string) string {
	const show = 3
	if len(items) <= show {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(items[:show], ", "), len(items)-show)
}
