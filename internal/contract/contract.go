// Package contract holds the types every other package shares. The owner
// approves changes to it.
package contract

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

type Kind string

const (
	TurnStart Kind = "turn_start"
	Edit      Kind = "edit"
	Install   Kind = "install"
	TurnEnd   Kind = "turn_end"
)

type Event struct {
	Kind    Kind     `json:"kind"`
	Agent   string   `json:"agent"`
	Session string   `json:"session"`
	Cwd     string   `json:"cwd"`               // where the agent is now; it can move
	Root    string   `json:"root"`              // set by the core, not the adapter
	Files   []string `json:"files,omitempty"`   // edit only
	Command string   `json:"command,omitempty"` // install only
}

type Level string

const (
	High   Level = "high"
	Medium Level = "medium"
	Low    Level = "low"
)

type Finding struct {
	ID         string `json:"id"` // hash of rule, path, normalized code and data source
	Rule       string `json:"rule"`
	CWE        string `json:"cwe"`
	Severity   Level  `json:"severity"`
	Confidence Level  `json:"confidence"`
	Path       string `json:"path"` // the unsafe call; may be a file the agent did not touch
	Line       int    `json:"line"`
	Source     string `json:"source,omitempty"`  // path:line where the data enters
	Package    string `json:"package,omitempty"` // name@version; package check only
	Message    string `json:"message"`           // never quotes scanned code
	Engine     string `json:"engine"`
}

// Blocks reports whether the finding goes back to the agent at turn end.
func (f Finding) Blocks() bool {
	return f.Engine == "gitleaks" || f.Severity == High && f.Confidence == High
}

// IDs makes finding IDs. It numbers findings that are otherwise identical, so
// a second copy of an old flaw gets an ID of its own. Use one per scan and
// call it in a stable order.
type IDs map[string]int

func (n IDs) Next(parts ...string) string {
	for i, p := range parts {
		parts[i] = strings.Join(strings.Fields(p), " ")
	}
	key := strings.Join(parts, "\x00")
	sum := sha256.Sum256(fmt.Appendf(nil, "%s\x00%d", key, n[key]))
	n[key]++
	return hex.EncodeToString(sum[:8])
}

type Status string

const (
	Ran      Status = "ran"
	Partial  Status = "partial"
	Skipped  Status = "skipped"
	TimedOut Status = "timed_out"
	Failed   Status = "failed"
)

type Check struct {
	Name    string  `json:"name"`
	Status  Status  `json:"status"`
	Detail  string  `json:"detail,omitempty"`
	Millis  int64   `json:"millis"`
	CostUSD float64 `json:"cost_usd,omitempty"` // reviewer only
	Quiet   bool    `json:"quiet,omitempty"`    // the gap is routine: record it, but do not tell the developer
}

type Action string

const (
	Allow    Action = "allow"
	Advise   Action = "advise"
	Ask      Action = "ask"
	Block    Action = "block"
	HandOver Action = "hand_over"
)

type Verdict struct {
	Action   Action    `json:"action"`
	Findings []Finding `json:"findings"`
	Checks   []Check   `json:"checks"`
	Round    int       `json:"round"` // 0 to 3
}
