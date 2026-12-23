// Package core decides what to check and what to tell the agent.
package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jmcurcio/toerail/internal/contract"
	"github.com/jmcurcio/toerail/internal/engines"
)

// maxRounds is how often one turn is sent back for a fix.
const maxRounds = 3

// Config is written by toerail init. It is the only source of settings: a
// hostile repository can set environment variables for hooks.
type Config struct {
	Git    string `json:"git"`
	Claude string `json:"claude"` // empty when there is no claude to ask
	Model  string `json:"model"`
	Home   string `json:"home"`
	User   string `json:"user"`
}

type Limits struct {
	Prompt  time.Duration
	Edit    time.Duration
	TurnEnd time.Duration
	Deep    time.Duration // for the scan two calls deep; one call deep gets the rest
}

type Runner struct {
	Limits Limits
	dir    string
	cfg    Config
}

func ConfigPath(dir string) string   { return filepath.Join(dir, "config.json") }
func OpengrepPath(dir string) string { return filepath.Join(dir, "bin", "opengrep-2.2.0") }

func Open(dir string) (*Runner, error) {
	// A relative folder would be read from the project, which could then name
	// the programs we run.
	if !filepath.IsAbs(dir) {
		return nil, errors.New("--home must be an absolute path")
	}
	raw, err := os.ReadFile(ConfigPath(dir))
	if err != nil {
		return nil, fmt.Errorf("run toerail init first: %w", err)
	}
	r := &Runner{dir: dir, Limits: Limits{
		Prompt:  25 * time.Second,
		Edit:    1500 * time.Millisecond,
		TurnEnd: 60 * time.Second,
		Deep:    40 * time.Second,
	}}
	if err := json.Unmarshal(raw, &r.cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", ConfigPath(dir), err)
	}
	for _, d := range []string{"repos", "sessions", "runs", "tmp", "empty"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// session is what one agent session remembers between hooks.
type session struct {
	Root  string
	Base  string    // tree the next check compares with
	Since time.Time // when Base was taken
	Open  bool      // a turn has started and its check has not completed
	Round int       // times this turn has been sent back
}

// job is one hook call.
type job struct {
	*Runner
	key string // stands for the session in file names
	tmp string // removed when the call ends
}

// Handle answers one event. It reports every problem in the verdict.
func (r *Runner) Handle(ctx context.Context, ev contract.Event) (v contract.Verdict) {
	start := time.Now()
	sum := sha256.Sum256([]byte(ev.Session))
	j := job{Runner: r, key: hex.EncodeToString(sum[:8])}
	defer func() {
		if p := recover(); p != nil {
			v = notChecked(contract.Failed, "internal error")
		}
		if ev.Kind == contract.TurnStart {
			return
		}
		if err := j.record(start, ev, v); err != nil {
			v.Checks = append(v.Checks, contract.Check{Name: "run record", Status: contract.Failed, Detail: err.Error()})
		}
	}()

	limit := map[contract.Kind]time.Duration{
		contract.TurnStart: r.Limits.Prompt, contract.Edit: r.Limits.Edit, contract.TurnEnd: r.Limits.TurnEnd,
	}[ev.Kind]
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()

	r.sweep()
	var err error
	if j.tmp, err = os.MkdirTemp(filepath.Join(r.dir, "tmp"), ""); err != nil {
		return notChecked(contract.Failed, err.Error())
	}
	defer os.RemoveAll(j.tmp)

	if ev.Kind == contract.TurnStart {
		return j.turnStart(ctx, ev.Cwd)
	}
	s, err := j.load()
	if errors.Is(err, fs.ErrNotExist) {
		return notChecked(contract.Skipped, "there is no snapshot from the start of this turn")
	}
	if err != nil {
		return notChecked(contract.Failed, err.Error())
	}
	ev.Root = s.Root
	if ev.Kind == contract.Edit {
		return j.edit(ctx, s, ev.Files)
	}
	return j.turnEnd(ctx, s)
}

// sweep removes copies of project code that killed hooks left behind.
func (r *Runner) sweep() {
	left, _ := filepath.Glob(filepath.Join(r.dir, "tmp", "*"))
	for _, p := range left {
		if info, err := os.Lstat(p); err == nil && time.Since(info.ModTime()) > time.Hour {
			_ = os.RemoveAll(p)
		}
	}
}

func statusOf(err error) contract.Status {
	if errors.Is(err, context.DeadlineExceeded) {
		return contract.TimedOut
	}
	return contract.Failed
}

func notChecked(status contract.Status, detail string) contract.Verdict {
	return contract.Verdict{Action: contract.Allow, Checks: []contract.Check{{Name: "snapshot", Status: status, Detail: detail}}}
}

func (j job) turnStart(ctx context.Context, cwd string) contract.Verdict {
	s, err := j.load()
	if err == nil && s.Open && j.shadow(s.Root).has(ctx, s.Base) {
		// The last turn never finished its check, because of Esc or an API
		// error. The next check then covers both turns.
		s.Round = 0
		if err := j.save(s); err != nil {
			return notChecked(contract.Failed, err.Error())
		}
		if root, err := j.root(cwd); err == nil && root != s.Root {
			return notChecked(contract.Skipped, "changes in "+root+" are not checked until the open check of "+s.Root+" is done")
		}
		return contract.Verdict{Action: contract.Allow}
	}
	root, err := j.root(cwd)
	if err != nil {
		_ = os.Remove(j.path())
		return notChecked(contract.Skipped, err.Error())
	}
	sh := j.shadow(root)
	since := time.Now()
	var base string
	if err = sh.init(ctx); err == nil {
		base, _, err = sh.snapshot(ctx)
	}
	if err == nil {
		err = j.save(session{Root: root, Base: base, Since: since, Open: true})
	}
	if err != nil {
		return notChecked(statusOf(err), err.Error())
	}
	return contract.Verdict{Action: contract.Allow}
}

// root is the nearest folder above cwd that holds .git, or cwd itself.
func (j job) root(cwd string) (string, error) {
	cwd, err := filepath.EvalSymlinks(cwd)
	if err != nil {
		return "", err
	}
	root := cwd
	for d := cwd; ; d = filepath.Dir(d) {
		if _, err := os.Lstat(filepath.Join(d, ".git")); err == nil {
			root = d
			break
		}
		if d == filepath.Dir(d) {
			break
		}
	}
	for _, private := range []string{j.cfg.Home, j.dir} {
		if real, err := filepath.EvalSymlinks(private); err == nil && inside(root, real) {
			return "", errors.New("the project folder contains your home folder or Toerail's own")
		}
	}
	return root, nil
}

func inside(dir, p string) bool {
	rel, err := filepath.Rel(dir, p)
	return err == nil && filepath.IsLocal(rel)
}

func (j job) shadow(root string) shadow {
	sum := sha256.Sum256([]byte(root))
	dir := filepath.Join(j.dir, "repos", hex.EncodeToString(sum[:8]))
	return shadow{bin: j.cfg.Git, env: j.env(), dir: dir, root: root, index: filepath.Join(dir, "index-"+j.key)}
}

func (j job) env() []string {
	return []string{"HOME=" + j.cfg.Home, "USER=" + j.cfg.User, "PATH=/usr/bin:/bin", "TMPDIR=" + j.tmp}
}

func (j job) opengrep() engines.Opengrep {
	return engines.Opengrep{Bin: OpengrepPath(j.dir), Env: j.env(), Tmp: j.tmp}
}

// edit checks single files, each on its own. Findings are advice, so it says
// nothing it is not sure of; the turn-end check comes later.
func (j job) edit(ctx context.Context, s session, files []string) contract.Verdict {
	v := contract.Verdict{Action: contract.Allow, Round: s.Round}
	now := map[string][]byte{}
	for _, f := range files {
		real, err := filepath.EvalSymlinks(f)
		if err != nil || !isCode(f) && !isCode(real) {
			continue
		}
		if !inside(s.Root, real) {
			v.Checks = append(v.Checks, contract.Check{Name: "edit scan", Status: contract.Skipped, Detail: f + " is outside the project folder"})
			continue
		}
		if !isCode(real) {
			v.Checks = append(v.Checks, contract.Check{Name: "edit scan", Status: contract.Skipped, Detail: f + " is a link to a file that is not code"})
			continue
		}
		rel, _ := filepath.Rel(s.Root, real)
		if content, err := os.ReadFile(real); err == nil {
			now[filepath.ToSlash(rel)] = content
		}
	}
	if len(now) == 0 {
		return v
	}
	found, check := j.scanFiles(ctx, "new", now, 0)
	if len(found) > 0 {
		sh := j.shadow(s.Root)
		base, err := sh.list(ctx, s.Base)
		var before map[string][]byte
		if err == nil {
			before, err = sh.read(ctx, base, paths(now))
		}
		var known []contract.Finding
		baseCheck := contract.Check{Status: contract.Failed}
		if err == nil {
			known, baseCheck = j.scanFiles(ctx, "base", before, 0)
		}
		if !finished(baseCheck) {
			found = nil
			check.Status, check.Detail = contract.TimedOut, "stopped at its time limit"
		}
		found = without(found, known)
	}
	v.Findings, v.Checks = found, append(v.Checks, check)
	if len(found) > 0 {
		v.Action = contract.Advise
	}
	return v
}

// scanFiles writes files to a folder of its own and scans it.
func (j job) scanFiles(ctx context.Context, name string, files map[string][]byte, depth int) ([]contract.Finding, contract.Check) {
	dir := filepath.Join(j.tmp, name)
	var code []string
	for p, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			return nil, contract.Check{Name: "opengrep", Status: contract.Failed, Detail: err.Error()}
		}
		if err := os.WriteFile(full, content, 0o600); err != nil {
			return nil, contract.Check{Name: "opengrep", Status: contract.Failed, Detail: err.Error()}
		}
		if isCode(p) {
			code = append(code, p)
		}
	}
	if len(code) == 0 {
		return nil, contract.Check{Name: "opengrep", Status: contract.Ran}
	}
	return j.opengrep().Scan(ctx, dir, code, depth)
}

// finished reports whether a scan looked at everything it could. A partial
// scan did; the other states mean it stopped.
func finished(c contract.Check) bool {
	return c.Status == contract.Ran || c.Status == contract.Partial
}

func without(found, known []contract.Finding) []contract.Finding {
	old := map[string]bool{}
	for _, f := range known {
		old[f.ID] = true
	}
	var fresh []contract.Finding
	for _, f := range found {
		if !old[f.ID] {
			fresh = append(fresh, f)
		}
	}
	return fresh
}

func (j job) path() string { return filepath.Join(j.dir, "sessions", j.key+".json") }

func (j job) load() (session, error) {
	var s session
	raw, err := os.ReadFile(j.path())
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal(raw, &s)
}

func (j job) save(s session) error { return WriteJSON(j.path(), j.tmp, s) }

func (j job) record(start time.Time, ev contract.Event, v contract.Verdict) error {
	name := strings.ReplaceAll(start.UTC().Format("20060102T150405.000000000"), ".", "") + "-" + j.key + ".json"
	return WriteJSON(filepath.Join(j.dir, "runs", name), filepath.Join(j.dir, "tmp"), struct {
		Time    time.Time        `json:"time"`
		Millis  int64            `json:"millis"`
		Event   contract.Event   `json:"event"`
		Verdict contract.Verdict `json:"verdict"`
	}{start, time.Since(start).Milliseconds(), ev, v})
}

// WriteJSON replaces path in one step, so a reader never sees half a file. It
// needs a folder for the new file on the same disk.
func WriteJSON(path, tmp string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(tmp, "")
	if err != nil {
		return err
	}
	_, err = f.Write(raw)
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
