package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jmcurcio/toerail/internal/contract"
	"github.com/jmcurcio/toerail/internal/engines"
	"github.com/jmcurcio/toerail/internal/review"
)

// change is what one turn did to a project.
type change struct {
	shadow
	base, now         string
	baseTree, nowTree tree
}

func (j job) turnEnd(ctx context.Context, s session) contract.Verdict {
	v := contract.Verdict{Action: contract.Allow, Round: s.Round}
	now := time.Now()
	if !s.Open {
		// The agent went on after a check without a new prompt. Until this
		// check completes, the next prompt must not take a new snapshot.
		s.Open = true
		if err := j.save(s); err != nil {
			return notChecked(contract.Failed, err.Error())
		}
	}
	c := change{shadow: j.shadow(s.Root), base: s.Base}
	var gap string
	var err error
	if c.now, gap, err = c.snapshot(ctx); err == nil {
		if c.baseTree, err = c.list(ctx, c.base); err == nil {
			c.nowTree, err = c.list(ctx, c.now)
		}
	}
	if err != nil {
		return notChecked(statusOf(err), err.Error())
	}
	for p, b := range c.nowTree {
		// ponytail: git stores a nested repository as a link, so its files
		// stay unseen. Snapshot each one with its own index if that matters.
		if b.mode == nested {
			gap = strings.TrimPrefix(gap+"; the nested git repository "+p+" is not covered", "; ")
		}
		if b.mode == "120000" && isCode(p) && (b != c.baseTree[p] || c.writtenThrough(p, s.Since)) {
			gap = strings.TrimPrefix(gap+"; the link "+p+" is not followed", "; ")
		}
	}
	if gap != "" {
		v.Checks = append(v.Checks, contract.Check{Name: "snapshot", Status: contract.Partial, Detail: gap})
	}

	scanned := true
	if changed := c.files(); slices.ContainsFunc(changed, func(p string) bool { return isCode(p) }) {
		var opinions []contract.Finding
		var reviewer contract.Check
		var wg sync.WaitGroup
		wg.Go(func() {
			// A panic here would end the program with exit code 2, which
			// Claude Code reads as a block.
			defer func() {
				if recover() != nil {
					reviewer = contract.Check{Name: "reviewer", Status: contract.Failed, Detail: "internal error"}
				}
			}()
			opinions, reviewer = j.review(ctx, c, changed)
		})
		found, scan := j.scan(ctx, c, changed)
		wg.Wait()
		scanned = finished(scan)
		v.Findings = append(found, opinions...)
		v.Checks = append(v.Checks, scan, reviewer)
	}

	if errors.Is(ctx.Err(), context.Canceled) {
		// The developer pressed Esc. The snapshot stays, so the next check
		// covers this turn too.
		return v
	}
	blocking := slices.ContainsFunc(v.Findings, contract.Finding.Blocks)
	switch {
	case blocking && s.Round < maxRounds:
		v.Action = contract.Block
		s.Round++
		v.Round, s.Open = s.Round, true
	default:
		if blocking {
			v.Action = contract.HandOver
		} else if len(v.Findings) > 0 {
			v.Action = contract.Advise
		}
		s.Round, s.Open = 0, !scanned
		if scanned {
			s.Base, s.Since = c.now, now
		}
	}
	if err := j.save(s); err != nil {
		v.Checks = append(v.Checks, contract.Check{Name: "session state", Status: contract.Failed, Detail: err.Error()})
	}
	return v
}

// writtenThrough reports whether a file that a link leads to has changed since
// the last snapshot and is not checked under its own name.
func (c change) writtenThrough(link string, since time.Time) bool {
	real, err := filepath.EvalSymlinks(filepath.Join(c.root, filepath.FromSlash(link)))
	if err != nil {
		return false
	}
	if rel, err := filepath.Rel(c.root, real); err == nil {
		target := filepath.ToSlash(rel)
		if b, ok := c.nowTree[target]; ok {
			return !isCode(target) && b != c.baseTree[target]
		}
	}
	// The snapshot does not hold it: it is outside the project, or ignored.
	info, err := os.Stat(real)
	return err == nil && info.Mode().IsRegular() && !info.ModTime().Before(since)
}

// files lists the regular files that the turn added, changed or deleted.
func (c change) files() []string {
	var changed []string
	for p, b := range c.nowTree {
		if b.regular() && b != c.baseTree[p] {
			changed = append(changed, p)
		}
	}
	for p, b := range c.baseTree {
		if _, ok := c.nowTree[p]; !ok && b.regular() {
			changed = append(changed, p)
		}
	}
	slices.Sort(changed)
	return changed
}

// scan runs Opengrep on the changed code and what surrounds it, and keeps
// what the turn added.
func (j job) scan(ctx context.Context, c change, changed []string) ([]contract.Finding, contract.Check) {
	start := time.Now()
	found, check := j.scanChange(ctx, c, changed)
	check.Name, check.Millis = "opengrep", time.Since(start).Milliseconds()
	return found, check
}

func (j job) scanChange(ctx context.Context, c change, changed []string) ([]contract.Finding, contract.Check) {
	failed := func(err error) ([]contract.Finding, contract.Check) {
		return nil, contract.Check{Status: statusOf(err), Detail: err.Error()}
	}
	// ponytail: reads all of the project's code each turn. Cache the graph
	// by blob id if a very large repository makes this slow.
	code, err := c.read(ctx, c.nowTree, slices.DeleteFunc(paths(c.nowTree), func(p string) bool { return !isCode(p) }))
	if err != nil {
		return failed(err)
	}
	changed = slices.DeleteFunc(slices.Clone(changed), func(p string) bool { return code[p] == nil })
	graph := newGraph(ctx, code)

	var files []string
	var found []contract.Finding
	var check contract.Check
	depth := 2
	for ; depth > 0; depth-- {
		scanCtx, cancel := ctx, context.CancelFunc(func() {})
		if depth == 2 {
			scanCtx, cancel = context.WithTimeout(ctx, j.Limits.Deep)
		}
		reached, cut := graph.reach(changed, depth)
		files = append(reached, pathSettings(c.nowTree)...)
		content, err := c.read(scanCtx, c.nowTree, files)
		if err != nil {
			cancel()
			return failed(err)
		}
		found, check = j.scanFiles(scanCtx, fmt.Sprint("new", depth), content, depth)
		cancel()
		if cut && check.Status == contract.Ran {
			check.Status, check.Detail, check.Quiet = contract.Partial, engines.PastDepth, true
		}
		if check.Status != contract.TimedOut || ctx.Err() != nil {
			break
		}
	}
	if depth == 1 && finished(check) {
		check.Status, check.Quiet = contract.Partial, false
		check.Detail = strings.TrimSuffix("followed calls one deep only, because two deep took too long; "+check.Detail, "; ")
	}
	if len(found) == 0 {
		return found, check
	}

	before, err := c.read(ctx, c.baseTree, files)
	if err != nil {
		return unsure(found, check)
	}
	known, baseCheck := j.scanFiles(ctx, "base", before, depth)
	if !finished(baseCheck) {
		return unsure(found, check)
	}
	return without(found, known), check
}

// unsure turns findings into advice when nobody could tell old from new.
func unsure(found []contract.Finding, check contract.Check) ([]contract.Finding, contract.Check) {
	for i := range found {
		if found[i].Confidence == contract.High {
			found[i].Confidence = contract.Medium
		}
	}
	check.Status, check.Quiet = contract.Partial, false
	check.Detail = strings.TrimPrefix(check.Detail+"; could not compare with the code before this turn, so findings may be old", "; ")
	return found, check
}

// pathSettings lists the files that tell Opengrep what an import such as
// "@/lib/db" means.
func pathSettings(t tree) []string {
	return slices.DeleteFunc(paths(t), func(p string) bool {
		tsconfig, _ := path.Match("tsconfig*.json", path.Base(p))
		return !tsconfig && path.Base(p) != "jsconfig.json"
	})
}

// The reviewer reads at most this many bytes, from this many files.
const (
	maxReview      = 150_000
	maxReviewFiles = 200
)

// media files hold no code, so leaving them out needs no notice.
var media = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".avif": true, ".ico": true, ".bmp": true,
	".mp3": true, ".mp4": true, ".mov": true, ".wav": true, ".webm": true, ".pdf": true,
	".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
}

// mayHoldSecrets goes by the names that such files usually have.
func mayHoldSecrets(p string) bool {
	base := strings.ToLower(path.Base(p))
	switch path.Ext(base) {
	case ".example", ".sample", ".template":
		return false
	case ".pem", ".key", ".p12", ".pfx":
		return true
	}
	return base == ".env" || strings.HasPrefix(base, ".env.") || strings.HasPrefix(base, "id_rsa") || strings.HasPrefix(base, "id_ed25519") ||
		slices.Contains([]string{".npmrc", ".pypirc", ".netrc", ".pgpass", "credentials"}, base)
}

func (j job) review(ctx context.Context, c change, changed []string) ([]contract.Finding, contract.Check) {
	failed := func(err error) ([]contract.Finding, contract.Check) {
		return nil, contract.Check{Name: "reviewer", Status: statusOf(err), Detail: err.Error()}
	}
	size, err := c.sizes(ctx, c.nowTree, changed)
	if err != nil {
		return failed(err)
	}
	// The diff of a large file that was deleted is large too.
	oldSize, err := c.sizes(ctx, c.baseTree, changed)
	if err != nil {
		return failed(err)
	}
	var private, omitted int
	changed = slices.DeleteFunc(slices.Clone(changed), func(p string) bool {
		switch {
		case media[strings.ToLower(path.Ext(p))]:
		case mayHoldSecrets(p):
			private++
		case max(size[p], oldSize[p]) > maxReview:
			omitted++
		default:
			return false
		}
		return true
	})
	// Code goes first, so that a large lock file cannot push it out.
	rank := func(p string) int {
		if isCode(p) {
			return 0
		}
		return 1
	}
	changed = slices.SortedStableFunc(slices.Values(changed), func(a, b string) int { return rank(a) - rank(b) })
	if len(changed) > maxReviewFiles {
		omitted += len(changed) - maxReviewFiles
		changed = changed[:maxReviewFiles]
	}
	content, err := c.read(ctx, c.nowTree, changed)
	if err != nil {
		return failed(err)
	}
	var files []review.File
	total, binary := 0, 0
	for _, p := range changed {
		if !isCode(p) && bytes.IndexByte(content[p], 0) >= 0 {
			binary++
			continue
		}
		f := review.File{Path: p, Content: string(content[p])}
		if total+len(f.Content) <= maxReview && c.baseTree[p].regular() {
			if f.Diff, err = c.diff(ctx, c.base, c.now, p); err != nil {
				return failed(err)
			}
		}
		if total+len(f.Content)+len(f.Diff) > maxReview {
			omitted++
			continue
		}
		total += len(f.Content) + len(f.Diff)
		files = append(files, f)
	}
	r := review.Reviewer{Claude: j.cfg.Claude, Model: j.cfg.Model, Env: j.env(), Dir: filepath.Join(j.dir, "empty")}
	var gaps []string
	for _, g := range []struct {
		n    int
		what string
	}{{omitted, "past the size limit"}, {private, "not sent, because they may hold secrets"}, {binary, "binary"}} {
		if g.n > 0 {
			gaps = append(gaps, fmt.Sprintf("changed files %s: %d", g.what, g.n))
		}
	}
	return r.Review(ctx, files, gaps)
}

func paths[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for p := range m {
		out = append(out, p)
	}
	return out
}
