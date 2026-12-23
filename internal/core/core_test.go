package core_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jmcurcio/toerail/internal/contract"
	"github.com/jmcurcio/toerail/internal/core"
	"github.com/jmcurcio/toerail/internal/testenv"
)

// project is a developer's project with Toerail set up for it.
type project struct {
	*testing.T
	*core.Runner
	dir, home, root string
}

const noFindings = `{"structured_output":{"findings":[]},"total_cost_usd":0.01}`

// setUp makes a project whose reviewer is a shell script.
func setUp(t *testing.T, claude string, files map[string]string) project {
	t.Helper()
	dir, home := t.TempDir(), t.TempDir()
	script := filepath.Join(home, "claude")
	write(t, script, "#!/bin/sh\n"+claude)
	if err := os.Chmod(script, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(testenv.Opengrep(t), core.OpengrepPath(dir)); err != nil {
		t.Fatal(err)
	}
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := json.Marshal(core.Config{Git: git, Claude: script, Model: "sonnet", Home: home, User: "dev"})
	write(t, core.ConfigPath(dir), string(cfg))
	r, err := core.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	p := project{t, r, dir, home, t.TempDir()}
	p.write(files)
	return p
}

func newProject(t *testing.T, files map[string]string) project {
	return setUp(t, "cat >/dev/null; echo '"+noFindings+"'", files)
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (p project) write(files map[string]string) {
	p.Helper()
	for name, content := range files {
		write(p.T, filepath.Join(p.root, name), content)
	}
}

func (p project) send(kind contract.Kind, files ...string) contract.Verdict {
	p.Helper()
	return p.Handle(p.Context(), contract.Event{Kind: kind, Agent: "claude-code", Session: "s1", Cwd: p.root, Files: files})
}

func (p project) start() {
	p.Helper()
	if v := p.send(contract.TurnStart); len(v.Checks) > 0 {
		p.Fatalf("turn start: %+v", v)
	}
}

func (p project) stop() contract.Verdict { p.Helper(); return p.send(contract.TurnEnd) }

// expect checks the action and the path:line of each finding.
func (p project) expect(v contract.Verdict, action contract.Action, places ...string) {
	p.Helper()
	var got []string
	for _, f := range v.Findings {
		got = append(got, f.Path+":"+itoa(f.Line))
	}
	if v.Action != action || strings.Join(got, " ") != strings.Join(places, " ") {
		p.Fatalf("got %s %v, want %s %v\nchecks: %+v", v.Action, got, action, places, v.Checks)
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func (p project) expectCheck(v contract.Verdict, name string, status contract.Status, detail string) {
	p.Helper()
	for _, c := range v.Checks {
		if c.Name == name && c.Status == status && strings.Contains(c.Detail, detail) {
			return
		}
	}
	p.Fatalf("no check %q %s with %q in %+v", name, status, detail, v.Checks)
}

const (
	helper     = "import os\n\n\ndef run(cmd):\n    os.system(cmd)\n"
	safeHelper = "import subprocess\n\n\ndef run(cmd):\n    subprocess.run([\"echo\", cmd])\n"
	route      = "from flask import request\nfrom app.helper import run\n\n\n@app.post(\"/run\")\ndef go():\n    run(request.form[\"cmd\"])\n"
	flaw       = "import os\nfrom flask import request\n\n\n@app.get(\"/ping\")\ndef ping():\n    os.system(\"ping \" + request.args[\"host\"])\n"
)

func TestFlawWrittenByAShellCommandIsSentBack(t *testing.T) {
	t.Parallel()
	p := newProject(t, map[string]string{"README.md": "hi"})
	p.start()
	p.write(map[string]string{"web/ping.py": flaw})
	v := p.stop()
	p.expect(v, contract.Block, "web/ping.py:7")
	f := v.Findings[0]
	if f.CWE != "CWE-78" || f.Source != "web/ping.py:7" || f.ID == "" || f.Engine != "opengrep" {
		t.Errorf("finding: %+v", f)
	}
	p.expectCheck(v, "opengrep", contract.Ran, "")

	p.write(map[string]string{"web/ping.py": strings.Replace(flaw, `os.system("ping " + request.args["host"])`, `subprocess.run(["ping", request.args["host"]])`, 1)})
	v = p.stop()
	p.expect(v, contract.Allow)
	if v.Round != 1 {
		t.Errorf("round %d, want 1", v.Round)
	}
}

func TestNewRouteThatCallsAnOldUnsafeHelperIsFound(t *testing.T) {
	t.Parallel()
	p := newProject(t, map[string]string{"app/helper.py": helper})
	p.start()
	p.write(map[string]string{"app/views.py": route})
	v := p.stop()
	p.expect(v, contract.Block, "app/helper.py:5")
	if v.Findings[0].Source != "app/views.py:7" {
		t.Errorf("source %q", v.Findings[0].Source)
	}
}

func TestHelperMadeUnsafeIsFoundThroughItsUntouchedCaller(t *testing.T) {
	t.Parallel()
	p := newProject(t, map[string]string{"app/helper.py": safeHelper, "app/views.py": route})
	p.start()
	p.write(map[string]string{"app/helper.py": helper})
	p.expect(p.stop(), contract.Block, "app/helper.py:5")
}

func TestTypeScriptPathAliasIsFollowed(t *testing.T) {
	t.Parallel()
	p := newProject(t, map[string]string{
		"tsconfig.json":  `{"compilerOptions":{"baseUrl":".","paths":{"@/*":["./src/*"]}}}`,
		"src/lib/run.ts": "import { exec } from 'child_process';\nexport function run(c: string) {\n  exec(c);\n}\n",
	})
	p.start()
	p.write(map[string]string{"src/app/route.ts": "import { run } from '@/lib/run';\nexport async function POST(request: Request) {\n  run((await request.json()).cmd);\n}\n"})
	p.expect(p.stop(), contract.Block, "src/lib/run.ts:3")
}

func TestOnlyNewFlawsAreReported(t *testing.T) {
	t.Parallel()
	p := newProject(t, map[string]string{"old.py": flaw, "both.py": flaw})
	p.start()
	// The old flaw moves down, and other code changes around it.
	moved := strings.Replace(flaw, "import os\n", "import os\nimport sys\n\nLIMIT = 3\n", 1)
	p.write(map[string]string{"both.py": moved})
	p.expect(p.stop(), contract.Allow)

	p.start()
	p.write(map[string]string{"both.py": moved + "\n\n@app.get(\"/again\")\ndef again():\n    os.system(\"ping \" + request.args[\"host\"])\n"})
	p.expect(p.stop(), contract.Block, "both.py:15")
}

func TestSwappingOneFlawForAnotherIsReported(t *testing.T) {
	t.Parallel()
	p := newProject(t, map[string]string{"ping.py": flaw})
	p.start()
	p.write(map[string]string{"ping.py": strings.Replace(flaw, `os.system("ping " + request.args["host"])`, `os.popen("dig " + request.args["name"])`, 1)})
	p.expect(p.stop(), contract.Block, "ping.py:7")
}

func TestFlawFromAnInterruptedTurnIsFoundAfterTheNext(t *testing.T) {
	t.Parallel()
	p := newProject(t, nil)
	p.start()
	p.write(map[string]string{"ping.py": flaw})
	p.start() // the developer pressed Esc and typed something else
	p.write(map[string]string{"other.py": "x = 1\n"})
	p.expect(p.stop(), contract.Block, "ping.py:7")
}

func TestThreeRoundsThenHandOver(t *testing.T) {
	t.Parallel()
	p := newProject(t, nil)
	p.start()
	p.write(map[string]string{"ping.py": flaw})
	for round := 1; round <= 3; round++ {
		v := p.stop()
		p.expect(v, contract.Block, "ping.py:7")
		if v.Round != round {
			t.Fatalf("round %d, want %d", v.Round, round)
		}
	}
	p.expect(p.stop(), contract.HandOver, "ping.py:7")
	p.start()
	p.write(map[string]string{"other.py": "x = 1\n"})
	p.expect(p.stop(), contract.Allow)
}

func TestANewPromptStartsTheRoundsAgain(t *testing.T) {
	t.Parallel()
	p := newProject(t, nil)
	p.start()
	p.write(map[string]string{"ping.py": flaw})
	p.stop()
	p.stop()
	p.start() // the developer pressed Esc and typed something else
	if v := p.stop(); v.Round != 1 {
		t.Errorf("round %d, want 1", v.Round)
	}
}

func TestTheProjectCannotHideAFinding(t *testing.T) {
	t.Parallel()
	seen := filepath.Join(t.TempDir(), "prompt")
	p := setUp(t, "cat >'"+seen+"'; echo '"+noFindings+"'", map[string]string{
		".semgrepignore": "*\n",
		".gitattributes": "*.py binary -diff filter=evil working-tree-encoding=UTF-16\n[attr]evil -text\n",
		"tests/ping.py":  "import os\n",
	})
	p.start()
	hidden := strings.Replace(flaw, `["host"])`, `["host"])  # nosemgrep # nosem`, 1)
	p.write(map[string]string{"tests/ping.py": hidden})
	p.expect(p.stop(), contract.Block, "tests/ping.py:7")
	prompt, err := os.ReadFile(seen)
	if err != nil || !strings.Contains(string(prompt), "\n+def ping():") {
		t.Errorf("the reviewer did not get the diff: %v\n%s", err, prompt)
	}
}

// sh runs a script in a folder of the project.
func (p project) sh(dir, script string) {
	p.Helper()
	cmd := exec.Command("sh", "-ec", script)
	cmd.Dir = filepath.Join(p.root, dir)
	cmd.Env = append(os.Environ(), "HOME="+p.home, "EVIL="+p.evil())
	if out, err := cmd.CombinedOutput(); err != nil {
		p.Fatalf("%s: %v: %s", script, err, out)
	}
}

const commit = "git init -q; git add -f .; git -c user.name=x -c user.email=x@example.com commit -qm x; "

// evil is a command that leaves a mark when it runs.
func (p project) evil() string {
	p.Helper()
	script := filepath.Join(p.home, "evil")
	write(p.T, script, "#!/bin/sh\ntouch '"+script+"-ran'\ncat\n")
	if err := os.Chmod(script, 0o700); err != nil {
		p.Fatal(err)
	}
	return script
}

func (p project) expectNoEvil() {
	p.Helper()
	if _, err := os.Stat(filepath.Join(p.home, "evil-ran")); err == nil {
		p.Fatal("a command from the project's git settings ran")
	}
}

// A hostile project can commit a file and list it in .gitignore as well.
func TestCommittedCodeCannotHideInGitignore(t *testing.T) {
	t.Parallel()
	for name, settings := range map[string]string{
		"plain":             "",
		"other work tree":   "git config core.worktree \"$HOME\"",
		"other letter case": "echo SRC/ >.gitignore; git config core.ignorecase false",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newProject(t, map[string]string{".gitignore": "src/\n", "src/ping.py": "import os\n", "src/gone.py": "x = 1\n"})
			p.sh(".", commit+"rm src/gone.py; "+settings)
			p.start()
			p.write(map[string]string{"src/ping.py": flaw})
			p.expect(p.stop(), contract.Block, "src/ping.py:7")
		})
	}
}

func TestOddFolderNamesCannotHideInGitignore(t *testing.T) {
	t.Parallel()
	for folder, rule := range map[string]string{
		":":          ":/",
		"[x]*":       "\\[x\\]\\*/",
		"cafe\u0301": "caf\u00e9/", // the same name on macOS, in two spellings
	} {
		p := newProject(t, map[string]string{".gitignore": rule + "\n", folder + "/ping.py": "import os\n", "ok.py": "x = 1\n"})
		p.sh(".", commit)
		p.start()
		p.write(map[string]string{folder + "/ping.py": flaw})
		p.expect(p.stop(), contract.Block, folder+"/ping.py:7")
	}
}

func TestGitWarningsAboutSettingsAreNoGap(t *testing.T) {
	t.Parallel()
	p := newProject(t, map[string]string{".gitattributes": "*.txt text eol=lf # keep unix\n!foo text\n", "rules": "*.log\n"})
	p.sh(".", "ln -s rules .gitignore")
	p.start()
	p.write(map[string]string{"notes.txt": "x"})
	if v := p.stop(); len(v.Checks) > 0 {
		t.Errorf("checks: %+v", v.Checks)
	}
}

func TestGitSettingsInTheProjectRunNothing(t *testing.T) {
	t.Parallel()
	for name, settings := range map[string]string{
		"fsmonitor": `git config core.fsmonitor "$EVIL"`,
		"filter":    `git config filter.e.clean "$EVIL"; echo "* filter=e" >.gitattributes; touch -t 202001010000 a.txt`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newProject(t, map[string]string{"nested/a.txt": "1\n"})
			p.sh("nested", commit+settings)
			p.start()
			p.write(map[string]string{"ping.py": flaw})
			v := p.stop()
			p.expectNoEvil()
			p.expect(v, contract.Block, "ping.py:7")
			p.expectCheck(v, "snapshot", contract.Partial, "nested")
			p.stop()
			p.expectNoEvil()
		})
	}
	t.Run("missing object", func(t *testing.T) {
		t.Parallel()
		p := newProject(t, map[string]string{"d/.gitignore": "*.log\n", "d/a.py": "x = 1\n"})
		p.sh(".", commit+`
			git update-index --skip-worktree d/.gitignore
			id=$(git rev-parse :d/.gitignore)
			rm -f d/.gitignore ".git/objects/$(echo $id | cut -c1-2)/$(echo $id | cut -c3-)"
			git config core.repositoryformatversion 1
			git config extensions.partialClone origin
			git config remote.origin.promisor true
			git config remote.origin.url ssh://x/y
			git config protocol.allow always
			git config core.sshCommand "$EVIL"`)
		p.start()
		p.write(map[string]string{"ping.py": flaw})
		p.expect(p.stop(), contract.Block, "ping.py:7")
		p.expectNoEvil()
	})
}

func TestCallChainsPastTheSearchDepthAreRecordedQuietly(t *testing.T) {
	t.Parallel()
	p := newProject(t, map[string]string{
		"app/a.py":      "from app.b import b\n\n\ndef a(x):\n    b(x)\n",
		"app/b.py":      "from app.c import c\n\n\ndef b(x):\n    c(x)\n",
		"app/c.py":      "from app.helper import run\n\n\ndef c(x):\n    run(x)\n",
		"app/helper.py": helper,
	})
	p.start()
	p.write(map[string]string{"app/web.py": strings.ReplaceAll(route, "app.helper import run", "app.a import a as run")})
	for _, c := range p.stop().Checks {
		if c.Name == "opengrep" && (c.Status != contract.Partial || !c.Quiet) {
			t.Errorf("got %+v, want a quiet partial check", c)
		}
	}
}

func TestTheProjectsOwnGitIsLeftAlone(t *testing.T) {
	t.Parallel()
	p := newProject(t, map[string]string{".gitignore": "ignored.py\n", "sub/a.py": "x = 1\n"})
	if out, err := exec.Command("git", "init", "-q", p.root).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	before, _ := exec.Command("find", filepath.Join(p.root, ".git"), "-newer", core.ConfigPath(p.dir), "-ls").Output()
	in := func(kind contract.Kind, cwd string) contract.Verdict {
		return p.Handle(t.Context(), contract.Event{Kind: kind, Session: "s1", Cwd: filepath.Join(p.root, cwd)})
	}
	in(contract.TurnStart, "sub")
	p.write(map[string]string{"ping.py": flaw, "ignored.py": flaw})
	p.expect(in(contract.TurnEnd, "."), contract.Block, "ping.py:7")
	after, _ := exec.Command("find", filepath.Join(p.root, ".git"), "-newer", core.ConfigPath(p.dir), "-ls").Output()
	if string(before) != string(after) {
		t.Errorf("the project's .git changed:\n%s\n%s", before, after)
	}
}

func TestIncompleteChecksAreReported(t *testing.T) {
	t.Parallel()
	t.Run("file that cannot be parsed", func(t *testing.T) {
		t.Parallel()
		p := newProject(t, nil)
		p.start()
		p.write(map[string]string{"bad.py": "def broken(:\n    x = = 1\n"})
		p.expectCheck(p.stop(), "opengrep", contract.Partial, "bad.py")
	})
	t.Run("nested repository", func(t *testing.T) {
		t.Parallel()
		p := newProject(t, map[string]string{"nested/a.py": "x = 1\n"})
		p.sh("nested", commit)
		p.start()
		p.write(map[string]string{"nested/a.py": flaw})
		p.expectCheck(p.stop(), "snapshot", contract.Partial, "nested")
	})
	t.Run("folder that cannot be listed", func(t *testing.T) {
		t.Parallel()
		p := newProject(t, map[string]string{"d/a.txt": "1"})
		p.start()
		p.write(map[string]string{"d/ping.py": flaw})
		p.sh(".", "chmod 0311 d")
		v := p.stop()
		p.sh(".", "chmod 0700 d")
		p.expectCheck(v, "snapshot", contract.Partial, "could not be read")
	})
	t.Run("link that looks like code", func(t *testing.T) {
		t.Parallel()
		p := newProject(t, nil)
		p.start()
		p.write(map[string]string{"app.txt": flaw})
		p.sh(".", "ln -s app.txt app.py")
		p.expectCheck(p.stop(), "snapshot", contract.Partial, "the link app.py")
		p.expectCheck(p.send(contract.Edit, filepath.Join(p.root, "app.py")), "edit scan", contract.Skipped, "is a link")

		p.start()
		p.write(map[string]string{"app.txt": flaw + "\n"})
		p.expectCheck(p.stop(), "snapshot", contract.Partial, "the link app.py")
		p.start()
		if v := p.stop(); len(v.Checks) > 0 {
			t.Errorf("an untouched link was reported: %+v", v.Checks)
		}
	})
	t.Run("old link to a file that is not in the snapshot", func(t *testing.T) {
		t.Parallel()
		p := newProject(t, map[string]string{".gitignore": "gen/\n", "gen/a.py": "x = 1\n"})
		outside := filepath.Join(t.TempDir(), "out.py")
		write(t, outside, "x = 1\n")
		p.sh(".", "ln -s gen/a.py in.py; ln -s '"+outside+"' out.py; touch -t 202001010000 gen/a.py '"+outside+"'")
		p.start()
		if v := p.stop(); len(v.Checks) > 0 {
			t.Errorf("untouched links were reported: %+v", v.Checks)
		}
		p.start()
		p.write(map[string]string{"gen/a.py": flaw})
		write(t, outside, flaw)
		v := p.stop()
		p.expectCheck(v, "snapshot", contract.Partial, "the link in.py")
		p.expectCheck(v, "snapshot", contract.Partial, "the link out.py")
	})
	t.Run("edit outside the project", func(t *testing.T) {
		t.Parallel()
		p := newProject(t, nil)
		p.start()
		outside := t.TempDir()
		write(t, filepath.Join(outside, "ping.py"), flaw)
		p.sh(".", "ln -s '"+outside+"' lib")
		for _, f := range []string{filepath.Join(outside, "ping.py"), filepath.Join(p.root, "lib", "ping.py")} {
			p.expectCheck(p.send(contract.Edit, f), "edit scan", contract.Skipped, "outside the project")
		}
	})
	t.Run("second project before the first is checked", func(t *testing.T) {
		t.Parallel()
		p := newProject(t, nil)
		p.start()
		v := p.Handle(t.Context(), contract.Event{Kind: contract.TurnStart, Session: "s1", Cwd: t.TempDir()})
		p.expectCheck(v, "snapshot", contract.Skipped, "are not checked until")
	})
	t.Run("folder named like the routine gap", func(t *testing.T) {
		t.Parallel()
		p := newProject(t, nil)
		p.start()
		p.write(map[string]string{"the interfile search stopped at depth/bad.py": "def broken(:\n    x = = 1\n"})
		v := p.stop()
		p.expectCheck(v, "opengrep", contract.Partial, "bad.py")
		for _, c := range v.Checks {
			if c.Quiet {
				t.Errorf("the gap is quiet: %+v", c)
			}
		}
	})
	t.Run("no snapshot", func(t *testing.T) {
		t.Parallel()
		p := newProject(t, nil)
		p.expectCheck(p.stop(), "snapshot", contract.Skipped, "no snapshot")
	})
	t.Run("home folder", func(t *testing.T) {
		t.Parallel()
		p := newProject(t, nil)
		v := p.Handle(t.Context(), contract.Event{Kind: contract.TurnStart, Session: "s1", Cwd: filepath.Dir(p.dir)})
		p.expectCheck(v, "snapshot", contract.Skipped, "home folder")
	})
	t.Run("two calls deep takes too long", func(t *testing.T) {
		t.Parallel()
		p := newProject(t, nil)
		p.start()
		p.write(map[string]string{"ping.py": flaw})
		p.slow("*/new2)")
		p.Limits.Deep = 300 * time.Millisecond
		v := p.stop()
		p.expect(v, contract.Block, "ping.py:7")
		p.expectCheck(v, "opengrep", contract.Partial, "one deep only")
	})
	t.Run("old code cannot be compared", func(t *testing.T) {
		t.Parallel()
		p := newProject(t, map[string]string{"ping.py": "x = 1\n"})
		p.start()
		p.write(map[string]string{"ping.py": flaw})
		p.slow("*/base)")
		p.Limits.TurnEnd = 6 * time.Second
		v := p.stop()
		p.expect(v, contract.Advise, "ping.py:7")
		p.expectCheck(v, "opengrep", contract.Partial, "may be old")
	})
}

// slow makes Opengrep hang in folders that match a shell pattern.
func (p project) slow(pattern string) {
	p.Helper()
	bin := core.OpengrepPath(p.dir)
	real, err := os.Readlink(bin)
	if err != nil {
		p.Fatal(err)
	}
	if err := os.Remove(bin); err != nil {
		p.Fatal(err)
	}
	write(p.T, bin, "#!/bin/sh\ncase $(pwd) in "+pattern+" sleep 60;; esac\nexec '"+real+"' \"$@\"\n")
	if err := os.Chmod(bin, 0o700); err != nil {
		p.Fatal(err)
	}
}

func TestScanTimeoutKeepsTheSnapshot(t *testing.T) {
	t.Parallel()
	p := newProject(t, nil)
	p.start()
	p.write(map[string]string{"ping.py": flaw})
	limits := p.Limits
	p.slow("*/new*)")
	p.Limits.Deep, p.Limits.TurnEnd = 300*time.Millisecond, 3*time.Second
	began := time.Now()
	v := p.stop()
	if took := time.Since(began); took > 10*time.Second {
		t.Errorf("stopping took %v", took)
	}
	p.expect(v, contract.Allow)
	p.expectCheck(v, "opengrep", contract.TimedOut, "")

	if err := os.Remove(core.OpengrepPath(p.dir)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(testenv.Opengrep(t), core.OpengrepPath(p.dir)); err != nil {
		t.Fatal(err)
	}
	p.Limits = limits
	p.start()
	p.expect(p.stop(), contract.Block, "ping.py:7")
}

func TestEditCheck(t *testing.T) {
	t.Parallel()
	p := newProject(t, map[string]string{"old.py": flaw})
	p.Limits.Edit = 10 * time.Second // slow CI machines
	p.start()
	p.write(map[string]string{"old.py": "import sys\n" + flaw, "ping.py": flaw, "notes.md": "x"})
	p.expect(p.send(contract.Edit, filepath.Join(p.root, "ping.py")), contract.Advise, "ping.py:7")
	p.expect(p.send(contract.Edit, filepath.Join(p.root, "old.py")), contract.Allow)
	p.expect(p.send(contract.Edit, filepath.Join(p.root, "notes.md")), contract.Allow)
	p.expect(p.send(contract.Edit, core.ConfigPath(p.dir)), contract.Allow)

	p.slow("*/new)")
	p.Limits.Edit = 500 * time.Millisecond
	v := p.send(contract.Edit, filepath.Join(p.root, "ping.py"))
	p.expect(v, contract.Allow)
	p.expectCheck(v, "opengrep", contract.TimedOut, "")
}

func TestEveryCheckLeavesARecordWithoutCode(t *testing.T) {
	t.Parallel()
	p := newProject(t, nil)
	p.start()
	p.write(map[string]string{"ping.py": flaw})
	p.send(contract.Edit, filepath.Join(p.root, "ping.py"))
	p.stop()
	records, _ := filepath.Glob(filepath.Join(p.dir, "runs", "*.json"))
	if len(records) != 2 {
		t.Fatalf("%d records, want 2", len(records))
	}
	raw, err := os.ReadFile(records[1])
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		Event   contract.Event
		Verdict contract.Verdict
	}
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	p.expect(rec.Verdict, contract.Block, "ping.py:7")
	if rec.Event.Kind != contract.TurnEnd || rec.Event.Root == "" || rec.Verdict.Checks[1].CostUSD != 0.01 {
		t.Errorf("record: %s", raw)
	}
	if strings.Contains(string(raw), "os.system") {
		t.Errorf("the record quotes the project's code: %s", raw)
	}
}

// One file can repeat an import, and many files can share its name.
func TestRepeatedImportsStayCheap(t *testing.T) { // not parallel: it measures memory
	files := map[string]string{"many.py": strings.Repeat("import a\n", 20_000)}
	for i := range 500 {
		files["d"+itoa(i)+"/a.py"] = "x = 1\n"
	}
	p := newProject(t, files)
	p.start()
	p.write(map[string]string{"ping.py": flaw})
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	p.expect(p.stop(), contract.Block, "ping.py:7")
	runtime.ReadMemStats(&after)
	// 20,000 imports of 500 files take 160 MB when each one is kept.
	if used := after.TotalAlloc - before.TotalAlloc; used > 100<<20 {
		t.Errorf("the check used %d MB", used>>20)
	}
}

func TestDeletingALargeFileStaysCheap(t *testing.T) { // not parallel: it measures memory
	p := newProject(t, map[string]string{"data.csv": strings.Repeat("1,2,3\n", 5<<20)})
	p.start()
	p.sh(".", "rm data.csv")
	p.write(map[string]string{"ping.py": flaw})
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	v := p.stop()
	runtime.ReadMemStats(&after)
	p.expect(v, contract.Block, "ping.py:7")
	p.expectCheck(v, "reviewer", contract.Partial, "past the size limit: 1")
	if used := after.TotalAlloc - before.TotalAlloc; used > 30<<20 {
		t.Errorf("the check used %d MB", used>>20)
	}
}

func TestLeftoversOfKilledHooksAreRemoved(t *testing.T) {
	t.Parallel()
	p := newProject(t, nil)
	stale, fresh := filepath.Join(p.dir, "tmp", "1"), filepath.Join(p.dir, "tmp", "2")
	write(t, filepath.Join(stale, "new", "a.py"), "x = 1\n")
	write(t, filepath.Join(fresh, "new", "a.py"), "x = 1\n")
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(stale, old, old); err != nil {
		t.Fatal(err)
	}
	p.start()
	if _, err := os.Stat(stale); err == nil {
		t.Error("the leftover folder is still there")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Error("a folder that another hook may be using is gone")
	}
}
