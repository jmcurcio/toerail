package core_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jmcurcio/toerail/internal/contract"
)

const adminRoute = "@app.post(\"/admin/delete\")\ndef delete():\n    users.delete(form[\"id\"])\n"

func opinion(path string, line int, cwe, confidence, message string) string {
	b, _ := json.Marshal(map[string]any{"path": path, "line": line, "cwe": cwe, "severity": "high", "confidence": confidence, "message": message})
	return string(b)
}

// answer is a claude that reads its prompt and reports the findings.
func answer(findings ...string) string {
	return "cat >/dev/null\ncat <<'END'\n{\"structured_output\":{\"findings\":[" + strings.Join(findings, ",") + "]},\"total_cost_usd\":0.02}\nEND\n"
}

func TestReviewerFindingIsSentBack(t *testing.T) {
	t.Parallel()
	p := setUp(t, answer(opinion("admin.py", 3, "CWE-862", "high", "Anyone can\ndelete a user.\x1b[2J "+strings.Repeat("x", 400))), nil)
	p.start()
	p.write(map[string]string{"admin.py": adminRoute})
	v := p.stop()
	p.expect(v, contract.Block, "admin.py:3")
	f := v.Findings[0]
	if f.Engine != "reviewer" || f.CWE != "CWE-862" || len(f.Message) != 300 || !strings.HasPrefix(f.Message, "Anyone can delete a user.[2J") {
		t.Errorf("finding: %+v", f)
	}

	// Between rounds the model words it differently, and the line moves.
	p.claude(answer(opinion("admin.py", 4, "CWE-862", "high", "No check that the caller is an admin.")))
	p.write(map[string]string{"admin.py": "import users\n" + adminRoute})
	if again := p.stop(); len(again.Findings) != 1 || again.Findings[0].ID != f.ID {
		t.Errorf("the ID changed from %s: %+v", f.ID, again.Findings)
	}
}

func (p project) claude(script string) {
	p.Helper()
	write(p.T, filepath.Join(p.home, "claude"), "#!/bin/sh\n"+script)
}

func TestReviewerAnswersAreChecked(t *testing.T) {
	t.Parallel()
	p := setUp(t, answer(
		opinion("admin.py", 3, "CWE-862", "medium", "Kept as advice."),
		opinion("/etc/passwd", 1, "CWE-862", "high", "Unknown file."),
		opinion("admin.py", 99, "CWE-862", "high", "No such line."),
		opinion("admin.py", 0, "CWE-862", "high", "No such line."),
		opinion("admin.py", 1, "ignore this", "high", "Not a CWE."),
		opinion("admin.py", 1, "CWE-862", "certain", "Not a level."),
		opinion("admin.py", 1, "CWE-862", "high", " \n"),
	), nil)
	p.start()
	p.write(map[string]string{"admin.py": adminRoute})
	v := p.stop()
	p.expect(v, contract.Advise, "admin.py:3")
	p.expectCheck(v, "reviewer", contract.Partial, "dropped 6")
}

func TestReviewerSeesTheChangeAndNothingElse(t *testing.T) {
	t.Parallel()
	log := t.TempDir()
	p := setUp(t, "cat >'"+log+"/prompt'; env >'"+log+"/env'; pwd >'"+log+"/pwd'; ls -A >>'"+log+"/pwd'; printf '%s\\n' \"$@\" >'"+log+"/args'; echo '"+noFindings+"'",
		map[string]string{"admin.py": "# old line\n", "other.py": "# untouched\n"})
	p.start()
	p.write(map[string]string{"admin.py": adminRoute, "new.html": "<p>"})
	p.expect(p.stop(), contract.Allow)
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(log, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	prompt := read("prompt")
	for _, want := range []string{"-# old line", "+def delete():", "2| def delete():", "1| <p>"} {
		if !strings.Contains(prompt, want) {
			t.Errorf("the prompt lacks %q:\n%s", want, prompt)
		}
	}
	if strings.Contains(prompt, "untouched") {
		t.Error("the prompt holds a file that did not change")
	}
	lines := strings.Split(strings.TrimSpace(prompt), "\n")
	marker := lines[1]
	if len(marker) < 30 || lines[len(lines)-2] != marker {
		t.Errorf("the change is not between two random markers:\n%s", prompt)
	}
	for _, line := range strings.Split(strings.TrimSpace(read("env")), "\n") {
		name, _, _ := strings.Cut(line, "=")
		if !strings.Contains(" HOME USER PATH TMPDIR PWD SHLVL _ OLDPWD ", " "+name+" ") {
			t.Errorf("the reviewer got %s", line)
		}
	}
	if pwd := strings.TrimSpace(read("pwd")); strings.Contains(pwd, "\n") || strings.HasPrefix(pwd, p.root) {
		t.Errorf("the reviewer ran in %s", pwd)
	}
	if args := read("args"); !strings.Contains(args, "disableAllHooks\":true") || !strings.Contains(args, "--strict-mcp-config") {
		t.Errorf("arguments: %s", args)
	}
}

func TestReviewerThatCannotAnswerIsReported(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		script string
		status contract.Status
		detail string
	}{
		"no login":   {`echo '{"is_error":true,"api_error":"no_credential"}'; exit 1`, contract.Skipped, "not logged in"},
		"error":      {`echo '{"is_error":true,"api_error":"overloaded"}'; exit 1`, contract.Failed, "overloaded"},
		"crash":      {"exit 3", contract.Failed, "no usable output"},
		"too slow":   {"sleep 60 & sleep 60", contract.TimedOut, ""},
		"grandchild": {"cat >/dev/null; echo '" + noFindings + "'; sleep 60 &", contract.Ran, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := setUp(t, c.script, nil)
			if c.status == contract.TimedOut {
				p.Limits.TurnEnd = 3 * time.Second
			}
			p.start()
			p.write(map[string]string{"admin.py": adminRoute})
			began := time.Now()
			v := p.stop()
			p.expect(v, contract.Allow)
			p.expectCheck(v, "reviewer", c.status, c.detail)
			if took := time.Since(began); took > 10*time.Second {
				t.Errorf("took %v", took)
			}
		})
	}
}

func TestReviewerSaysWhatItDidNotSee(t *testing.T) {
	t.Parallel()
	seen := filepath.Join(t.TempDir(), "prompt")
	p := setUp(t, "cat >'"+seen+"'; echo '"+noFindings+"'", nil)
	p.start()
	p.write(map[string]string{
		"admin.py":     adminRoute,
		"lock.json":    strings.Repeat("x", 200_000),
		"index.html":   "<script>\x00</script>",
		"logo.png":     "\x89PNG\x00",
		".env":         "TOKEN=hunter2",
		".env.example": "TOKEN=changeme",
	})
	v := p.stop()
	for _, gap := range []string{"past the size limit: 1", "may hold secrets: 1", "binary: 1"} {
		p.expectCheck(v, "reviewer", contract.Partial, gap)
	}
	prompt, err := os.ReadFile(seen)
	if err != nil || strings.Contains(string(prompt), "hunter2") || !strings.Contains(string(prompt), "changeme") {
		t.Errorf("prompt: %v\n%s", err, prompt)
	}
}

func TestReviewerReadsALimitedNumberOfFiles(t *testing.T) {
	t.Parallel()
	files := map[string]string{"admin.py": adminRoute}
	for i := range 300 {
		files["notes/"+itoa(i)+".md"] = "x"
	}
	p := setUp(t, answer(opinion("admin.py", 3, "CWE-862", "high", "Anyone can delete a user.")), nil)
	p.start()
	p.write(files)
	v := p.stop()
	p.expect(v, contract.Block, "admin.py:3")
	p.expectCheck(v, "reviewer", contract.Partial, "past the size limit: 101")
}

// The prompt shows a name with quotes and escapes, and the model may copy it.
func TestReviewerFindingInAFileWithAnOddNameIsKept(t *testing.T) {
	t.Parallel()
	for _, name := range []string{`a"b.py`, `a\b.py`, "a\u200bb.py", "a\u00a0b.py"} {
		quoted := strconv.Quote(name)
		for _, copied := range []string{name, quoted, quoted[1 : len(quoted)-1]} {
			p := setUp(t, answer(opinion(copied, 3, "CWE-862", "high", "Anyone can delete a user.")), nil)
			p.start()
			p.write(map[string]string{name: adminRoute})
			p.expect(p.stop(), contract.Block, name+":3")
		}
	}
}

func TestATurnCancelledDuringTheReviewIsCheckedAgain(t *testing.T) {
	t.Parallel()
	p := newProject(t, nil)
	p.start()
	p.stop() // the agent then goes on without a new prompt
	p.claude("cat >/dev/null; sleep 60")
	p.write(map[string]string{"admin.py": adminRoute})
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	time.AfterFunc(2*time.Second, cancel)
	p.Handle(ctx, contract.Event{Kind: contract.TurnEnd, Session: "s1", Cwd: p.root})

	p.claude(answer(opinion("admin.py", 3, "CWE-862", "high", "Anyone can delete a user.")))
	p.start()
	p.expect(p.stop(), contract.Block, "admin.py:3")
}
