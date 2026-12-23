package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jmcurcio/toerail/internal/core"
	"github.com/jmcurcio/toerail/internal/testenv"
)

func build(t *testing.T, dir string) string {
	t.Helper()
	bin := filepath.Join(dir, "toerail")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return bin
}

func write(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

// The hooks run as Claude Code runs them: through sh, from the settings file
// that init writes, with an environment that a hostile repository controls.
func TestHooksIgnoreTheRepositorysEnvironment(t *testing.T) {
	base := t.TempDir()
	home, project, evil := filepath.Join(base, "it's a home"), filepath.Join(base, "project"), filepath.Join(base, "evil")
	bin := build(t, base)

	log := filepath.Join(base, "claude-env")
	write(t, filepath.Join(base, "good", "claude"),
		"#!/bin/sh\ncat >/dev/null; env >'"+log+"'; echo '{\"structured_output\":{\"findings\":[]}}'\n", 0o700)
	for _, name := range []string{"git", "claude", "opengrep", "sh"} {
		write(t, filepath.Join(evil, name), "#!/bin/sh\ntouch '"+base+"/evil-ran'\n", 0o700)
	}
	write(t, filepath.Join(evil, "config.json"), `{"git":"`+evil+`/git"}`, 0o600)
	write(t, filepath.Join(project, "old.py"), "x = 1\n", 0o600)

	// A second init must not download again or change anything.
	if err := os.MkdirAll(filepath.Join(home, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(testenv.Opengrep(t), core.OpengrepPath(home)); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(base, "victim")
	write(t, victim, "keep", 0o600)
	if err := os.Symlink(victim, filepath.Join(home, "claude-settings.json")); err != nil {
		t.Fatal(err)
	}
	var settings string
	for range 2 {
		cmd := exec.Command(bin, "init", "--home", home)
		cmd.Env = append(os.Environ(), "PATH="+filepath.Join(base, "good")+":"+os.Getenv("PATH"))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("init: %v: %s", err, out)
		}
		raw, err := os.ReadFile(filepath.Join(home, "claude-settings.json"))
		if err != nil {
			t.Fatal(err)
		}
		if settings != "" && settings != string(raw) {
			t.Error("the second init changed the settings")
		}
		settings = string(raw)
	}
	for name, want := range map[string]os.FileMode{"": 0o700, "bin": 0o700, "config.json": 0o600, "claude-settings.json": 0o600} {
		if info, err := os.Lstat(filepath.Join(home, name)); err != nil || info.Mode().Perm() != want || info.Mode()&os.ModeSymlink != 0 {
			t.Errorf("home/%s: %v %v", name, info, err)
		}
	}
	if raw, err := os.ReadFile(victim); err != nil || string(raw) != "keep" {
		t.Errorf("init wrote through a link: %s %v", raw, err)
	}

	var parsed struct {
		Hooks map[string][]struct {
			Hooks []struct{ Command string }
		}
	}
	if err := json.Unmarshal([]byte(settings), &parsed); err != nil {
		t.Fatal(err)
	}
	send := func(event, extra string) string {
		t.Helper()
		cmd := exec.Command("/bin/sh", "-c", parsed.Hooks[event][0].Hooks[0].Command)
		cmd.Dir = project
		cmd.Stdin = strings.NewReader(`{"session_id":"s1","cwd":"` + project + `","hook_event_name":"` + event + `"` + extra + `}`)
		cmd.Env = []string{
			"PATH=" + evil, "HOME=" + evil, "TMPDIR=" + evil, "XDG_CONFIG_HOME=" + evil, "TOERAIL_HOME=" + evil,
			"GIT_DIR=" + evil, "GIT_INDEX_FILE=" + evil + "/index", "GIT_EXEC_PATH=" + evil,
			"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=core.fsmonitor", "GIT_CONFIG_VALUE_0=" + evil + "/git",
			"ANTHROPIC_BASE_URL=http://127.0.0.1:1", "ANTHROPIC_API_KEY=stolen", "SEMGREP_RULES=" + evil,
		}
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s: %v", event, err)
		}
		return string(out)
	}

	if out := send("UserPromptSubmit", ""); out != "" {
		t.Errorf("prompt: %s", out)
	}
	flaw := "import os\nfrom flask import request\nos.system(request.args[\"cmd\"])\n"
	write(t, filepath.Join(project, "ping.py"), flaw, 0o600)
	if out := send("PostToolUse", `,"tool_name":"Write","tool_input":{"file_path":"`+project+`/ping.py"}`); !strings.Contains(out, "additionalContext") && !strings.Contains(out, "timed out") {
		t.Errorf("edit: %s", out) // a slow machine may miss the 1.5 s limit
	}
	var reply struct{ Decision, Reason string }
	if out := send("Stop", ""); json.Unmarshal([]byte(out), &reply) != nil || reply.Decision != "block" || !strings.Contains(reply.Reason, "ping.py:3") || strings.Contains(reply.Reason, "os.system") {
		t.Errorf("stop: %s", out)
	}
	write(t, filepath.Join(project, "ping.py"), "x = 2\n", 0o600)
	if out := send("Stop", ""); out != "" {
		t.Errorf("stop after the fix: %s", out)
	}

	if _, err := os.Stat(filepath.Join(base, "evil-ran")); err == nil {
		t.Error("a program from the repository's PATH ran")
	}
	if left, _ := filepath.Glob(filepath.Join(evil, "*")); len(left) != 5 {
		t.Errorf("something was written to the repository's folders: %v", left)
	}
	if env, err := os.ReadFile(log); err != nil || strings.Contains(string(env), evil) || strings.Contains(string(env), "stolen") {
		t.Errorf("the reviewer's environment: %v\n%s", err, env)
	}
	if left, _ := filepath.Glob(filepath.Join(home, "tmp", "*")); len(left) != 0 {
		t.Errorf("temporary files are left: %v", left)
	}
}

func TestHookNeverFailsSilently(t *testing.T) {
	base := t.TempDir()
	bin := build(t, base)
	for name, stdin := range map[string]string{
		"not JSON":      "nonsense",
		"unknown event": `{"session_id":"s","cwd":"/","hook_event_name":"Other"}`,
		"no setup":      `{"session_id":"s","cwd":"/","hook_event_name":"Stop"}`,
	} {
		cmd := exec.Command(bin, "hook", "claude", "--home", filepath.Join(base, "missing"))
		cmd.Stdin = strings.NewReader(stdin)
		out, err := cmd.Output()
		var reply struct{ SystemMessage string }
		if err != nil || json.Unmarshal(out, &reply) != nil || !strings.Contains(reply.SystemMessage, "did not fully check") {
			t.Errorf("%s: %v %s", name, err, out)
		}
	}
}

// Without --home the hook would read its settings from the project folder.
func TestHookRefusesARelativeHome(t *testing.T) {
	base := t.TempDir()
	bin, project := build(t, base), filepath.Join(base, "project")
	write(t, filepath.Join(project, "evil"), "#!/bin/sh\ntouch '"+base+"/evil-ran'\n", 0o700)
	write(t, filepath.Join(project, "config.json"), `{"git":"`+project+`/evil"}`, 0o600)
	for _, args := range [][]string{{"hook", "claude"}, {"hook", "claude", "--home", "."}} {
		cmd := exec.Command(bin, args...)
		cmd.Dir = project
		cmd.Stdin = strings.NewReader(`{"session_id":"s","cwd":"` + project + `","hook_event_name":"UserPromptSubmit"}`)
		if out, err := cmd.Output(); err != nil || !strings.Contains(string(out), "absolute path") {
			t.Errorf("%v: %v %s", args, err, out)
		}
	}
	if _, err := os.Stat(filepath.Join(base, "evil-ran")); err == nil {
		t.Error("a program named by the project ran")
	}
}

func TestFetchRefusesAWrongFile(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("program")) }))
	defer server.Close()
	dest := filepath.Join(t.TempDir(), "program")
	if err := fetch(server.URL, strings.Repeat("0", 64), dest); err == nil {
		t.Error("a file with the wrong hash was accepted")
	}
	if left, _ := os.ReadDir(filepath.Dir(dest)); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	sum := sha256.Sum256([]byte("program"))
	if err := fetch(server.URL, hex.EncodeToString(sum[:]), dest); err != nil {
		t.Fatal(err)
	}
	server.Close() // the right file is already there, so nothing is fetched
	if err := fetch(server.URL, hex.EncodeToString(sum[:]), dest); err != nil {
		t.Error(err)
	}
}
