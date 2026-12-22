package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/jmcurcio/toerail/internal/core"
)

// Opengrep 2.2.0. Both files carry a valid Sigstore signature from
// opengrep/opengrep's release workflow.
const release = "https://github.com/opengrep/opengrep/releases/download/v2.2.0/"

var builds = map[string]struct{ file, sha256 string }{
	"darwin/arm64": {"opengrep_osx_arm64", "d7883ca87e3f6370cf3c86719ac478c688bbc91a6a959b52ed513b4e55f26618"},
	"linux/amd64":  {"opengrep_linux_x86", "c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74"},
}

// initialize runs in the developer's own shell, so it alone may use PATH and
// the other environment variables. It is safe to run again.
func initialize(dir string) error {
	me, err := user.Current()
	if err != nil {
		return err
	}
	if dir == "" {
		dir = filepath.Join(me.HomeDir, ".toerail")
	}
	if dir, err = filepath.Abs(dir); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	git, err := lookPath("git")
	if err != nil {
		return err
	}
	claude, err := lookPath("claude")
	if errors.Is(err, exec.ErrNotFound) {
		fmt.Println("claude is not on your PATH, so the model reviewer is off. Install it and run toerail init again.")
	} else if err != nil {
		return err
	}
	build, ok := builds[runtime.GOOS+"/"+runtime.GOARCH]
	if !ok {
		return fmt.Errorf("no pinned Opengrep build for %s/%s", runtime.GOOS, runtime.GOARCH)
	}

	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	fmt.Println("Getting Opengrep 2.2.0 (about 170 MB the first time).")
	if err := fetch(release+build.file, build.sha256, core.OpengrepPath(dir)); err != nil {
		return err
	}
	// macOS checks a new program the first time it runs, which would use up
	// the first edit check's time.
	if err := exec.Command(core.OpengrepPath(dir), "--version").Run(); err != nil {
		return fmt.Errorf("Opengrep does not run here: %w", err)
	}
	if err := writeJSON(core.ConfigPath(dir), core.Config{Git: git, Claude: claude, Model: "sonnet", Home: me.HomeDir, User: me.Username}); err != nil {
		return err
	}
	settings := filepath.Join(dir, "claude-settings.json")
	if err := writeJSON(settings, hooks(self, dir)); err != nil {
		return err
	}
	fmt.Printf("Done. Start Claude Code with:\n  claude --settings %s\n", quote(settings))
	return nil
}

func lookPath(name string) (string, error) {
	p, err := exec.LookPath(name)
	if err != nil {
		return "", err
	}
	return filepath.Abs(p)
}

type matcher struct {
	Matcher string    `json:"matcher,omitempty"`
	Hooks   []command `json:"hooks"`
}

type command struct {
	Type    string `json:"type"`
	Command string `json:"command"`
	Timeout int    `json:"timeout"`
}

func hooks(self, dir string) any {
	run := func(match string, seconds int) []matcher {
		line := quote(self) + " hook claude --home " + quote(dir)
		return []matcher{{match, []command{{"command", line, seconds}}}}
	}
	return map[string]any{"hooks": map[string]any{
		"UserPromptSubmit": run("", 30),
		"PostToolUse":      run("Edit|Write", 5),
		"Stop":             run("", 90),
	}}
}

// quote makes s one word for sh.
func quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func writeJSON(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0o600)
}

// fetch puts the file at url in dest, unless dest already has the right
// content. A file with the wrong hash never reaches dest.
func fetch(url, want, dest string) error {
	if f, err := os.Open(dest); err == nil {
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, f); err == nil && hex.EncodeToString(h.Sum(nil)) == want {
			return nil
		}
	}
	res, err := http.Get(url)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", url, res.Status)
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), "download-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(tmp, h), res.Body)
	if err := errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return fmt.Errorf("%s has SHA-256 %s, but %s is expected", url, got, want)
	}
	if err := os.Chmod(tmp.Name(), 0o700); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dest)
}
