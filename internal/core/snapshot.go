package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/jmcurcio/toerail/internal/proc"
)

// shadow is a git repository of our own that takes pictures of a project. From
// the project's own .git it reads one list of file names and writes nothing.
type shadow struct {
	bin   string
	env   []string
	dir   string
	root  string
	index string
}

// tree maps each path in a snapshot to its file.
type tree map[string]blob

type blob struct{ mode, id string }

// nested is the mode of a git repository inside the project.
const nested = "160000"

func (b blob) regular() bool { return b.mode == "100644" || b.mode == "100755" }

// gitEnv keeps git from reading the developer's settings and from starting a
// download. A project that lacks an object can name a command to fetch it.
var gitEnv = []string{"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null", "GIT_OPTIONAL_LOCKS=0", "GIT_NO_LAZY_FETCH=1", "GIT_ALLOW_PROTOCOL=none"}

func (s shadow) git(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	out, _, err := s.run(ctx, stdin, args...)
	return out, err
}

// run also returns what git wrote to standard error.
func (s shadow) run(ctx context.Context, stdin []byte, args ...string) (out []byte, warnings string, err error) {
	env := slices.Concat(gitEnv, []string{"GIT_INDEX_FILE=" + s.index}, s.env)
	// macOS can spell an accented name in two ways. Taking names as they are on
	// disk keeps .gitignore from matching the other spelling.
	argv := []string{s.bin, "-c", "core.precomposeunicode=false", "--git-dir=" + s.dir, "--work-tree=" + s.root}
	if args[0] != "check-ignore" { // it refuses this option
		argv = append(argv, "--literal-pathspecs")
	}
	out, stderr, err := proc.Run(ctx, env, s.root, stdin, append(argv, args...)...)
	if err != nil {
		line, _, _ := strings.Cut(string(stderr), "\n")
		err = fmt.Errorf("git %s: %w: %.200s", args[0], err, line)
	}
	return out, string(stderr), err
}

// init makes the repository if it is not there yet.
func (s shadow) init(ctx context.Context) error {
	// git makes this folder last, so a repository that a killed hook left
	// half made is made again.
	if _, err := os.Stat(filepath.Join(s.dir, "objects", "info")); err == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Join(s.dir, "info"), 0o700); err != nil {
		return err
	}
	// These win over the project's .gitattributes, which could otherwise hide
	// a file from the reviewer (*.py -diff) or run a filter on it.
	attributes := "* !diff !filter !eol !ident !working-tree-encoding -text\n"
	if err := os.WriteFile(filepath.Join(s.dir, "info", "attributes"), []byte(attributes), 0o600); err != nil {
		return err
	}
	_, err := s.git(ctx, nil, "init", "--quiet", "--template=")
	return err
}

// snapshot stores the project's files and returns the tree. gap says which
// files it had to leave out.
func (s shadow) snapshot(ctx context.Context) (id, gap string, err error) {
	// A killed hook leaves the lock behind. Claude Code runs a session's
	// prompt and stop hooks one at a time, so nobody else holds it.
	_ = os.Remove(s.index + ".lock")
	if err := s.forgetNested(ctx); err != nil {
		return "", "", err
	}
	_, warnings, err := s.run(ctx, nil, "add", "-A", "--ignore-errors", "--no-warn-embedded-repo")
	if err != nil && !exited(err, 1) {
		return "", "", err
	}
	// git only warns about a folder it may not list. Its other warnings are
	// about settings files.
	if err != nil || strings.Contains(warnings, "could not open directory") {
		gap = "some files could not be read"
	}
	if err := s.addHidden(ctx); err != nil {
		if ctx.Err() != nil {
			return "", "", ctx.Err()
		}
		gap = strings.TrimPrefix(gap+"; files that are committed but also in .gitignore were not all read", "; ")
	}
	out, err := s.git(ctx, nil, "write-tree")
	return strings.TrimSpace(string(out)), gap, err
}

func exited(err error, code int) bool {
	exit, ok := errors.AsType[*exec.ExitError](err)
	return ok && exit.ExitCode() == code
}

// forgetNested drops nested repositories from the index. For one that it
// already knows, git add starts git status inside it, and that runs commands
// from the nested repository's own settings.
func (s shadow) forgetNested(ctx context.Context) error {
	out, err := s.git(ctx, nil, "ls-files", "-z", "--stage")
	if err != nil {
		return err
	}
	var names bytes.Buffer
	for line := range strings.SplitSeq(string(out), "\x00") {
		if meta, name, ok := strings.Cut(line, "\t"); ok && strings.HasPrefix(meta, nested+" ") {
			names.WriteString(name + "\x00")
		}
	}
	if names.Len() == 0 {
		return nil
	}
	_, err = s.git(ctx, names.Bytes(), "update-index", "--force-remove", "-z", "--stdin")
	return err
}

// addHidden adds the files that the project commits although .gitignore names
// them. Without this a hostile project could keep any file out of sight. The
// project's git only lists names. Its settings could change what is ignored,
// so our own git decides that.
func (s shadow) addHidden(ctx context.Context) error {
	if _, err := os.Lstat(filepath.Join(s.root, ".git")); err != nil {
		return nil
	}
	names, _, err := proc.Run(ctx, slices.Concat(gitEnv, s.env), s.root, nil, s.bin,
		"-c", "core.fsmonitor=false", "--work-tree="+s.root, "ls-files", "-z", "--cached")
	if err != nil || len(names) == 0 {
		return err
	}
	// "./" keeps a name that starts with a colon from being read as a pattern.
	names = append([]byte("./"), bytes.ReplaceAll(bytes.TrimSuffix(names, []byte{0}), []byte{0}, []byte("\x00./"))...)
	names, _, err = s.run(ctx, names, "check-ignore", "--no-index", "-z", "--stdin")
	if exited(err, 1) { // none is ignored
		return nil
	}
	if err != nil {
		return err
	}
	_, err = s.git(ctx, names, "update-index", "--add", "--remove", "-z", "--stdin")
	return err
}

func (s shadow) has(ctx context.Context, id string) bool {
	_, err := s.git(ctx, nil, "cat-file", "-e", id)
	return err == nil
}

func (s shadow) list(ctx context.Context, id string) (tree, error) {
	out, err := s.git(ctx, nil, "ls-tree", "-r", "-z", id)
	if err != nil {
		return nil, err
	}
	t := tree{}
	for line := range strings.SplitSeq(strings.TrimSuffix(string(out), "\x00"), "\x00") {
		meta, path, ok := strings.Cut(line, "\t")
		if f := strings.Fields(meta); ok && len(f) == 3 {
			t[path] = blob{mode: f[0], id: f[2]}
		}
	}
	return t, nil
}

// sizes returns the size in bytes of each regular file among paths.
func (s shadow) sizes(ctx context.Context, t tree, paths []string) (map[string]int, error) {
	var ask bytes.Buffer
	var want []string
	for _, p := range paths {
		if t[p].regular() {
			want = append(want, p)
			ask.WriteString(t[p].id + "\n")
		}
	}
	size := map[string]int{}
	if len(want) == 0 {
		return size, nil
	}
	out, err := s.git(ctx, ask.Bytes(), "cat-file", "--batch-check=%(objectsize)")
	if err != nil {
		return nil, err
	}
	lines := strings.Fields(string(out))
	if len(lines) != len(want) {
		return nil, errors.New("git cat-file: some files are missing")
	}
	for i, p := range want {
		if size[p], err = strconv.Atoi(lines[i]); err != nil {
			return nil, err
		}
	}
	return size, nil
}

// read returns the content of each path in t. Paths that t lacks, links and
// nested repositories are left out.
func (s shadow) read(ctx context.Context, t tree, paths []string) (map[string][]byte, error) {
	var ask bytes.Buffer
	var want []string
	for _, p := range paths {
		if t[p].regular() {
			want = append(want, p)
			ask.WriteString(t[p].id + "\n")
		}
	}
	files := map[string][]byte{}
	if len(want) == 0 {
		return files, nil
	}
	out, err := s.git(ctx, ask.Bytes(), "cat-file", "--batch")
	if err != nil {
		return nil, err
	}
	for _, p := range want {
		header, rest, _ := bytes.Cut(out, []byte("\n"))
		var id, kind string
		var size int
		if _, err := fmt.Sscan(string(header), &id, &kind, &size); err != nil || size >= len(rest) {
			return nil, fmt.Errorf("git cat-file: cannot read %s", p)
		}
		files[p], out = rest[:size], rest[size+1:]
	}
	return files, nil
}

func (s shadow) diff(ctx context.Context, from, to, path string) (string, error) {
	out, err := s.git(ctx, nil, "diff-tree", "-p", "--no-renames", from, to, "--", path)
	return string(out), err
}
