// Package proc runs child processes.
package proc

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"syscall"
	"time"
)

// Run starts argv in dir and returns its standard output. env is the child's
// whole environment: a hostile repository can set variables for hooks, so
// nothing is inherited. When ctx ends, Run kills the child and everything it
// started, and returns ctx's error.
func Run(ctx context.Context, env []string, dir string, stdin []byte, argv ...string) ([]byte, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env, cmd.Dir = append([]string{}, env...), dir
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(stdin), &stdout, &stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	killGroup := func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.Cancel = killGroup
	cmd.WaitDelay = 200 * time.Millisecond // a grandchild may hold the pipes open

	err := cmd.Run()
	if errors.Is(err, exec.ErrWaitDelay) {
		_ = killGroup()
		err = nil
	}
	if err != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if exit, ok := errors.AsType[*exec.ExitError](err); ok {
		exit.Stderr = stderr.Bytes()
	}
	return stdout.Bytes(), err
}
