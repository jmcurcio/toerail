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

// Run starts argv in dir and returns what it wrote. env is the child's
// whole environment: a hostile repository can set variables for hooks, so
// nothing is inherited. When ctx ends, Run kills the child and everything it
// started, and returns ctx's error.
func Run(ctx context.Context, env []string, dir string, stdin []byte, argv ...string) (stdout, stderr []byte, err error) {
	var out, warnings bytes.Buffer
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env, cmd.Dir = append([]string{}, env...), dir
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(stdin), &out, &warnings
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	killGroup := func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.Cancel = killGroup
	cmd.WaitDelay = 200 * time.Millisecond // a grandchild may hold the pipes open

	err = cmd.Run()
	if errors.Is(err, exec.ErrWaitDelay) {
		_ = killGroup()
		err = nil
	}
	if err != nil && ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	return out.Bytes(), warnings.Bytes(), err
}
