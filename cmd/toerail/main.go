// Command toerail checks an AI agent's code changes for security flaws.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/jmcurcio/toerail/internal/adapters/claude"
	"github.com/jmcurcio/toerail/internal/contract"
	"github.com/jmcurcio/toerail/internal/core"
)

const usage = `usage:
  toerail init [--home DIR]          set Toerail up (default ~/.toerail)
  toerail hook claude --home DIR     answer a Claude Code hook
`

func main() {
	args := os.Args[1:]
	switch {
	case len(args) > 0 && args[0] == "init":
		if err := initialize(homeFlag(args[1:])); err != nil {
			fmt.Fprintln(os.Stderr, "toerail init:", err)
			os.Exit(1)
		}
	case len(args) > 1 && args[0] == "hook" && args[1] == "claude":
		hook(homeFlag(args[2:]))
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(1) // Claude Code reads 2 as a block
	}
}

func homeFlag(args []string) string {
	flags := flag.NewFlagSet("toerail", flag.ContinueOnError)
	home := flags.String("home", "", "Toerail's folder")
	if err := flags.Parse(args); err != nil || flags.NArg() > 0 {
		os.Exit(1)
	}
	return *home
}

// hook always exits 0 and explains any failure to the developer, because
// Claude Code carries on without a word when a hook crashes.
func hook(home string) {
	var ev contract.Event
	fail := func(problem any) {
		_ = claude.Encode(os.Stdout, ev.Kind, contract.Verdict{Checks: []contract.Check{
			{Name: "toerail", Status: contract.Failed, Detail: fmt.Sprint(problem)},
		}})
	}
	defer func() {
		if p := recover(); p != nil {
			fail("internal error")
		}
	}()
	// Claude Code stops hooks with a signal when the developer presses Esc.
	// Ending the context also stops the programs we started.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer stop()

	ev, err := claude.Decode(os.Stdin)
	if err != nil {
		fail(err)
		return
	}
	runner, err := core.Open(home)
	if err != nil {
		fail(err)
		return
	}
	if err := claude.Encode(os.Stdout, ev.Kind, runner.Handle(ctx, ev)); err != nil {
		fmt.Fprintln(os.Stderr, "toerail:", err)
	}
}
