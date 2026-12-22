package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/towardstrust/cli/pkg/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := cli.Run(ctx, os.Args[1:], cli.RuntimeDeps{
		In:     os.Stdin,
		Out:    os.Stdout,
		ErrOut: os.Stderr,
	})
	stop()
	os.Exit(code)
}
