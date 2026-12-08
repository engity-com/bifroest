package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/echocat/slf4g"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := runBuildCLI(ctx, newBase(), os.Args[1:]); err != nil {
		log.WithError(err).Error("execution failed")
		os.Exit(1)
	}
}
