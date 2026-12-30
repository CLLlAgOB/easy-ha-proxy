package fullbackup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
)

// errCancelled is Ctrl+C or a request to end: services are started again and
// a restore still rolls back on it.
var errCancelled = errors.New("Cancelled.")

var (
	interrupted atomic.Bool
	// finishing counts the work that a request to stop does not cut short.
	finishing atomic.Int32
	// runContext ends the running command when a stop is asked for.
	runContext atomic.Pointer[context.Context]
)

// catchStops turns Ctrl+C and SIGTERM into an error from here until the
// returned function runs. Without it either would end the process while the
// gateway's services are stopped, and nothing would start them again.
func catchStops() func() {
	interrupted.Store(false)
	ctx, cancel := context.WithCancel(context.Background())
	runContext.Store(&ctx)
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-signals:
				if !interrupted.Swap(true) {
					fmt.Fprintln(terminalOutput{os.Stderr}, "\nStopping; what was stopped or changed is put back first.")
				}
				cancel()
			case <-done:
				return
			}
		}
	}()
	return func() {
		signal.Stop(signals)
		close(done)
		runContext.Store(nil)
		interrupted.Store(false)
		cancel()
	}
}

// finish keeps a request to stop from cutting short what follows, until the
// returned function runs: starting services again and rolling back.
func finish() func() {
	finishing.Add(1)
	return func() { finishing.Add(-1) }
}

func checkInterrupt() error {
	if finishing.Load() == 0 && interrupted.Load() {
		return errCancelled
	}
	return nil
}

func commandContext() context.Context {
	if ctx := runContext.Load(); ctx != nil && finishing.Load() == 0 {
		return *ctx
	}
	return context.Background()
}
