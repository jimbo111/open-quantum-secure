package engines

import (
	"context"
	"errors"
	"os/exec"
	"syscall"
	"time"
)

// startRetryBudget bounds how long StartRetrying keeps retrying.
const startRetryBudget = 2 * time.Second

// StartRetrying starts the command build returns, retrying while exec
// fails with ETXTBSY ("text file busy").
//
// Linux refuses to exec a file that some process holds open for writing.
// When an engine binary has just been written (downloaded by the engine
// manager, or a fake binary in a test) and another goroutine forks at that
// moment, the child inherits the write descriptor until it execs. Our exec
// then fails although nothing is wrong. The window is microseconds wide,
// so a short retry resolves it.
//
// build is called once per attempt: an exec.Cmd cannot be started twice,
// so set up pipes and buffers inside build. Other errors, and ctx ending,
// stop at once.
func StartRetrying(ctx context.Context, build func() (*exec.Cmd, error)) (*exec.Cmd, error) {
	deadline := time.Now().Add(startRetryBudget)
	delay := 5 * time.Millisecond
	for {
		cmd, err := build()
		if err != nil {
			return nil, err
		}
		err = cmd.Start()
		if err == nil {
			return cmd, nil
		}
		if !errors.Is(err, syscall.ETXTBSY) || time.Now().After(deadline) {
			return cmd, err
		}
		select {
		case <-ctx.Done():
			return cmd, err
		case <-time.After(delay):
		}
		if delay < 100*time.Millisecond {
			delay *= 2
		}
	}
}

// runRetrying is cmd.Run with StartRetrying for the start.
func runRetrying(ctx context.Context, build func() (*exec.Cmd, error)) error {
	cmd, err := StartRetrying(ctx, build)
	if err != nil {
		return err
	}
	return cmd.Wait()
}
