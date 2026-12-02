//go:build unix

package engines

import (
	"os/exec"
	"syscall"
)

// configureProcessGroup starts the child in its own process group and makes
// context cancellation kill the whole group.
//
// exec.CommandContext only kills the process it started. Engines such as
// semgrep and cdxgen fork workers (and wrapper scripts fork the real tool);
// after a timeout those kept running, holding CPU and file handles until
// they finished on their own. With Setpgid the child's pid is also its
// group id, so kill(-pid) reaches every descendant that has not left the
// group.
func configureProcessGroup(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if err == syscall.ESRCH {
			// The group is already gone; report it the way os.Process.Kill
			// does so exec treats the cancel as a no-op.
			return cmd.Process.Kill()
		}
		return err
	}
}
