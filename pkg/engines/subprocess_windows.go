//go:build !unix

package engines

import "os/exec"

// configureProcessGroup is a no-op where POSIX process groups do not exist:
// exec.CommandContext's default (kill the started process) stays in effect.
func configureProcessGroup(cmd *exec.Cmd) {}
