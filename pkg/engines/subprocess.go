package engines

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// MaxSubprocessStdout bounds how much child stdout RunSubprocess buffers.
// Engines parse the whole buffer as one JSON document, so a runaway child
// (or a pathological repository) would otherwise grow the scanner's memory
// without limit. Exceeding it kills the child and fails the run with
// ErrSubprocessOutputTooLarge. It is a variable so embedders and tests can
// tune it; set it before any scan starts.
var MaxSubprocessStdout int64 = 512 << 20

// ErrSubprocessOutputTooLarge is returned (wrapped) by RunSubprocess when
// the child wrote more than MaxSubprocessStdout bytes to stdout.
var ErrSubprocessOutputTooLarge = errors.New("subprocess stdout exceeds limit")

const (
	// stderr is kept as the first stderrHeadBytes plus the last
	// stderrTailBytes — 64 KB in total. The head carries the actual error
	// (RedactStderr reports the first lines), the tail the final state; a
	// child that logs every file it visits no longer accumulates megabytes.
	stderrHeadBytes = 4 << 10
	stderrTailBytes = 60 << 10
)

// RunSubprocess executes binary with args under ctx, applying the mandatory
// subprocess-safety conventions so individual engines cannot forget them:
//   - the child runs in its own process group and cancellation kills the
//     whole group (Unix), so helpers it spawned do not outlive the scan;
//   - cmd.WaitDelay = 2s bounds ctx-cancel cleanup (a grand-child holding
//     the pipe open would otherwise block cmd.Wait() past SIGKILL);
//   - stdout is capped at MaxSubprocessStdout and stderr at 64 KB;
//   - stderr is returned already passed through RedactStderr, safe to embed
//     in error messages;
//   - a start that fails with ETXTBSY is retried briefly (see StartRetrying).
//
// Exit-code policy, empty-output policy, and error wording stay with the
// caller: stdout bytes and the raw run error are returned untouched.
func RunSubprocess(ctx context.Context, binary string, args ...string) ([]byte, string, error) {
	return RunSubprocessDir(ctx, "", binary, args...)
}

// subprocessBinary returns binary as os/exec must be given it when the
// child runs in another working directory: exec resolves a relative path
// that contains a separator against cmd.Dir, not against this process's
// directory.
func subprocessBinary(dir, binary string) string {
	if dir == "" || filepath.IsAbs(binary) || !strings.ContainsRune(binary, filepath.Separator) {
		return binary
	}
	if abs, err := filepath.Abs(binary); err == nil {
		return abs
	}
	return binary
}

// RunSubprocessDir is RunSubprocess with the child's working directory set
// to dir ("" keeps this process's directory). Tools that resolve exclude
// globs against their working directory (ast-grep, semgrep) are run inside
// the scan root, so a pattern like "build/**" can only match below the root
// and never a directory above it.
func RunSubprocessDir(ctx context.Context, dir, binary string, args ...string) ([]byte, string, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	stderrBuf := &headTailBuffer{head: stderrHeadBytes, tail: stderrTailBytes}
	stdoutBuf := &limitedBuffer{limit: MaxSubprocessStdout, onExceed: cancel}

	runErr := runRetrying(ctx, func() (*exec.Cmd, error) {
		cmd := exec.CommandContext(ctx, subprocessBinary(dir, binary), args...)
		cmd.Dir = dir
		cmd.Stdout = stdoutBuf
		cmd.Stderr = stderrBuf
		cmd.WaitDelay = 2 * time.Second
		configureProcessGroup(cmd)
		return cmd, nil
	})
	if stdoutBuf.exceeded {
		runErr = fmt.Errorf("%w (%d bytes)", ErrSubprocessOutputTooLarge, stdoutBuf.limit)
	}
	return stdoutBuf.buf.Bytes(), RedactStderr(stderrBuf.String()), runErr
}

// RunSubprocessNoStdout is RunSubprocess for engines that never read child
// stdout: cmd.Stdout stays nil so the child writes directly to the OS null
// device — no pipe, no in-memory buffering, and no WaitDelay I/O hazard from
// a grand-child inheriting the stdout pipe. Matches pre-runner behavior of
// the cmd.Run() engines.
func RunSubprocessNoStdout(ctx context.Context, binary string, args ...string) (redactedStderr string, runErr error) {
	return RunSubprocessNoStdoutDir(ctx, "", binary, args...)
}

// RunSubprocessNoStdoutDir is RunSubprocessNoStdout with the child's working
// directory set to dir ("" keeps this process's directory); see
// RunSubprocessDir.
func RunSubprocessNoStdoutDir(ctx context.Context, dir, binary string, args ...string) (redactedStderr string, runErr error) {
	stderrBuf := &headTailBuffer{head: stderrHeadBytes, tail: stderrTailBytes}
	runErr = runRetrying(ctx, func() (*exec.Cmd, error) {
		cmd := exec.CommandContext(ctx, subprocessBinary(dir, binary), args...)
		cmd.Dir = dir
		cmd.Stderr = stderrBuf
		cmd.WaitDelay = 2 * time.Second
		configureProcessGroup(cmd)
		return cmd, nil
	})
	return RedactStderr(stderrBuf.String()), runErr
}

// limitedBuffer accumulates writes up to limit bytes. The write that would
// cross the limit is refused, onExceed is called once, and every later write
// fails — which stops os/exec's copy loop.
type limitedBuffer struct {
	buf      bytes.Buffer
	limit    int64
	exceeded bool
	onExceed func()
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.exceeded {
		return 0, ErrSubprocessOutputTooLarge
	}
	if b.limit > 0 && int64(b.buf.Len())+int64(len(p)) > b.limit {
		b.exceeded = true
		if b.onExceed != nil {
			b.onExceed()
		}
		return 0, ErrSubprocessOutputTooLarge
	}
	return b.buf.Write(p)
}

// headTailBuffer keeps the first head bytes and the last tail bytes written
// to it and drops the middle. It never fails a write.
type headTailBuffer struct {
	head, tail int
	first      []byte
	last       []byte // ring-ordered: always the most recent <= tail bytes
	dropped    int64
}

func (b *headTailBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if room := b.head - len(b.first); room > 0 {
		take := room
		if take > len(p) {
			take = len(p)
		}
		b.first = append(b.first, p[:take]...)
		p = p[take:]
	}
	if len(p) == 0 {
		return n, nil
	}
	if len(p) >= b.tail {
		b.dropped += int64(len(b.last)) + int64(len(p)-b.tail)
		b.last = append(b.last[:0], p[len(p)-b.tail:]...)
		return n, nil
	}
	if over := len(b.last) + len(p) - b.tail; over > 0 {
		b.dropped += int64(over)
		b.last = append(b.last[:0], b.last[over:]...)
	}
	b.last = append(b.last, p...)
	return n, nil
}

func (b *headTailBuffer) String() string {
	if b.dropped == 0 {
		return string(b.first) + string(b.last)
	}
	return fmt.Sprintf("%s\n…[%d bytes of stderr dropped]…\n%s", b.first, b.dropped, b.last)
}
