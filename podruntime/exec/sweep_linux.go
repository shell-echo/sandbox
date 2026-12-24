//go:build linux

package exec

import (
	"context"
	"errors"
	"os"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// HardenWorkerProcess disables ptrace/core dumps on the calling worker-agent
// process (PR_SET_DUMPABLE=0) so untrusted same-UID child processes cannot
// attach or read /proc/1/mem.
func HardenWorkerProcess() error {
	return unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
}

// PIDNamespaceSweeper cleans an isolated worker container PID namespace when
// invoked from PID 1 after closing new workload admission. It sends SIGSTOP
// followed by SIGKILL to all non-PID-1 tasks in the namespace, reaps zombies
// via wait4(-1, WNOHANG), and requires two consecutive /proc scans showing 0
// residual tasks besides PID 1.
//
// Processes stuck in TASK_UNINTERRUPTIBLE (D state) cannot be killed within the
// deadline; Sweep honestly returns remaining > 0 so the caller quarantines the
// instance instead of falsely reporting clean.
type PIDNamespaceSweeper struct{}

func (s *PIDNamespaceSweeper) Sweep(ctx context.Context, _ int) (int, error) {
	if os.Getpid() != 1 {
		return 1, errors.New("PIDNamespaceSweeper must run as PID 1 in an isolated worker PID namespace")
	}
	cleanPasses := 0
	for {
		if err := ctx.Err(); err != nil {
			rem := countOtherPIDs()
			if rem == 0 {
				rem = 1
			}
			return rem, err
		}
		// Atomically freeze all non-PID-1 tasks in this PID namespace, then kill.
		_ = syscall.Kill(-1, syscall.SIGSTOP)
		_ = syscall.Kill(-1, syscall.SIGKILL)
		reapZombies()

		rem := countOtherPIDs()
		if rem == 0 {
			cleanPasses++
			if cleanPasses >= 2 {
				return 0, nil
			}
			time.Sleep(30 * time.Millisecond)
			continue
		}
		cleanPasses = 0
		time.Sleep(50 * time.Millisecond)
	}
}

func reapZombies() {
	for {
		var ws syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &ws, syscall.WNOHANG, nil)
		if pid <= 0 || err != nil {
			return
		}
	}
}

func countOtherPIDs() int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 1
	}
	self := os.Getpid()
	count := 0
	for _, entry := range entries {
		pid, convErr := strconv.Atoi(entry.Name())
		if convErr != nil || pid <= 0 || pid == self {
			continue
		}
		count++
	}
	return count
}
