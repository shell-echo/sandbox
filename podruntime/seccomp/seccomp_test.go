package seccomp

import (
	_ "embed"
	"encoding/json"
	"testing"
)

//go:embed worker-seccomp.json
var workerSeccompJSON []byte

func TestWorkerSeccompProfileBlocksHighRiskSyscalls(t *testing.T) {
	var profile struct {
		DefaultAction string   `json:"defaultAction"`
		Architectures []string `json:"architectures"`
		Syscalls      []struct {
			Names  []string `json:"names"`
			Action string   `json:"action"`
		} `json:"syscalls"`
	}
	if err := json.Unmarshal(workerSeccompJSON, &profile); err != nil {
		t.Fatalf("unmarshal worker-seccomp.json: %v", err)
	}
	if profile.DefaultAction != "SCMP_ACT_ALLOW" || len(profile.Architectures) < 2 {
		t.Fatalf("unexpected header: %+v", profile)
	}
	blocked := make(map[string]bool)
	for _, rule := range profile.Syscalls {
		if rule.Action == "SCMP_ACT_ERRNO" {
			for _, name := range rule.Names {
				blocked[name] = true
			}
		}
	}
	for _, mustBlock := range []string{"unshare", "ptrace", "io_uring_setup", "io_uring_enter", "bpf", "mount", "setns"} {
		if !blocked[mustBlock] {
			t.Fatalf("expected syscall %q to be blocked in worker-seccomp.json", mustBlock)
		}
	}
	// PIDNamespaceSweeper and worker hardening require kill/wait4/prctl/pidfd_open to remain allowed.
	for _, mustAllow := range []string{"kill", "wait4", "prctl", "pidfd_open", "pidfd_send_signal"} {
		if blocked[mustAllow] {
			t.Fatalf("required worker syscall %q must not be blocked", mustAllow)
		}
	}
}
