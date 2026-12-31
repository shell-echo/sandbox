package telemetry

import (
	"bytes"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRuntimeMetricsRecorderAllMetricsLowCardinalityAndHistogram(t *testing.T) {
	rec := NewRuntimeMetricsRecorder()

	rec.SetRuntimeInfo("docker", "standard")
	// Re-setting runtime info for docker replaces standard with hardened (no stale label).
	rec.SetRuntimeInfo("docker", "hardened")
	rec.SetRuntimeInfo("apple_container", "microvm")
	rec.SetRuntimeHealthy("docker", true)
	rec.SetRuntimeHealthy("apple_container", false)

	rec.SetInstancesActive("docker", "running", 3)
	rec.AddInstancesActive("docker", "running", -1)
	rec.AddInstancesActive("docker", "stopped", -5) // clamps to 0
	rec.ReplaceInstancesActive("apple_container", map[string]int64{"running": 2, "stopped": 1})
	rec.ReplaceInstancesActive("apple_container", map[string]int64{"running": 1})

	rec.SetCapabilitiesLoaded("builtin", true, 7)
	rec.SetCapabilitiesLoaded("plugin", true, 2)
	rec.SetCapabilitiesLoaded("plugin", false, 1)
	rec.RecordCapabilityReload("ok")
	rec.RecordCapabilityReload("error")

	rec.SetExecJobsActive("docker", "instances", 2)
	rec.AddExecJobsActive("docker", "composable", 1)
	rec.RecordExecJob("docker", "instances", "exited_ok", 20*time.Millisecond)
	rec.RecordExecJob("docker", "instances", "exited_ok", 200*time.Millisecond)
	rec.RecordExecJob("docker", "instances", "exited_ok", 2*time.Second)
	rec.RecordExecJob("docker", "composable", "timed_out", -5*time.Second) // negative clamps to 0

	rec.RecordFileOp("instances", "read", "workspace", "ok")
	rec.RecordFileOp("composable", "archive_extract", "projected", "symlink_blocked")
	rec.AddFileTransferBytes("instances", "file", "rx", 1024)
	rec.AddFileTransferBytes("instances", "archive", "tx", 4096)
	rec.AddFileTransferBytes("instances", "file", "rx", -10) // ignored

	rec.RecordSecurityBlock("instances", "symlink_blocked")
	rec.RecordSecurityBlock("composable", "egress_denied")

	rec.RecordStorageOp("s3", "hydrate", "ok")
	rec.RecordStorageOp("s3", "commit", "conflict")

	rec.RecordProjectedSync("composable", "ro", "ok")
	rec.RecordProjectedSync("instances", "rw", "permission_denied")

	rec.SetControlLeasesActive("composable", 4)
	rec.AddControlLeasesActive("composable", -1)
	rec.SetGatewayGrantsActive("composable", 5)
	rec.AddGatewayGrantsActive("composable", 2)
	rec.SetRecordingsActive("composable", 1)
	rec.AddRecordingsActive("composable", -99) // clamps to 0

	// Attempt high-cardinality label injection across every method.
	rec.SetRuntimeInfo("tenant-secret-id", "evil-isolation")
	rec.SetRuntimeHealthy("host-10.0.0.1", true)
	rec.SetInstancesActive("ws-9999", "custom-state-inject", 1)
	rec.SetCapabilitiesLoaded("plugin-secret-name", true, 1)
	rec.RecordCapabilityReload("stacktrace-secret")
	rec.SetExecJobsActive("node-xyz", "tenant-surface", 1)
	rec.RecordExecJob("node-xyz", "tenant-surface", "cmd-secret", time.Second)
	rec.RecordFileOp("tenant-a", "/etc/passwd", "/var/secret", "daemon-stderr")
	rec.AddFileTransferBytes("tenant-a", "badkind", "sideways", 100)
	rec.RecordSecurityBlock("tenant-a", "sni-evil.example.com")
	rec.RecordStorageOp("s3://private-bucket", "drop-table", "raw-sql-err")
	rec.RecordProjectedSync("tenant-a", "chmod777", "raw-err")
	rec.SetControlLeasesActive("principal-alice", 1)

	var buf bytes.Buffer
	if err := rec.WritePrometheus(&buf); err != nil {
		t.Fatalf("WritePrometheus: %v", err)
	}
	out := buf.String()

	forbiddenLeaks := []string{
		"tenant-secret-id", "evil-isolation", "host-10.0.0.1", "ws-9999",
		"custom-state-inject", "plugin-secret-name", "stacktrace-secret",
		"node-xyz", "tenant-surface", "cmd-secret", "tenant-a", "/etc/passwd",
		"/var/secret", "daemon-stderr", "badkind", "sideways",
		"sni-evil.example.com", "s3://private-bucket", "drop-table",
		"raw-sql-err", "chmod777", "raw-err", "principal-alice",
		`runtime_kind="docker",isolation_profile="standard"`,
	}
	for _, leak := range forbiddenLeaks {
		if strings.Contains(out, leak) {
			t.Fatalf("Prometheus output leaked forbidden/stale value %q:\n%s", leak, out)
		}
	}

	requiredLines := []string{
		`# TYPE sandbox_runtime_info gauge`,
		`sandbox_runtime_info{runtime_kind="apple_container",isolation_profile="microvm"} 1`,
		`sandbox_runtime_info{runtime_kind="docker",isolation_profile="hardened"} 1`,
		`# TYPE sandbox_runtime_healthy gauge`,
		`sandbox_runtime_healthy{runtime_kind="apple_container"} 0`,
		`sandbox_runtime_healthy{runtime_kind="docker"} 1`,
		`# TYPE sandbox_instances_active gauge`,
		`sandbox_instances_active{runtime_kind="docker",state="running"} 2`,
		`sandbox_instances_active{runtime_kind="docker",state="stopped"} 0`,
		`sandbox_instances_active{runtime_kind="apple_container",state="running"} 1`,
		`sandbox_instances_active{runtime_kind="apple_container",state="stopped"} 0`,
		`# TYPE sandbox_capabilities_loaded gauge`,
		`sandbox_capabilities_loaded{source="builtin",enabled="true"} 7`,
		`sandbox_capabilities_loaded{source="plugin",enabled="true"} 2`,
		`sandbox_capabilities_loaded{source="plugin",enabled="false"} 1`,
		`# TYPE sandbox_capability_reloads_total counter`,
		`sandbox_capability_reloads_total{result="ok"} 1`,
		`# TYPE sandbox_exec_jobs_active gauge`,
		`sandbox_exec_jobs_active{runtime_kind="docker",surface="instances"} 2`,
		`sandbox_exec_jobs_active{runtime_kind="docker",surface="composable"} 1`,
		`# TYPE sandbox_exec_jobs_total counter`,
		`sandbox_exec_jobs_total{runtime_kind="docker",surface="instances",outcome="exited_ok"} 3`,
		`# TYPE sandbox_exec_job_duration_seconds histogram`,
		`sandbox_exec_job_duration_seconds_bucket{runtime_kind="docker",surface="instances",outcome="exited_ok",le="0.05"} 1`,
		`sandbox_exec_job_duration_seconds_bucket{runtime_kind="docker",surface="instances",outcome="exited_ok",le="0.25"} 2`,
		`sandbox_exec_job_duration_seconds_bucket{runtime_kind="docker",surface="instances",outcome="exited_ok",le="1"} 2`,
		`sandbox_exec_job_duration_seconds_bucket{runtime_kind="docker",surface="instances",outcome="exited_ok",le="5"} 3`,
		`sandbox_exec_job_duration_seconds_bucket{runtime_kind="docker",surface="instances",outcome="exited_ok",le="+Inf"} 3`,
		`sandbox_exec_job_duration_seconds_sum{runtime_kind="docker",surface="instances",outcome="exited_ok"} 2.22`,
		`sandbox_exec_job_duration_seconds_count{runtime_kind="docker",surface="instances",outcome="exited_ok"} 3`,
		`# TYPE sandbox_file_ops_total counter`,
		`sandbox_file_ops_total{surface="instances",operation="read",target_root="workspace",result="ok"} 1`,
		`sandbox_file_ops_total{surface="composable",operation="archive_extract",target_root="projected",result="symlink_blocked"} 1`,
		`# TYPE sandbox_file_transfer_bytes_total counter`,
		`sandbox_file_transfer_bytes_total{surface="instances",kind="file",direction="rx"} 1024`,
		`sandbox_file_transfer_bytes_total{surface="instances",kind="archive",direction="tx"} 4096`,
		`# TYPE sandbox_security_blocks_total counter`,
		`sandbox_security_blocks_total{surface="instances",kind="symlink_blocked"} 1`,
		`sandbox_security_blocks_total{surface="composable",kind="egress_denied"} 1`,
		`# TYPE sandbox_storage_ops_total counter`,
		`sandbox_storage_ops_total{backend="s3",operation="hydrate",result="ok"} 1`,
		`sandbox_storage_ops_total{backend="s3",operation="commit",result="conflict"} 1`,
		`# TYPE sandbox_projected_sync_total counter`,
		`sandbox_projected_sync_total{surface="composable",mode="ro",result="ok"} 1`,
		`sandbox_projected_sync_total{surface="instances",mode="rw",result="permission_denied"} 1`,
		`# TYPE sandbox_control_leases_active gauge`,
		`sandbox_control_leases_active{surface="composable"} 3`,
		`# TYPE sandbox_gateway_grants_active gauge`,
		`sandbox_gateway_grants_active{surface="composable"} 7`,
		`# TYPE sandbox_recordings_active gauge`,
		`sandbox_recordings_active{surface="composable"} 0`,
	}
	for _, want := range requiredLines {
		if !strings.Contains(out, want) {
			t.Fatalf("missing expected Prometheus line %q in:\n%s", want, out)
		}
	}
}

func TestRuntimeMetricsRecorderNilSafetyAndConcurrency(t *testing.T) {
	var nilRec *RuntimeMetricsRecorder
	nilRec.SetRuntimeInfo("docker", "standard")
	nilRec.SetRuntimeHealthy("docker", true)
	nilRec.SetInstancesActive("docker", "running", 1)
	nilRec.AddInstancesActive("docker", "running", 1)
	nilRec.ReplaceInstancesActive("docker", map[string]int64{"running": 1})
	nilRec.SetCapabilitiesLoaded("builtin", true, 1)
	nilRec.RecordCapabilityReload("ok")
	nilRec.SetExecJobsActive("docker", "instances", 1)
	nilRec.AddExecJobsActive("docker", "instances", 1)
	nilRec.RecordExecJob("docker", "instances", "exited_ok", time.Second)
	nilRec.RecordFileOp("instances", "read", "workspace", "ok")
	nilRec.AddFileTransferBytes("instances", "file", "tx", 10)
	nilRec.RecordSecurityBlock("instances", "symlink_blocked")
	nilRec.RecordStorageOp("posix", "commit", "ok")
	nilRec.RecordProjectedSync("instances", "ro", "ok")
	nilRec.SetControlLeasesActive("composable", 1)
	nilRec.AddControlLeasesActive("composable", 1)
	nilRec.SetGatewayGrantsActive("composable", 1)
	nilRec.AddGatewayGrantsActive("composable", 1)
	nilRec.SetRecordingsActive("composable", 1)
	nilRec.AddRecordingsActive("composable", 1)

	if err := nilRec.WritePrometheus(&bytes.Buffer{}); !errors.Is(err, ErrInvalidMetric) {
		t.Fatalf("nil WritePrometheus = %v, want ErrInvalidMetric", err)
	}
	rec := NewRuntimeMetricsRecorder()
	if err := rec.WritePrometheus(nil); !errors.Is(err, ErrInvalidMetric) {
		t.Fatalf("nil writer WritePrometheus = %v, want ErrInvalidMetric", err)
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				rec.RecordExecJob("docker", "instances", "exited_ok", 100*time.Millisecond)
				rec.RecordFileOp("instances", "write", "workspace", "ok")
				rec.AddFileTransferBytes("instances", "file", "rx", 64)
				var buf bytes.Buffer
				_ = rec.WritePrometheus(&buf)
			}
		}()
	}
	wg.Wait()
}
