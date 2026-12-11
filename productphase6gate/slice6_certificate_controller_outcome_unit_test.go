//go:build phase6slice6gate

package productphase6gate

import (
	"errors"
	"os/exec"
	"strings"
	"testing"
)

func TestSlice6CertificateControllerStickyDrainClassRemainsOpenNoIssuer(t *testing.T) {
	failed := exec.Command("/bin/sh", "-c", "exit 1").Run()
	exactFailure := []byte("certificate controller failed: stage credential-revoke: workload certificate authority unavailable\n")
	if slice6CertificateControllerDrainClass(nil, nil, true) != "clean_exit" ||
		slice6CertificateControllerDrainClass(failed, exactFailure, true) != "sticky_credential_revoke" ||
		slice6CertificateControllerDrainClass(failed, exactFailure, false) != "" ||
		slice6CertificateControllerDrainClass(failed, []byte("unrelated-failure"), true) != "" {
		t.Fatal("controller sticky fault was washed into clean exit or unrelated failure was accepted")
	}
	runID := strings.Repeat("a", 32)
	profile := "sha256:" + strings.Repeat("d", 64)
	valid := slice6CertificateControllerOutcome{RunID: runID, ProfileDigest: profile,
		ContainerID: strings.Repeat("b", 64),
		DrainClass:  "sticky_credential_revoke", PhysicalConverged: true}
	if !valid.validForRun(runID, profile) || valid.cleanForRun(runID, profile) ||
		valid.validForRun(strings.Repeat("c", 32), profile) ||
		valid.validForRun(runID, "sha256:"+strings.Repeat("e", 64)) {
		t.Fatal("physical convergence lost exact run binding")
	}
	clean := valid
	clean.DrainClass = "clean_exit"
	if !clean.cleanForRun(runID, profile) || clean.cleanForRun(strings.Repeat("c", 32), profile) {
		t.Fatal("clean exit lost exact run binding")
	}
	for _, mutation := range []slice6CertificateControllerOutcome{
		{RunID: runID, ProfileDigest: profile, ContainerID: valid.ContainerID, DrainClass: "clean_exit"},
		{RunID: runID, ProfileDigest: profile, ContainerID: valid.ContainerID, DrainClass: "ignored_failure", PhysicalConverged: true},
		{RunID: runID, ProfileDigest: profile, ContainerID: "backend-id", DrainClass: valid.DrainClass, PhysicalConverged: true},
	} {
		if mutation.validForRun(runID, profile) {
			t.Fatal("unproved controller convergence accepted")
		}
	}
}

func TestSlice6CertificateControllerMixedFailureIsNotStickyNoIssuer(t *testing.T) {
	failed := exec.Command("/bin/sh", "-c", "exit 1").Run()
	const revoke = "stage credential-revoke: workload certificate authority unavailable\n"
	const drain = "stage managed-run-drain: workload certificate authority unavailable\n"
	const prefix = "certificate controller failed: "
	for _, output := range []string{prefix + revoke + drain, prefix + drain + revoke, prefix + revoke + "\n"} {
		if slice6CertificateControllerDrainClass(failed, []byte(output), true) != "" {
			t.Fatal("combined or noncanonical failure was accepted as the known sticky class")
		}
	}
	for _, err := range []error{errors.New("attach transport failed"), exec.Command("/bin/sh", "-c", "exit 2").Run()} {
		if slice6CertificateControllerDrainClass(err, []byte(prefix+revoke), true) != "" {
			t.Fatal("known message was accepted without attach exit 1")
		}
	}
}

func TestSlice6CertificateControllerStickyExitRequiresSameContainerNoIssuer(t *testing.T) {
	id, runID := strings.Repeat("1", 64), strings.Repeat("2", 32)
	state := id + " " + runID + " exited false 0 1 false 0 false\n"
	if !validSlice6CertificateStickyExit([]byte(state), id, runID) {
		t.Fatal("same-container natural exit 1 was rejected")
	}
	for _, bad := range []string{
		strings.Replace(state, id, strings.Repeat("3", 64), 1),
		strings.Replace(state, runID, strings.Repeat("4", 32), 1),
		strings.Replace(state, "exited", "running", 1),
		strings.Replace(state, " 1 false ", " 137 false ", 1),
		strings.Replace(state, " 1 false ", " 1 true ", 1),
	} {
		if validSlice6CertificateStickyExit([]byte(bad), id, runID) {
			t.Fatal("sticky classification accepted a mismatched container exit")
		}
	}
}
