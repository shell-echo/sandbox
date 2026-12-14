package cmd

import (
	"errors"
	"os"
	"strings"

	"github.com/shell-echo/sandbox-runtime/internal/artifactverify"
)

const (
	envArtifactManifest  = "SANDBOX_RUNTIME_ARTIFACT_MANIFEST"
	envArtifactSignature = "SANDBOX_RUNTIME_ARTIFACT_SIGNATURE"
	envArtifactPublicKey = "SANDBOX_RUNTIME_ARTIFACT_PUBLIC_KEY"
)

// verifyConfiguredStartupArtifacts enforces fail-closed pre-startup artifact
// manifest verification whenever any artifact-verification environment input
// is configured. Partial configuration, mutable/unpinned manifests, non-0600
// files, or invalid Ed25519 signatures reject startup before binding listeners.
func verifyConfiguredStartupArtifacts() error {
	manifestPath := strings.TrimSpace(os.Getenv(envArtifactManifest))
	sigPath := strings.TrimSpace(os.Getenv(envArtifactSignature))
	pubPath := strings.TrimSpace(os.Getenv(envArtifactPublicKey))
	if manifestPath == "" && sigPath == "" && pubPath == "" {
		return nil
	}
	if manifestPath == "" || sigPath == "" || pubPath == "" {
		return errors.New("incomplete startup artifact verification configuration")
	}
	if _, err := artifactverify.VerifyFiles(manifestPath, sigPath, pubPath); err != nil {
		return err
	}
	return nil
}
