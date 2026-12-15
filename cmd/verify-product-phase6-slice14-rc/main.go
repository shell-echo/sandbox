package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/shell-echo/sandbox-runtime/internal/deploymentprofile"
	"github.com/shell-echo/sandbox-runtime/internal/secretfile"
)

const maxRCManifestBytes int64 = 1 << 20

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "Slice 14 RC manifest rejected: %v\n", err)
		os.Exit(1)
	}
}

func run(arguments []string, output io.Writer) error {
	flags := flag.NewFlagSet("verify-product-phase6-slice14-rc", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	manifestPath := flags.String("manifest", "", "absolute mode-0600 signed Slice 14 RC manifest JSON")
	publicKeyPath := flags.String("public-key", "", "absolute mode-0600 Ed25519 public key")
	if err := flags.Parse(arguments); err != nil || flags.NArg() != 0 || *manifestPath == "" || *publicKeyPath == "" {
		return errors.New("Slice 14 RC verifier requires -manifest and -public-key")
	}
	raw, err := secretfile.Read(*manifestPath, maxRCManifestBytes)
	if err != nil {
		return deploymentprofile.ErrInvalidRCManifest
	}
	var manifest deploymentprofile.ReleaseCandidateManifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&manifest); err != nil {
		return deploymentprofile.ErrInvalidRCManifest
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return deploymentprofile.ErrInvalidRCManifest
	}
	pub, err := secretfile.Read(*publicKeyPath, ed25519.PublicKeySize)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return deploymentprofile.ErrInvalidRCManifest
	}
	if err := manifest.ValidateAndVerify(ed25519.PublicKey(pub)); err != nil {
		return err
	}
	_, err = fmt.Fprintf(output,
		"verified Slice 14 RC manifest: run=%s scenarios=%d profile=%s digest=%s\n",
		manifest.RunID, len(manifest.Scenarios), manifest.ProfileDigest, manifest.ManifestDigest)
	return err
}
