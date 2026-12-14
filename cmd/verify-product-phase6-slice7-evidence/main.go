package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/shell-echo/sandbox-runtime/internal/phase6supplychain"
	"github.com/shell-echo/sandbox-runtime/internal/secretfile"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "Slice 7 supply-chain verification rejected: %v\n", err)
		os.Exit(1)
	}
}

func platformSlug(platform string) string {
	return strings.NewReplacer("/", "-", "_", "-").Replace(platform)
}

func run(arguments []string, output io.Writer) error {
	flags := flag.NewFlagSet("verify-product-phase6-slice7-evidence", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	bundlePath := flags.String("bundle", "", "absolute mode-0600 Slice 7 supply-chain bundle JSON")
	signaturePath := flags.String("signature", "", "absolute mode-0600 detached Ed25519 signature")
	publicKeyPath := flags.String("public-key", "", "absolute mode-0600 Ed25519 public key")
	sbomDir := flags.String("sbom-dir", "", "optional directory containing mode-0600 <role>-<platform>.cdx.json SBOM files")
	provenanceDir := flags.String("provenance-dir", "", "optional directory containing mode-0600 <role>-<platform>.slsa.json SLSA provenance files")
	requireDist := flags.Bool("require-distribution-ready", true, "require full license and copyleft source-offer compliance")
	if err := flags.Parse(arguments); err != nil || flags.NArg() != 0 ||
		*bundlePath == "" || *signaturePath == "" || *publicKeyPath == "" {
		return errors.New("Slice 7 verifier requires -bundle, -signature, and -public-key")
	}
	bundle, err := phase6supplychain.VerifyFiles(*bundlePath, *signaturePath, *publicKeyPath, *requireDist)
	if err != nil {
		return err
	}
	sbomVerified := 0
	provVerified := 0
	for _, img := range bundle.Images {
		for _, p := range img.Platforms {
			slug := img.Role + "-" + platformSlug(p.Platform)
			if *sbomDir != "" {
				raw, err := secretfile.Read(filepath.Join(*sbomDir, slug+".cdx.json"), phase6supplychain.MaxSBOMBytes)
				if err != nil {
					return phase6supplychain.ErrInvalidSBOM
				}
				if err := phase6supplychain.VerifySBOMDocument(raw, p.SBOMDigest); err != nil {
					return err
				}
				sbomVerified++
			}
			if *provenanceDir != "" {
				raw, err := secretfile.Read(filepath.Join(*provenanceDir, slug+".slsa.json"), phase6supplychain.MaxProvenanceMax)
				if err != nil {
					return phase6supplychain.ErrInvalidProvenance
				}
				if err := phase6supplychain.VerifyProvenanceDocument(raw, p.ProvenanceDigest, bundle.Revision, img.IndexDigest); err != nil {
					return err
				}
				provVerified++
			}
		}
	}
	_, err = fmt.Fprintf(output,
		"verified Slice 7 supply-chain bundle: revision=%s images=%d licenses=%d sboms=%d provenances=%d distribution_ready=%t digest=%s\n",
		bundle.Revision, len(bundle.Images), len(bundle.LicenseCompliance.Entries),
		sbomVerified, provVerified, bundle.LicenseCompliance.DistributionReady, bundle.BundleDigest)
	return err
}
