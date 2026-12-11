// control-source-review is an operator planning tool. Candidate mode builds in
// owned temporary storage and uses the selected Go caches; it never connects
// to Docker, provisions credentials or grants runtime admission. Candidate
// input requires explicit base_manifest/base_config originals; the base pin is
// repository-owned and cannot be supplied in JSON. Its operator
// supervisor must enforce a hard wall limit around non-cancellable file I/O.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/phase6fdloader"
	"github.com/shell-echo/sandbox-runtime/internal/phase6profilebuilder"
	"github.com/shell-echo/sandbox-runtime/internal/phase6rolecandidate"
	"github.com/shell-echo/sandbox-runtime/internal/phase6security"
)

var errUsage = errors.New("read canonical Profile, -intent, -base, -artifact, -v2-control-images, -v2-role-images, -v2-freeze or -candidate input from stdin")

func run(ctx context.Context, args []string, input io.Reader, output io.Writer) error {
	if len(args) > 1 || len(args) == 1 && args[0] != "-intent" && args[0] != "-base" && args[0] != "-candidate" &&
		args[0] != "-artifact" && args[0] != "-v2-control-images" && args[0] != "-v2-role-images" && args[0] != "-v2-freeze" {
		return errUsage
	}
	if ctx == nil || ctx.Err() != nil {
		return errors.New("invalid input")
	}
	maximum := 4 << 20
	if len(args) == 1 && args[0] != "-intent" {
		maximum = 64 << 10
	}
	data, e := io.ReadAll(io.LimitReader(input, int64(maximum)+1))
	if e != nil || len(data) > maximum || ctx.Err() != nil {
		return errors.New("invalid input")
	}
	if len(args) == 1 && args[0] == "-base" {
		var request phase6rolecandidate.InheritedBaseInput
		if phase6fdloader.DecodeCanonical(data, &request) != nil {
			return errors.New("invalid held inherited base input")
		}
		review, err := phase6rolecandidate.ReviewInheritedBaseCorrespondence(ctx, request)
		if err != nil || ctx.Err() != nil {
			return errors.New("held inherited base correspondence unavailable")
		}
		return json.NewEncoder(output).Encode(review)
	}
	if len(args) == 1 && args[0] == "-candidate" {
		var request phase6rolecandidate.ControlCandidateInput
		if phase6fdloader.DecodeCanonical(data, &request) != nil {
			return errors.New("invalid held source candidate input")
		}
		review, err := phase6rolecandidate.ReviewControlSourceCandidate(ctx, request)
		if err != nil || ctx.Err() != nil {
			return errors.New("held source candidate unavailable")
		}
		return json.NewEncoder(output).Encode(review)
	}
	if len(args) == 1 && args[0] == "-artifact" {
		var request phase6rolecandidate.ControlArtifactInput
		if phase6fdloader.DecodeCanonical(data, &request) != nil {
			return errors.New("invalid held Control artifact input")
		}
		review, err := phase6rolecandidate.ReviewControlArtifact(ctx, request)
		if err != nil || ctx.Err() != nil {
			return errors.New("held Control artifact correspondence unavailable")
		}
		return json.NewEncoder(output).Encode(review)
	}
	if len(args) == 1 && args[0] == "-v2-control-images" {
		var request phase6profilebuilder.Slice6V2ControlImageInputs
		if phase6fdloader.DecodeCanonical(data, &request) != nil {
			return errors.New("invalid held v2 Control images input")
		}
		review, err := phase6profilebuilder.ReviewSlice6V2ControlImages(ctx, request)
		if err != nil || ctx.Err() != nil {
			return errors.New("held v2 Control image correspondence unavailable")
		}
		return json.NewEncoder(output).Encode(review)
	}
	if len(args) == 1 && args[0] == "-v2-role-images" {
		var request phase6profilebuilder.Slice6V2RoleImageInputs
		if phase6fdloader.DecodeCanonical(data, &request) != nil {
			return errors.New("invalid held v2 role images input")
		}
		review, err := phase6profilebuilder.ReviewSlice6V2RoleImages(ctx, request)
		if errors.Is(err, phase6profilebuilder.ErrInvalidControlStorageSupply) {
			return errors.New("held v2 Control storage correspondence unavailable")
		}
		if errors.Is(err, phase6profilebuilder.ErrInvalidRoleProfile) {
			return errors.New("held v2 Profile role correspondence unavailable")
		}
		if errors.Is(err, phase6profilebuilder.ErrInvalidScannerRuleSupply) {
			return errors.New("held v2 Scanner rule correspondence unavailable")
		}
		if err != nil || ctx.Err() != nil {
			return errors.New("held v2 role image correspondence unavailable")
		}
		return json.NewEncoder(output).Encode(review)
	}
	if len(args) == 1 && args[0] == "-v2-freeze" {
		var request phase6profilebuilder.Slice6V2RoleImageInputs
		if phase6fdloader.DecodeCanonical(data, &request) != nil {
			return errors.New("invalid held v2 freeze input")
		}
		document, err := phase6profilebuilder.FreezeSlice6V2RoleProfile(ctx, request)
		if errors.Is(err, phase6profilebuilder.ErrInvalidControlStorageSupply) {
			return errors.New("held v2 Control storage correspondence unavailable")
		}
		if errors.Is(err, phase6profilebuilder.ErrInvalidScannerRuleSupply) {
			return errors.New("held v2 Scanner rule correspondence unavailable")
		}
		if errors.Is(err, phase6profilebuilder.ErrInvalidImageSupply) {
			return errors.New("held v2 role image correspondence unavailable")
		}
		if errors.Is(err, phase6profilebuilder.ErrInvalidRoleProfile) {
			return errors.New("held v2 Profile freeze unavailable")
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
			return errors.New("held v2 Profile freeze timed out")
		}
		if err != nil || ctx.Err() != nil {
			return errors.New("held v2 Profile freeze unavailable")
		}
		n, err := output.Write(document)
		if err == nil && n != len(document) {
			return io.ErrShortWrite
		}
		return err
	}
	if len(args) == 1 {
		intent, d, e := phase6security.ReviewControlSourceIntent(data)
		if e != nil {
			return errors.New("invalid standalone source intent")
		}
		return json.NewEncoder(output).Encode(struct {
			Admission string                               `json:"admission"`
			Digest    string                               `json:"intent_digest"`
			Intent    phase6security.ControlSourceIntentV1 `json:"intent"`
		}{"held-not-a-permit", d, intent})
	}
	review, e := phase6security.ReviewControlSourceProfile(data)
	if e != nil {
		return errors.New("invalid complete source Profile")
	}
	return json.NewEncoder(output).Encode(review)
}

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if err := run(ctx, os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		if errors.Is(err, errUsage) {
			os.Exit(2)
		}
		os.Exit(1)
	}
}
