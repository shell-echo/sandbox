//go:build darwin || linux

package phase6rolecandidate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestControlCandidatePreparationRejectsEarlyInputsWithoutSession(t *testing.T) {
	for _, ctx := range []context.Context{nil, t.Context()} {
		for _, input := range []ControlCandidateInput{{}, {SourceRoot: "."}, {SourceRoot: candidateTestDirectory(t), Profile: "relative"}} {
			session, err := prepareControlCandidate(ctx, input)
			if session != nil || !errors.Is(err, ErrInvalidControlCandidate) {
				t.Fatal("invalid preparation retained a session", err)
			}
		}
	}
}

func TestControlCandidateRequiresBothIndependentBasePaths(t *testing.T) {
	for _, paths := range [][2]string{{"", ""}, {"/private/base", ""}, {"", "/private/config"}, {"relative", "/private/config"}, {"/private/base", "relative"}, {"/source/base", "/private/config"}} {
		input := ControlCandidateInput{SourceRoot: "/source", Profile: "/private/profile", PublicKey: "/private/public", Archive: "/private/archive", BaseManifest: paths[0], BaseConfig: paths[1]}
		result, err := ReviewControlSourceCandidate(t.Context(), input)
		if result != (ControlSourceCandidateReview{}) || !errors.Is(err, ErrInvalidControlCandidate) {
			t.Fatal("missing or unsafe base input admitted", err)
		}
	}
}

func TestControlCandidateFixedBaseRefusesIndependentSyntheticManifest(t *testing.T) {
	fixture := newInheritedFixture(t)
	fixture.write(t)
	session := &controlCandidateSession{
		ctx:    t.Context(),
		input:  ControlCandidateInput{BaseManifest: fixture.input.BaseManifestPath, BaseConfig: fixture.input.BaseConfigPath},
		source: SourceInputs{BaseImageDigest: controlARM64BaseImageDigest},
	}
	proof, err := session.verifyInheritedBase()
	if proof != (InheritedBaseCorrespondence{}) || !errors.Is(err, ErrInvalidControlCandidate) || session.stage != "base-originals" {
		t.Fatal("synthetic base was treated as the repository fixed base", err)
	}
	if session.finish(err) == nil {
		t.Fatal("fixed-base refusal lost at finalization")
	}
}

func TestControlCandidateSessionFinishRevokesOnCancelCloseAndReplacement(t *testing.T) {
	for _, cause := range []string{"success", "cancel", "close", "workspace replacement"} {
		t.Run(cause, func(t *testing.T) {
			root := candidateTestDirectory(t)
			inputs := filepath.Join(root, "inputs")
			work := filepath.Join(root, "work")
			for _, path := range []string{inputs, work} {
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			path := filepath.Join(inputs, "original")
			candidateTestWrite(t, path, []byte("retained original"))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			identity, err := os.Lstat(work)
			if err != nil {
				t.Fatal(err)
			}
			session := &controlCandidateSession{ctx: ctx, stage: "finalize", work: work, workIdentity: identity}
			file, err := session.open(path, 1024)
			if err != nil {
				t.Fatal(err)
			}
			switch cause {
			case "cancel":
				cancel()
			case "close":
				if err := file.file.Close(); err != nil {
					t.Fatal(err)
				}
			case "workspace replacement":
				if os.Rename(work, work+".retained") != nil || os.Mkdir(work, 0o700) != nil {
					t.Fatal("replace owned directory")
				}
			}
			err = session.finish(nil)
			if cause == "success" && err != nil || cause != "success" && !errors.Is(err, ErrInvalidControlCandidate) {
				t.Fatal("finalization result", err)
			}
			if _, err := file.copy(t.Context(), nil); err == nil {
				t.Fatal("original descriptor remained usable after finalization")
			}
			if cause == "workspace replacement" {
				for _, retained := range []string{work, work + ".retained"} {
					if _, err := os.Stat(retained); err != nil {
						t.Fatal("finalizer removed unknown/replaced directory", err)
					}
				}
			} else if _, err := os.Stat(work); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("owned workspace not removed before final result", err)
			}
		})
	}
}

// These are source-core readback cases, not fixed-base integration positives.
func TestControlCandidateSessionSourceCoreRechecksEveryOriginal(t *testing.T) {
	fixture := newControlCandidateFixture(t)
	for _, original := range []string{"profile", "public", "archive"} {
		t.Run(original, func(t *testing.T) {
			session, err := prepareControlCandidate(t.Context(), fixture.input)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if session.finish(nil) != nil {
					t.Fatal("close/cleanup after expected readback refusal")
				}
			}()
			if _, err := session.verifySourceCore(); err != nil {
				t.Fatal("source-core fixture", err)
			}
			path := map[string]string{"profile": fixture.input.Profile, "public": fixture.input.PublicKey, "archive": fixture.input.Archive}[original]
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			defer candidateTestWrite(t, path, before)
			candidateTestWrite(t, path, append(before, '\n'))
			if err := session.recheck(); !errors.Is(err, ErrInvalidControlCandidate) || session.stage != "originals-reopen" {
				t.Fatal("changed original not caught by session readback", err)
			}
		})
	}
}
