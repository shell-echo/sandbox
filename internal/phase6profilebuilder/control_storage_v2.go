package phase6profilebuilder

import (
	"errors"
	"reflect"

	"github.com/shell-echo/sandbox-runtime/internal/controlstorage"
	"github.com/shell-echo/sandbox-runtime/internal/phase6rolecandidate"
	"github.com/shell-echo/sandbox-runtime/internal/phase6security"
)

var ErrInvalidControlStorageSupply = errors.New("invalid Phase 6 Control storage originals")

// Slice6V2ControlStorageInputs names the private pre-seal intent original
// and the original backend.json bytes retained by the operator.
type Slice6V2ControlStorageInputs struct {
	SourceIntent string `json:"source_intent"`
	Seal         string `json:"seal"`
}

func slice6RoleProfileOriginals(in Slice6V2RoleImageInputs) ([]phase6rolecandidate.PrivateOriginal, error) {
	originals := []phase6rolecandidate.PrivateOriginal{{Path: in.Profile, MaxBytes: 4 << 20}}
	if in.ControlStorage == nil {
		return originals, nil
	}
	storage := in.ControlStorage
	if storage.Seal == storage.SourceIntent || storage.Seal == in.Profile || storage.SourceIntent == in.Profile {
		return nil, ErrInvalidControlStorageSupply
	}
	for _, path := range []string{storage.SourceIntent, storage.Seal} {
		if !cleanAbsolute(path) || !outsideSource(in.Control.SourceRoot, path) {
			return nil, ErrInvalidControlStorageSupply
		}
	}
	return append(originals,
		phase6rolecandidate.PrivateOriginal{Path: storage.SourceIntent, MaxBytes: 16 << 10},
		phase6rolecandidate.PrivateOriginal{Path: storage.Seal, MaxBytes: 4 << 10},
	), nil
}

func verifySlice6V2ControlStorage(expected phase6security.ControlSourceAccessV1, intentDocument, seal []byte) error {
	intent, digest, err := phase6security.ReviewControlSourceIntent(intentDocument)
	if err != nil || digest != expected.IntentDigest || !reflect.DeepEqual(intent, expected.Intent) ||
		controlstorage.VerifySourceSeal(seal, expected.SealDigest, intent.Namespace, intent.SelectedDevice, intent.SourceGID) != nil {
		return ErrInvalidControlStorageSupply
	}
	return nil
}
