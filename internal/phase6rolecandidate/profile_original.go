package phase6rolecandidate

import (
	"bytes"
	"context"
)

// ReviewPrivateProfileOriginal holds the candidate Profile file and its
// parent for the whole review. It checks the same original again before
// returning and releases all descriptors even when the review fails.
func ReviewPrivateProfileOriginal(ctx context.Context, path string, review func([]byte) error) (err error) {
	if ctx == nil || ctx.Err() != nil || review == nil {
		return ErrInvalidControlCandidate
	}
	original, err := openCandidateFile(path, 4<<20)
	if err != nil {
		return err
	}
	defer func() {
		if original.Close() != nil || ctx.Err() != nil {
			err = ErrInvalidControlCandidate
		}
	}()
	var buffer bytes.Buffer
	digest, err := original.copy(ctx, &buffer)
	defer clear(buffer.Bytes())
	if err != nil {
		return err
	}
	if err := review(buffer.Bytes()); err != nil {
		return err
	}
	current, err := original.copy(ctx, nil)
	if err != nil || current != digest {
		return ErrInvalidControlCandidate
	}
	return nil
}
