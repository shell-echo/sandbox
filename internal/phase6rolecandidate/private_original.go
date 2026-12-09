package phase6rolecandidate

import (
	"bytes"
	"context"
)

type PrivateOriginal struct {
	Path     string
	MaxBytes int64
}

// ReviewPrivateOriginals holds every input and its parent for the review.
// The callback receives the bytes in input order. It must use them only
// during the callback. Successful reviews recheck the same originals.
func ReviewPrivateOriginals(ctx context.Context, inputs []PrivateOriginal, review func([][]byte) error) (err error) {
	if ctx == nil || ctx.Err() != nil || review == nil || len(inputs) == 0 {
		return ErrInvalidControlCandidate
	}
	originals := make([]controlCandidateOriginal, 0, len(inputs))
	documents := make([][]byte, 0, len(inputs))
	defer func() {
		for _, original := range originals {
			if original.file.Close() != nil {
				err = ErrInvalidControlCandidate
			}
		}
		for _, document := range documents {
			clear(document)
		}
		if ctx.Err() != nil {
			err = ErrInvalidControlCandidate
		}
	}()
	for _, input := range inputs {
		file, err := openCandidateFile(input.Path, input.MaxBytes)
		if err != nil {
			return err
		}
		originals = append(originals, controlCandidateOriginal{file: file})
		var buffer bytes.Buffer
		digest, err := file.copy(ctx, &buffer)
		documents = append(documents, buffer.Bytes())
		if err != nil {
			return err
		}
		originals[len(originals)-1].digest = digest
	}
	if err := review(documents); err != nil {
		return err
	}
	for _, original := range originals {
		current, err := original.file.copy(ctx, nil)
		if err != nil || current != original.digest {
			return ErrInvalidControlCandidate
		}
	}
	return nil
}
