//go:build !linux

package processobs

import "context"

func ObservePID1(context.Context) (Observation, error) { return Observation{}, ErrIdentity }
